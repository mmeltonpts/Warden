/**
 * Notifications via SMTP relay.
 *
 * No credentials by default. Google's relay authenticates by SOURCE IP, configured in
 * Admin console -> Apps -> Google Workspace -> Gmail -> Routing -> SMTP relay service.
 *
 * IMPORTANT, and easy to get wrong: the IP the relay sees is this host's PUBLIC egress,
 * not its private address. Allowlisting the private address silently does nothing.
 *
 * Equally easy to get wrong, and it cost a day: the EHLO name must be a fully-qualified
 * domain. A host named `box` with no domain makes nodemailer fall back to an address
 * literal and send `EHLO [127.0.0.1]`, which Google rejects with
 * `421-4.7.0 Try again later, closing connection. (EHLO)` — an error that reads exactly
 * like an unauthorised source IP and sends you to the wrong place entirely.
 *
 * Nothing here is on a critical path. A relay outage must never stop a sweep: every send
 * is best-effort and failures are returned, never thrown.
 *
 * ON FORMATTING: every message goes out as multipart/alternative — a real plain-text part
 * and an HTML part built from the same blocks, so there is one source of truth and the
 * text version is never an afterthought. Layout is tables with inline styles because that
 * is what mail clients actually render. No external images, no web fonts, no tracking.
 *
 * ON LINKS: a payload URL is NEVER a clickable anchor in a notification. These messages
 * are about hostile mail, they land in a human's inbox, and clients prefetch. Hostile URLs
 * are defanged to `hxxps://evil[.]example` in both parts.
 */
import nodemailer from 'nodemailer';
import type { Transporter } from 'nodemailer';
import { errText } from './errors';
import { fmtTs } from './time';
import { plainReasons, scopeClasses, sensitiveScopes, type ScopeClass } from './scope-classes';
import { DEST_LABEL, SEVERITY_RANK, destSeverity, isDestClass, type DestClass, type DestSeverity } from './forwarding-watch';

export interface MailSettings {
  enabled: boolean;
  host: string;
  port: number;
  from: string;
  /** MUST be a fully-qualified domain name. See the note at the top of this file. */
  ehloName: string;
  /**
   * Who gets notified, by role. Additive, and combined with `recipients`.
   *
   * Roles rather than a typed list so that adding somebody to the console adds them to the
   * paging list — a notification list maintained by hand goes stale the first time
   * somebody changes jobs, and nobody notices until an incident.
   */
  notifyAdmins: boolean;
  notifyResponders: boolean;
  notifyAnalysts: boolean;
  /** Extra addresses, comma-separated. Added to whichever roles are ticked. */
  recipients: string;
  /** Suppress repeat notifications for the same subject within this window. */
  throttleMinutes: number;
}

export const MAIL_DEFAULTS: MailSettings = {
  enabled: false,
  host: 'smtp-relay.gmail.com',
  port: 587,
  from: '',
  ehloName: '',
  notifyAdmins: true,
  notifyResponders: true,
  notifyAnalysts: false,
  recipients: '',
  throttleMinutes: 30
};

export type MailStatus = 'sent' | 'disabled' | 'no_recipients' | 'throttled' | 'error';

export interface MailResult {
  status: MailStatus;
  error?: string;
  recipients?: string[];
}

export interface Message {
  subject: string;
  text: string;
  html: string;
}

type G = typeof globalThis & { wardenMailSeen?: Map<string, number> };
const g = globalThis as G;

/** Pinned to globalThis: route handlers and the worker are different module instances. */
function seen(): Map<string, number> {
  if (!g.wardenMailSeen) g.wardenMailSeen = new Map();
  return g.wardenMailSeen;
}

// ─── branding ──────────────────────────────────────────────────────────────────
/**
 * What this tool calls itself in its own operator-facing notifications — the wordmark, the
 * footer, and the prefix on digest subjects. Set once from settings (getSettings calls
 * setBrand) and read wherever a message is built, so a district running its own Warden can
 * rename it entirely from the UI without this being threaded through every call site. The
 * default reproduces the historic hardcoded "Warden", so an unconfigured install is unchanged.
 *
 * Pinned to globalThis for the same reason as the throttle map: the route handlers and the
 * worker are different module instances.
 */
export interface Brand {
  productName: string;
  orgName: string;
  /** Optional logo as a data: URI; embedded inline (CID) in HTML notifications. */
  logo: string;
}
const DEFAULT_BRAND: Brand = { productName: 'Warden', orgName: '', logo: '' };
type GBrand = typeof globalThis & { wardenBrand?: Brand };

export function setBrand(b: Partial<Brand> | undefined): void {
  (globalThis as GBrand).wardenBrand = {
    productName: (b?.productName ?? '').trim() || 'Warden',
    orgName: (b?.orgName ?? '').trim(),
    logo: (b?.logo ?? '').trim()
  };
}

export function getBrand(): Brand {
  return (globalThis as GBrand).wardenBrand ?? DEFAULT_BRAND;
}

/** The CID used for the inline logo attachment and the matching `<img src="cid:…">`. */
const LOGO_CID = 'brandlogo';

/** Decode a `data:<type>;base64,<data>` URI to a mail attachment, or null if it isn't one. */
function logoAttachment(dataUri: string): { content: Buffer; contentType: string; filename: string; cid: string } | null {
  const m = /^data:([a-z0-9.+/-]+);base64,(.+)$/is.exec(dataUri.trim());
  if (!m) return null;
  try {
    const ext = (m[1].split('/')[1] || 'png').replace('+xml', '').replace('jpeg', 'jpg');
    return { content: Buffer.from(m[2], 'base64'), contentType: m[1], filename: `logo.${ext}`, cid: LOGO_CID };
  } catch {
    return null;
  }
}

function transport(s: MailSettings): Transporter {
  return nodemailer.createTransport({
    host: s.host,
    port: s.port,
    // Only pass a name when it is actually qualified — a bare hostname is no better than
    // the fallback, and silently sending a broken one is how this hid for a day.
    ...(s.ehloName && s.ehloName.includes('.') ? { name: s.ehloName } : {}),
    secure: false,
    requireTLS: true,
    // No auth block at all — IP-based relay. Empty credentials make nodemailer attempt
    // AUTH, and the relay then rejects the session.
    tls: { minVersion: 'TLSv1.2' },
    connectionTimeout: 15_000,
    greetingTimeout: 10_000,
    socketTimeout: 20_000
  });
}

export async function sendMail(
  s: MailSettings,
  to: string[],
  subject: string,
  text: string,
  opts: { throttleKey?: string; html?: string; messageId?: string; replyTo?: string; unbranded?: boolean } = {}
): Promise<MailResult> {
  if (!s.enabled) return { status: 'disabled' };
  const rcpt = to.map((x) => x.trim()).filter(Boolean);
  if (!rcpt.length) return { status: 'no_recipients' };

  const key = opts.throttleKey ?? subject;
  const last = seen().get(key) ?? 0;
  if (Date.now() - last < s.throttleMinutes * 60_000) return { status: 'throttled' };

  // Inline logo: only for HTML messages, and only when a logo is configured. The header's
  // <img src="cid:brandlogo"> resolves to this attachment, so the image ships with the message
  // and renders without an external fetch (which clients block and which leaks a tracking pixel).
  const logo = opts.html ? logoAttachment(getBrand().logo) : null;

  try {
    await transport(s).sendMail({
      from: s.from,
      to: rcpt.join(', '),
      subject,
      text,
      ...(opts.html ? { html: opts.html } : {}),
      ...(logo ? { attachments: [logo] } : {}),
      // A fixed Message-ID lets a caller find this exact message again in the recipient's
      // mailbox (the sign-in verification reads its own labels back). nodemailer wants the
      // angle brackets; callers pass the bare id.
      ...(opts.messageId ? { messageId: opts.messageId.startsWith('<') ? opts.messageId : `<${opts.messageId}>` } : {}),
      ...(opts.replyTo ? { replyTo: opts.replyTo } : {}),
      headers: {
        // Keeps notifications out of anyone's vacation-responder loop. Generic headers that
        // name nothing, so they are safe on staff-facing mail too.
        'Auto-Submitted': 'auto-generated',
        'X-Auto-Response-Suppress': 'All',
        // Marks the message as a Warden notification for any downstream filtering. Omitted on
        // `unbranded` mail — the staff sign-in verification — which must read as an ordinary
        // District Security notice and carry no fixed, tool-identifying header: a stable marker
        // is precisely what an attacker on a compromised mailbox would filter on to make the
        // verification email silently disappear.
        ...(opts.unbranded ? {} : { 'X-Warden-Notification': '1' })
      }
    });
    seen().set(key, Date.now());
    return { status: 'sent', recipients: rcpt };
  } catch (e) {
    return { status: 'error', error: errText(e) };
  }
}

/** Convenience: send a built Message without repeating subject/text/html at every call. */
export function sendMessage(
  s: MailSettings,
  to: string[],
  m: Message,
  opts: { throttleKey?: string } = {}
): Promise<MailResult> {
  return sendMail(s, to, m.subject, m.text, { ...opts, html: m.html });
}

// ─── rendering ───────────────────────────────────────────────────────────────

const C = {
  ink: '#16181d',
  muted: '#5b6472',
  line: '#dfe3ea',
  panel: '#f6f8fa',
  critical: '#b3261e',
  high: '#9a6700',
  ok: '#1a7f37',
  accent: '#1f4e9c'
};

export type Severity = 'critical' | 'high' | 'ok' | 'muted';

export interface Block {
  heading?: string;
  /** Free paragraphs. */
  lines?: string[];
  /** Label/value pairs, rendered as a table. */
  rows?: Array<[string, string]>;
  /** A list of findings. */
  items?: Array<{ title: string; meta?: string; detail?: string; severity?: Severity }>;
  /** Preformatted, monospace. Used for queries and defanged URLs. */
  pre?: string;
  /** Small print under the block. */
  note?: string;
}

const esc = (s: string) =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

/**
 * Render a URL inert.
 *
 * Notifications about hostile mail must not carry a live link to the payload. Mail clients
 * prefetch, preview and sometimes rewrite links, and the recipient is a human who has just
 * been told this is dangerous.
 */
export function defangUrl(u: string): string {
  return u.replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
}

function sevColor(s?: Severity) {
  return s === 'critical' ? C.critical : s === 'high' ? C.high : s === 'ok' ? C.ok : C.muted;
}

export function render(o: {
  title: string;
  lede?: string;
  blocks: Block[];
  cta?: { label: string; href: string };
  baseUrl: string;
}): { text: string; html: string } {
  // ── text ───────────────────────────────────────────────────────────────────
  const t: string[] = [];
  if (o.lede) t.push(o.lede, '');
  for (const b of o.blocks) {
    if (b.heading) t.push(b.heading.toUpperCase(), '');
    for (const l of b.lines ?? []) t.push(l, '');
    if (b.rows?.length) {
      const w = Math.max(...b.rows.map(([k]) => k.length));
      for (const [k, v] of b.rows) t.push(`  ${k.padEnd(w)}  ${v}`);
      t.push('');
    }
    for (const it of b.items ?? []) {
      t.push(`  * ${it.title}`);
      if (it.meta) t.push(`      ${it.meta}`);
      if (it.detail) t.push(`      ${it.detail}`);
    }
    if (b.items?.length) t.push('');
    if (b.pre) t.push(b.pre.split('\n').map((l) => '  ' + l).join('\n'), '');
    if (b.note) t.push(b.note, '');
  }
  if (o.cta) t.push(`${o.cta.label}: ${o.cta.href}`, '');
  t.push('—', `${getBrand().productName} · ${o.baseUrl}`, 'Automated notification. Do not reply — this address is not monitored.');

  // ── html ───────────────────────────────────────────────────────────────────
  const h: string[] = [];
  for (const b of o.blocks) {
    h.push('<tr><td style="padding:0 28px;">');
    if (b.heading) {
      h.push(
        `<div style="margin:22px 0 8px;font:600 12px/1.4 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;` +
          `letter-spacing:.07em;text-transform:uppercase;color:${C.muted};">${esc(b.heading)}</div>`
      );
    }
    for (const l of b.lines ?? []) {
      h.push(
        `<p style="margin:0 0 12px;font:400 15px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:${C.ink};">${esc(l)}</p>`
      );
    }
    if (b.rows?.length) {
      h.push(
        `<table role="presentation" cellpadding="0" cellspacing="0" style="width:100%;border-collapse:collapse;margin:0 0 14px;">`
      );
      for (const [k, v] of b.rows) {
        h.push(
          `<tr>` +
            `<td style="padding:6px 12px 6px 0;vertical-align:top;white-space:nowrap;font:400 13px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:${C.muted};">${esc(k)}</td>` +
            `<td style="padding:6px 0;vertical-align:top;font:400 13px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:${C.ink};word-break:break-all;">${esc(v)}</td>` +
            `</tr>`
        );
      }
      h.push('</table>');
    }
    for (const it of b.items ?? []) {
      const col = sevColor(it.severity);
      h.push(
        `<table role="presentation" cellpadding="0" cellspacing="0" style="width:100%;border-collapse:collapse;margin:0 0 10px;">` +
          `<tr><td style="padding:10px 14px;background:${C.panel};border-left:3px solid ${col};border-radius:2px;">` +
          `<div style="font:600 14px/1.45 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:${C.ink};word-break:break-word;">${esc(it.title)}</div>` +
          (it.meta
            ? `<div style="margin-top:3px;font:400 12px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:${C.muted};word-break:break-all;">${esc(it.meta)}</div>`
            : '') +
          (it.detail
            ? `<div style="margin-top:5px;font:400 13px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:${C.ink};">${esc(it.detail)}</div>`
            : '') +
          `</td></tr></table>`
      );
    }
    if (b.pre) {
      h.push(
        `<pre style="margin:0 0 14px;padding:12px 14px;background:${C.panel};border:1px solid ${C.line};border-radius:3px;` +
          `font:400 12px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:${C.ink};white-space:pre-wrap;word-break:break-all;">${esc(b.pre)}</pre>`
      );
    }
    if (b.note) {
      h.push(
        `<p style="margin:0 0 14px;font:400 12px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:${C.muted};">${esc(b.note)}</p>`
      );
    }
    h.push('</td></tr>');
  }

  const cta = o.cta
    ? `<tr><td style="padding:6px 28px 4px;">` +
      `<a href="${esc(o.cta.href)}" style="display:inline-block;padding:9px 18px;background:${C.accent};color:#fff;` +
      `text-decoration:none;border-radius:3px;font:600 14px/1 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;">${esc(o.cta.label)}</a>` +
      `</td></tr>`
    : '';

  const html =
    `<!doctype html><html><head><meta charset="utf-8">` +
    `<meta name="viewport" content="width=device-width,initial-scale=1">` +
    `<meta name="color-scheme" content="light only"><title>${esc(o.title)}</title></head>` +
    `<body style="margin:0;padding:0;background:#eef1f5;">` +
    `<table role="presentation" cellpadding="0" cellspacing="0" style="width:100%;background:#eef1f5;">` +
    `<tr><td align="center" style="padding:22px 12px;">` +
    `<table role="presentation" cellpadding="0" cellspacing="0" style="width:100%;max-width:640px;background:#fff;border:1px solid ${C.line};border-radius:5px;">` +
    `<tr><td style="padding:20px 28px 4px;border-bottom:1px solid ${C.line};">` +
    (getBrand().logo
      ? `<img src="cid:${LOGO_CID}" alt="${esc(getBrand().productName)}" style="display:block;max-height:30px;margin:0 0 6px;border:0;outline:none;text-decoration:none;">`
      : `<div style="font:700 11px/1 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;letter-spacing:.16em;color:${C.muted};">${esc(getBrand().productName.toUpperCase())}</div>`) +
    `<h1 style="margin:8px 0 14px;font:600 19px/1.35 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:${C.ink};">${esc(o.title)}</h1>` +
    `</td></tr>` +
    (o.lede
      ? `<tr><td style="padding:16px 28px 0;"><p style="margin:0;font:400 15px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:${C.ink};">${esc(o.lede)}</p></td></tr>`
      : '') +
    h.join('') +
    cta +
    `<tr><td style="padding:18px 28px 22px;border-top:1px solid ${C.line};">` +
    `<p style="margin:0;font:400 12px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:${C.muted};">` +
    `${esc(getBrand().productName)} · <a href="${esc(o.baseUrl)}" style="color:${C.accent};text-decoration:none;">${esc(o.baseUrl)}</a><br>` +
    `Automated notification. Do not reply — this address is not monitored.</p>` +
    `</td></tr></table></td></tr></table></body></html>`;

  return { text: t.join('\n'), html };
}

// ─── templates ───────────────────────────────────────────────────────────────

export function riskDigest(
  flags: Array<{ mailbox: string; score: number; ts: Date; reasons: string[]; ip?: string | null; geo?: string | null }>,
  baseUrl: string
): Message {
  const top = flags[0];
  const subject =
    flags.length === 1
      ? `${getBrand().productName}: risk flag ${top.score} — ${top.mailbox.split('@')[0]}`
      : `${getBrand().productName}: ${flags.length} sign-in risk flags (highest ${top.score})`;

  const { text, html } = render({
    title: flags.length === 1 ? 'Sign-in risk flag' : `${flags.length} sign-in risk flags`,
    lede: `The scheduled sign-in scan raised ${flags.length} flag${flags.length === 1 ? '' : 's'}.`,
    blocks: [
      {
        items: flags.map((f) => ({
          title: `${f.score}  ${f.mailbox}`,
          meta: [fmtTs(f.ts), f.ip, f.geo].filter(Boolean).join('  ·  '),
          detail: f.reasons.join(' · '),
          severity: f.score >= 70 ? ('critical' as const) : ('high' as const)
        }))
      },
      {
        note:
          'These are scored against each mailbox’s own learned normal, not a fixed rule. ' +
          'Carrier geolocation is not travel: mobile IPv6 can geolocate hundreds of miles from ' +
          'the handset. Confirm with the person before acting.'
      }
    ],
    cta: { label: 'Open risk queue', href: `${baseUrl}/risk` },
    baseUrl
  });
  return { subject, text, html };
}

/**
 * New OAuth grants the token-log watch flagged in a class to email (default: reads mail, sends or
 * changes mail, admin or cloud access — src/lib/scope-classes.ts). Grouped by app (client id),
 * because one enterprise rollout across 200 mailboxes is one thing to recognise, not 200
 * lines — and single-mailbox grants (the targeted-takeover shape) are listed first and
 * marked critical. Each says in plain words what the app can do. `classes` null is a flag from
 * before 0.1.31 that could not be classified.
 */
export function grantDigest(
  flags: Array<{ mailbox: string; ts: Date; appName: string; clientId: string; scopes: string[]; fanOut: number; classes?: ScopeClass[] | null }>,
  baseUrl: string
): Message {
  const byClient = new Map<string, typeof flags>();
  for (const f of flags) {
    const g = byClient.get(f.clientId) ?? [];
    g.push(f);
    byClient.set(f.clientId, g);
  }
  const groups = [...byClient.values()].sort((a, b) => a[0].fanOut - b[0].fanOut);
  const targeted = groups.filter((g) => g[0].fanOut === 1).length;
  const words = (f: (typeof flags)[number]) => {
    const c = f.classes ?? scopeClasses(f.scopes);
    const w = plainReasons(c.filter((x) => x !== 'identity'));
    return w.length ? w.join(', ') : 'can read or change mail';
  };

  const subject =
    groups.length === 1
      ? `${getBrand().productName}: new OAuth grant — ${groups[0][0].appName} ${words(groups[0][0])}`
      : `${getBrand().productName}: ${groups.length} apps granted access to mail or admin data (${flags.length} mailbox${flags.length === 1 ? '' : 'es'})`;

  const { text, html } = render({
    title: 'New OAuth grants that can read mail, change mail or reach admin data',
    lede:
      `${groups.length} app${groups.length === 1 ? '' : 's'} not on the client-ID allow-list were granted access` +
      (targeted ? `, ${targeted} on a single mailbox — the shape of a targeted takeover.` : '.'),
    blocks: [
      {
        items: groups.map((g) => {
          const f = g[0];
          const mbCount = new Set(g.map((x) => x.mailbox)).size;
          const shown = sensitiveScopes(f.scopes);
          return {
            title: `${f.appName} — ${words(f)}`,
            meta: [`client ${f.clientId}`, `${mbCount} mailbox${mbCount === 1 ? '' : 'es'} this run`, fmtTs(f.ts)]
              .filter(Boolean)
              .join('  ·  '),
            detail:
              `${(shown.length ? shown : f.scopes).join(', ')} — ` +
              (f.fanOut === 1
                ? 'this mailbox only; confirm the user recognises it'
                : `${f.fanOut} mailboxes in the window; allow-list by client ID if recognised`),
            severity: f.fanOut === 1 ? ('critical' as const) : ('high' as const)
          };
        })
      },
      {
        note:
          'An OAuth grant is persistence a password reset does NOT revoke. To stop a confirmed one, ' +
          'revoke the app for that mailbox (Admin console → the user → Security → Connected applications, ' +
          'or "Revoke app passwords & OAuth tokens" on the account check, which removes every app). ' +
          'Allow-list the apps you recognise by client ID in Settings → OAuth grants so they stop appearing.'
      }
    ],
    cta: { label: 'Open OAuth grant queue', href: `${baseUrl}/grants` },
    baseUrl
  });
  return { subject, text, html };
}

/** At most this many mailboxes are named per key in a key-watch email; the rest are counted. */
const KEY_MAIL_MAILBOXES = 20;

/**
 * 0.1.36 — the key watch's ALARM (scripts/scan-keys.ts): a DISTRICT KEY (Warden's own GAM keys, read from its key
 * file, or one listed in Settings → Key watch) authorized from outside the district network, or with no IP in the
 * token log. One block per key: how many mailboxes, first and last time, the addresses — and the first three steps.
 * The subject starts "ALARM:"; never gated on the OAuth grant watch's email switch.
 *
 * 0.1.37 — the same email carries the 'unledgered' alarms (keyWatch.ledgerMode 'alarm'): Warden's own key used on a
 * mailbox FROM the district network at a time no ledgered GAM run explains. Said plainly, one line per mailbox: the
 * key was used on <mailbox> at <time> from the district network and no Warden GAM run explains it — someone on the
 * network may hold a copy of the key, or someone ran GAM on the box by hand without `npm run gam`. With its own steps.
 */
export function keyAlarmDigest(
  items: Array<{ mailbox: string; ts: Date; appName: string; clientId: string; ip: string | null; keyAlarm: string; reasons: string[] }>,
  expected: string,
  baseUrl: string
): Message {
  const outside = items.filter((f) => f.keyAlarm !== 'unledgered');
  const unledgered = items.filter((f) => f.keyAlarm === 'unledgered');
  const byKey = new Map<string, typeof items>();
  for (const f of outside) {
    const g = byKey.get(f.clientId) ?? [];
    g.push(f);
    byKey.set(f.clientId, g);
  }
  const groups = [...byKey.values()];
  const mailboxes = new Set(outside.map((f) => f.mailbox)).size;
  const ledgerMailboxes = [...new Set(unledgered.map((f) => f.mailbox))];
  const brand = getBrand().productName;
  const mbWord = (n: number) => `${n} mailbox${n === 1 ? '' : 'es'}`;
  const ledgerSubject =
    `${brand}'s own key was used from the district network with no ${brand} GAM run to explain it — ` +
    (ledgerMailboxes.length === 1 ? ledgerMailboxes[0] : mbWord(ledgerMailboxes.length));
  const subject = outside.length
    ? `ALARM: a district Google key was used from outside the district network — ` +
      (groups.length === 1 ? `${groups[0][0].appName} (${groups[0][0].clientId})` : `${groups.length} keys`) +
      `, ${mbWord(mailboxes)}${unledgered.length ? `; and ${brand}'s own key was used with no GAM run to explain it on ${mbWord(ledgerMailboxes.length)}` : ''} (${brand})`
    : `ALARM: ${ledgerSubject} (${brand})`;
  const blocks: Block[] = [];
  if (outside.length) {
    blocks.push(
      {
        items: groups.map((g) => {
          const f = g[g.length - 1];
          const times = g.map((x) => x.ts.getTime());
          const mbs = [...new Set(g.map((x) => x.mailbox))];
          const ips = [...new Set(g.map((x) => x.ip).filter((x): x is string => !!x))];
          const off = g.filter((x) => x.keyAlarm === 'off-network').length;
          const noIp = g.filter((x) => x.keyAlarm === 'no-ip').length;
          return {
            title: `${f.appName} — client ${f.clientId}`,
            meta: [
              `${mbs.length} mailbox${mbs.length === 1 ? '' : 'es'}`,
              `first ${fmtTs(Math.min(...times))}`,
              `last ${fmtTs(Math.max(...times))}`
            ].join('  ·  '),
            detail:
              `${ips.length ? `From ${ips.slice(0, 20).join(', ')}${ips.length > 20 ? ` and ${ips.length - 20} more` : ''}` : 'No IP address in the token log'}` +
              `${off && noIp ? ` (${off} outside the district network, ${noIp} with no IP)` : ''}. ` +
              `Mailboxes: ${mbs.slice(0, KEY_MAIL_MAILBOXES).join(', ')}${mbs.length > KEY_MAIL_MAILBOXES ? ` and ${mbs.length - KEY_MAIL_MAILBOXES} more` : ''}. ` +
              (f.reasons[0] ?? ''),
            severity: 'critical' as const
          };
        })
      },
      {
        heading: 'First three steps',
        lines: [
          `1. Confirm the address is not the district's own (expected: ${expected}). A new ISP address or a second internet line is ` +
            'the routine cause: add it under Settings → Key watch → egress prefixes once you have confirmed it.',
          '2. If it is not the district\'s, rotate or delete the key now (the Key watch section of the runbook; for GAM\'s own key see ' +
            'GAM\'s documentation for "rotate sakey" and "delete sakeys" for your version), then check Admin console → Security → Access and data control → API controls → ' +
            'Domain-wide delegation for that client and its scopes.',
          `3. Open the runbook's Key watch section: check the ${brand} box for compromise (the key lives there) and re-check the flags of the mailboxes above.`
        ]
      }
    );
  }
  if (unledgered.length) {
    const byMailbox = new Map<string, typeof items>();
    for (const f of unledgered) {
      const g = byMailbox.get(f.mailbox) ?? [];
      g.push(f);
      byMailbox.set(f.mailbox, g);
    }
    const rows = [...byMailbox.values()];
    blocks.push(
      {
        heading: outside.length ? `${brand}'s own key used with no GAM run to explain it` : undefined,
        items: rows.slice(0, KEY_MAIL_MAILBOXES).map((g) => {
          const times = g.map((x) => x.ts.getTime());
          const last = Math.max(...times);
          const ips = [...new Set(g.map((x) => x.ip).filter((x): x is string => !!x))];
          return {
            title: g[0].mailbox,
            meta: [`client ${g[0].clientId}`, g.length > 1 ? `${fmtTs(Math.min(...times))} to ${fmtTs(last)}` : fmtTs(last)].join('  ·  '),
            detail:
              `${brand}'s own key was used on ${g[0].mailbox} at ${fmtTs(last)} from the district network${ips.length ? ` (${ips.slice(0, 5).join(', ')})` : ''}, ` +
              `and no ${brand} GAM run explains it — someone on the network may hold a copy of the key, or someone ran GAM on the box by hand ` +
              'without npm run gam.',
            severity: 'critical' as const
          };
        })
      },
      ...(rows.length > KEY_MAIL_MAILBOXES ? [{ note: `And ${rows.length - KEY_MAIL_MAILBOXES} more mailboxes — every one is an open grant flag on OAuth grants.` }] : []),
      {
        heading: outside.length ? 'For these: first three steps' : 'First three steps',
        lines: [
          `1. Open GAM runs (${baseUrl}/gam-runs) at those times: a by-hand run through npm run gam is listed there (role cli). Ask the team ` +
            `whether anyone ran GAM on the ${brand} box by hand (the sudo log on the box says who used the warden account).`,
          `2. If nobody did, treat it as a copy of ${brand}'s key in use on another machine of the district network: rotate the key now (the ` +
            'GAM run ledger section of the runbook; GAM\'s "rotate sakey" and "delete sakeys" for your version), then find the machine — the ' +
            'address above is the district\'s own way out, so the copy is somewhere behind it.',
          '3. Once you know what made the use, close the alarm on OAuth grants. It keeps holding the bulk close and the backlog close on that ' +
            'mailbox (whatever its state, like a key alarm with no IP): close those sign-in flags one by one.'
        ]
      }
    );
  }
  blocks.push({
    note:
      'Each alarm is an open grant flag on the OAuth grants page: it holds the bulk close and the backlog close on that mailbox until a ' +
      `person closes it${unledgered.length ? ' (an unexplained use keeps holding them after it is closed)' : ''}. Every further use is recorded and emailed again.`
  });
  const outsideTitle = 'A district Google key was used from outside the district network';
  const ledgerTitle = `${brand}'s own key was used from the district network with no ${brand} GAM run to explain it`;
  const { text, html } = render({
    title: outside.length && unledgered.length ? `${outsideTitle} — and ${brand}'s own key was used with no GAM run to explain it` : outside.length ? outsideTitle : ledgerTitle,
    lede: outside.length
      ? `${brand}'s key watch saw ${groups.length === 1 ? 'a key the district holds' : `${groups.length} keys the district holds`} authorize ` +
        `on ${mbWord(mailboxes)} from an address outside the district network (or with no address in Google's ` +
        'token log). These keys act on mail with domain-wide delegation; whoever holds a copy can read and change every mailbox.' +
        (unledgered.length ? ` ${brand}'s own key was also used from inside the district network on ${mbWord(ledgerMailboxes.length)} with no ${brand} GAM run to explain it.` : '')
      : `${brand}'s key watch matched every use of ${brand}'s own key against the GAM runs ${brand} recorded, and on ${mbWord(ledgerMailboxes.length)} ` +
        `the key was used from the district network at a time no ${brand} GAM run explains. Someone on the network may hold a copy of the key, ` +
        'or someone ran GAM on the box by hand without npm run gam. The key has domain-wide delegation: whoever holds a copy can read and change every mailbox.',
    blocks,
    cta: { label: 'Open OAuth grants', href: `${baseUrl}/grants?state=NEW` },
    baseUrl
  });
  return { subject, text, html };
}

/**
 * 0.1.36 — alert on every use (Settings → Key watch → alert-on-use client IDs): a district key the district rarely
 * uses (an admin workstation's GAM service account) was used — one line per (key, mailbox, UTC day), again when a day
 * gains a new IP. High, not critical: it came from the district network (or could not be checked).
 */
export function keyUseDigest(
  items: Array<{ clientId: string; appName: string; mailbox: string; day: Date; uses: number; firstTs: Date; lastTs: Date; ips: string[]; checked: boolean }>,
  baseUrl: string
): Message {
  const byKey = new Map<string, typeof items>();
  for (const t of items) {
    const g = byKey.get(t.clientId) ?? [];
    g.push(t);
    byKey.set(t.clientId, g);
  }
  const groups = [...byKey.values()];
  const brand = getBrand().productName;
  const mailboxes = new Set(items.map((t) => t.mailbox)).size;
  const subject =
    `${brand}: district key used — ` +
    (groups.length === 1 ? `${groups[0][0].appName} (${groups[0][0].clientId})` : `${groups.length} keys`) +
    ` on ${mailboxes} mailbox${mailboxes === 1 ? '' : 'es'}`;
  const { text, html } = render({
    title: 'A district key you asked to hear about was used',
    lede:
      `${groups.length === 1 ? 'A key' : `${groups.length} keys`} on the alert-on-use list authorized on ${mailboxes} mailbox${mailboxes === 1 ? '' : 'es'}. ` +
      'If nobody at the district used it, treat it as stolen.',
    blocks: [
      {
        items: groups.flatMap((g) =>
          g.slice(0, KEY_MAIL_MAILBOXES).map((t) => ({
            title: `${t.appName} — client ${t.clientId}`,
            meta: [t.mailbox, `${fmtTs(t.firstTs)} to ${fmtTs(t.lastTs)}`, `at least ${t.uses} use${t.uses === 1 ? '' : 's'}`].join('  ·  '),
            detail: `${t.ips.length ? `From ${t.ips.join(', ')}` : 'No IP address in the token log'}${t.checked ? ' — the district network' : ' — not checked against the district network (no egress prefix set)'}`,
            severity: 'high' as const
          }))
        )
      },
      {
        note:
          'A use from outside the district network is not in this email: it is an ALARM of its own. To stop these emails, take the key off ' +
          'Settings → Key watch → alert on every use (the change is recorded and emailed to the notification recipients).'
      }
    ],
    cta: { label: 'Open District apps', href: `${baseUrl}/grants?view=apps` },
    baseUrl
  });
  return { subject, text, html };
}

/**
 * 0.1.36 — the key watch's notices about the keys themselves (never a grant row): Warden's key file now belongs to a
 * different project or service account (critical), its key rotated (high), a key was added to the service account
 * that Warden is not using (critical), the key in use changed (high), a gap the watch could not read (high).
 */
export function keyNoticeDigest(
  items: Array<{ kind: string; severity: 'critical' | 'high'; title: string; detail: string; at: Date }>,
  baseUrl: string
): Message {
  const brand = getBrand().productName;
  const critical = items.some((i) => i.severity === 'critical');
  const top = items.find((i) => i.severity === 'critical') ?? items[0];
  const subject = `${critical ? 'ALARM: ' : ''}${items.length === 1 ? top.title : `${top.title} (and ${items.length - 1} more)`} (${brand})`;
  const { text, html } = render({
    title: critical ? "ALARM: Warden's Google keys" : "Warden's Google keys",
    lede: `The key watch recorded ${items.length === 1 ? 'a notice' : `${items.length} notices`} about the keys ${brand} acts with or checks them against. Each is in the audit log (key_watch_notice).`,
    blocks: [
      {
        items: items.map((i) => ({ title: i.title, meta: fmtTs(i.at), detail: i.detail, severity: i.severity }))
      },
      {
        note:
          'Warden never changes a key, a delegation or an app in Google: it reads and alerts. Rotating or deleting a key, and checking ' +
          'Admin console → Security → Access and data control → API controls → Domain-wide delegation, are steps for a person (the Key watch section of the runbook).'
      }
    ],
    cta: { label: 'Open the posture page', href: `${baseUrl}/posture` },
    baseUrl
  });
  return { subject, text, html };
}

/**
 * New EXTERNAL forwards/forwarding-addresses/delegates found by the forwarding watch — the
 * BEC/exfil persistence that survives a password reset.
 */
export function forwardDigest(
  // `readded`: an item an operator removed from /forwarding that the watch found back (any
  // destination). Every other item in the digest is a new or returning EXTERNAL one. `destClass`
  // (0.1.31) sets each line's severity: personal and another district domain high, partner medium, other critical; a line
  // without one, or one back after removal, is critical as before.
  items: Array<{ mailbox: string; kind: string; target: string; reasons: string[]; readded?: boolean; destClass?: DestClass | null }>,
  baseUrl: string
): Message {
  const one = items.length === 1;
  const kindWord = items[0]?.kind === 'delegate' ? 'delegate' : 'forward';
  const readded = items.filter((i) => i.readded).length;
  const sevOf = (i: (typeof items)[number]): DestSeverity =>
    i.readded ? 'critical' : destSeverity(i.destClass ?? null, true);
  const sorted = [...items].sort((a, b) => SEVERITY_RANK[sevOf(a)] - SEVERITY_RANK[sevOf(b)]);
  const classWord = (i: (typeof items)[number]) => (isDestClass(i.destClass) ? DEST_LABEL[i.destClass].toLowerCase() : 'outside the district');
  const count = (c: DestClass) => items.filter((i) => !i.readded && i.destClass === c).length;
  const mix = [
    count('other') ? `${count('other')} to an unknown outside address (critical)` : '',
    count('personal') ? `${count('personal')} to personal email (high)` : '',
    count('crossDomain') ? `${count('crossDomain')} into another district domain (high)` : '',
    count('partner') ? `${count('partner')} to a partner agency (medium)` : ''
  ].filter(Boolean);
  // A staff mailbox forwarding into the student domain (or the reverse) is not outside the district.
  const crossNote = count('crossDomain') ? ' (or into another of its domains)' : '';
  const subject = one
    ? items[0].readded
      ? `${getBrand().productName}: removed ${kindWord} is back on ${items[0].mailbox.split('@')[0]}`
      : `${getBrand().productName}: external ${kindWord} (${classWord(items[0])}) on ${items[0].mailbox.split('@')[0]}`
    : `${getBrand().productName}: ${items.length} new external forwards/delegates${readded ? ` (${readded} back after removal)` : ''}`;

  const { text, html } = render({
    title: readded ? 'Forwarding or delegates: new external, or back after removal' : 'New external forwarding or delegates',
    lede: (readded
      ? `${readded} forward or delegate${readded === 1 ? '' : 's'} that Warden removed ${readded === 1 ? 'is' : 'are'} back — ` +
        'someone put it back after it was taken off' +
        (readded < items.length ? `, and ${items.length - readded} more now forward mail or grant access OUTSIDE the district${crossNote}.` : '.')
      : `${items.length} mailbox${one ? '' : 'es'} now forward mail or grant access OUTSIDE the ` +
        `district${crossNote} — the mail-exfiltration shape.`) +
      (mix.length > 1 || (mix.length === 1 && !one) ? ` By destination: ${mix.join(', ')}.` : ''),
    blocks: [
      {
        items: sorted.map((i) => {
          const sev = sevOf(i);
          return {
            title: i.mailbox,
            meta: `${sev.toUpperCase()} · ${i.readded ? 'back after removal' : classWord(i)} · ${i.kind} → ${i.target}`,
            detail: i.reasons.join(' · '),
            // The mail palette has no medium; a partner line is drawn muted and says MEDIUM in its meta.
            severity: sev === 'critical' ? ('critical' as const) : sev === 'high' ? ('high' as const) : ('muted' as const)
          };
        })
      },
      {
        note:
          'These survive a password reset. Remove the forward, forwarding address or delegate ' +
          'with Remove on the Forwarding page (it reads the mailbox back to confirm) or from the ' +
          'account-check panel. A shared role mailbox or an assistant can be legitimate, so ' +
          'confirm before removing. A partner agency is usually a working arrangement to confirm. ' +
          'Measure exposure on the same page counts, read-only, how much mail could have been forwarded.'
      }
    ],
    cta: { label: 'Open forwarding watch', href: `${baseUrl}/forwarding` },
    baseUrl
  });
  return { subject, text, html };
}

/** One account in a data-export digest. `decision` is the stored outcome (alert, would_suspend, …). */
export interface ExportDigestEntry {
  mailbox: string;
  decision: string;
  reason: string;
  events: Array<{ what: string; at: Date; ip: string | null }>;
  /** The ACCOUNT_CHECK queued for an ADMIN to review and un-suspend from, when there is one. */
  jobId?: string | null;
  /** Anything else the team must know about this account (e.g. no ADMIN to own the check). */
  note?: string | null;
}

const EXPORT_DECISION_LABEL: Record<string, string> = {
  suspended: 'SUSPENDED',
  failed: 'SUSPEND FAILED',
  refused: 'NOT SUSPENDED (refused)',
  would_suspend: 'WOULD SUSPEND',
  suspend: 'SUSPEND (outcome unknown)',
  alert: 'ALERT'
};

/**
 * The data-export watch's per-run digest: contacts exports/prints and Google Takeout, with what
 * Warden decided for each account, and — whenever it suspended one — how to undo it.
 */
export function exportDigest(entries: ExportDigestEntry[], baseUrl: string): Message {
  const acted = entries.filter((e) => e.decision === 'suspended');
  const failed = entries.filter((e) => e.decision === 'failed');
  const brand = getBrand().productName;
  const who = (e: ExportDigestEntry) => e.mailbox.split('@')[0];
  const subject = failed.length
    ? `${brand}: auto-suspend FAILED after a data export — ${failed.map(who).join(', ')}`
    : acted.length
      ? `${brand}: auto-suspended ${acted.length === 1 ? who(acted[0]) : `${acted.length} accounts`} after a data export`
      : entries.length === 1
        ? `${brand}: data export — ${who(entries[0])} (${EXPORT_DECISION_LABEL[entries[0].decision] ?? entries[0].decision})`
        : `${brand}: ${entries.length} accounts exported data`;

  const lede =
    acted.length || failed.length
      ? `${acted.length} account${acted.length === 1 ? ' was' : 's were'} signed out and suspended automatically` +
        `${failed.length ? `, and ${failed.length} could not be confirmed suspended` : ''}. Review each one below.`
      : `${entries.length} account${entries.length === 1 ? '' : 's'} exported contacts or ran Google Takeout. Nothing was suspended.`;

  const { text, html } = render({
    title: acted.length || failed.length ? 'Accounts suspended after a data export' : 'Data exported from district accounts',
    lede,
    blocks: [
      {
        items: entries.map((e) => ({
          title: `${EXPORT_DECISION_LABEL[e.decision] ?? e.decision}  ${e.mailbox}`,
          meta: e.events
            .slice(0, 8)
            .map((x) => [x.what, fmtTs(x.at), x.ip].filter(Boolean).join(' · '))
            .concat(e.events.length > 8 ? [`… and ${e.events.length - 8} more`] : [])
            .join('  |  '),
          detail:
            e.reason +
            (e.jobId ? ` — account check: ${baseUrl}/jobs/${e.jobId}` : '') +
            (e.note ? ` — ${e.note}` : ''),
          severity:
            e.decision === 'alert'
              ? ('high' as const)
              : ('critical' as const)
        }))
      },
      {
        heading: 'To un-suspend',
        lines: [
          'Open the account check Warden queued for the account (linked above, or Jobs). Review its ' +
            'forwarding, delegates, filters and OAuth grants, and call the person. If the export was ' +
            'not them, reset the password and revoke tokens first. Then an ADMIN uses Un-suspend on ' +
            'that page (it asks you to type the address). The Google Admin console works too: Users → ' +
            'the user → Reactivate.'
        ],
        note:
          'Warden suspends automatically only on a large export or an export by an account already ' +
          'flagged, only staff, never a Workspace admin, and only when the host has enabled it. ' +
          '"Would suspend" means it qualified but the host gate, a cap or alert-only mode stopped it.'
      }
    ],
    cta: { label: 'Open data-export watch', href: `${baseUrl}/exports` },
    baseUrl
  });
  return { subject, text, html };
}

/** One finding in an admin-rights digest (src/lib/admin-audit.ts FindingDraft, as stored). */
export interface AdminDigestFinding {
  kind: string;
  kindLabel: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  principal: string;
  detail: string;
}

/**
 * The admin-rights audit's per-run digest. Sent only when something is new: a CHANGE to who holds
 * admin rights (always), or a standing finding seen for the first time (when notify is on).
 */
export function adminAuditDigest(
  o: {
    changes: AdminDigestFinding[];
    standing: AdminDigestFinding[];
    tiers: Record<1 | 2 | 3 | 4, number>;
    /** Anything the team must know about this run's completeness (a token log that could not be read). */
    notes?: string[];
  },
  baseUrl: string
): Message {
  const brand = getBrand().productName;
  const sev = (s: AdminDigestFinding['severity']): Severity => (s === 'critical' ? 'critical' : s === 'high' ? 'high' : 'muted');
  const newSuper = o.changes.filter((c) => c.kind === 'new-super');
  const subject = newSuper.length
    ? `${brand}: NEW super admin — ${newSuper.map((c) => c.principal.split('@')[0]).join(', ')}`
    : o.changes.length
      ? `${brand}: ${o.changes.length} change${o.changes.length === 1 ? '' : 's'} to Workspace admin rights`
      : o.standing.length
        ? `${brand}: ${o.standing.length} new admin-rights finding${o.standing.length === 1 ? '' : 's'}`
        : `${brand}: admin-rights audit needs attention`;
  const item = (f: AdminDigestFinding) => ({
    title: `${f.kindLabel} — ${f.principal}`,
    detail: f.detail,
    severity: sev(f.severity)
  });
  const blocks: Block[] = [];
  if (o.changes.length) {
    blocks.push({
      heading: 'Changes since the last run',
      items: o.changes.map(item),
      note:
        'If nobody on the team made a change listed here, treat it as an intrusion: granting a role is how an ' +
        'attacker keeps access after a password reset. Warden reports roles; it never changes them — remove a ' +
        'role in the Admin console (Account → Admin roles).'
    });
  }
  if (o.standing.length) {
    blocks.push({ heading: 'New standing findings', items: o.standing.map(item) });
  }
  blocks.push({
    rows: [
      ['Super admins (tier 1)', String(o.tiers[1])],
      ['Tier 2 — whole-org settings', String(o.tiers[2])],
      ['Tier 3 — whole-org users & data', String(o.tiers[3])],
      ['Tier 4 — scoped or read-only', String(o.tiers[4])]
    ],
    note: (o.notes ?? []).join(' ') || undefined
  });
  const { text, html } = render({
    title: o.changes.length ? 'Workspace admin rights changed' : o.standing.length ? 'New admin-rights findings' : 'Admin-rights audit',
    lede: o.changes.length
      ? `${o.changes.length} change${o.changes.length === 1 ? '' : 's'} to who holds Google Workspace admin roles since the last audit run.`
      : o.standing.length
        ? `The admin-rights audit found ${o.standing.length} new standing condition${o.standing.length === 1 ? '' : 's'} worth a look. Each is emailed once.`
        : (o.notes ?? []).join(' ') || 'The admin-rights audit has something to report.',
    blocks,
    cta: { label: 'Open admin rights', href: `${baseUrl}/admins` },
    baseUrl
  });
  return { subject, text, html };
}

/** New staff phish reports found by an ingest run. */
export function reportDigest(
  o: {
    created: number;
    campaigns: Array<{ subject: string; sender: string | null; count: number; hosts: string[] }>;
    suppressed: number;
  },
  baseUrl: string
): Message {
  const worst = o.campaigns[0];
  const subject =
    o.campaigns.length === 1 && worst
      ? `${getBrand().productName}: ${o.created} new phish report${o.created === 1 ? '' : 's'} — ${worst.subject.slice(0, 60)}`
      : `${getBrand().productName}: ${o.created} new phish reports across ${o.campaigns.length} campaigns`;

  const { text, html } = render({
    title: `${o.created} new phish report${o.created === 1 ? '' : 's'}`,
    lede:
      `Staff reported ${o.created} message${o.created === 1 ? '' : 's'} since the last run` +
      (o.suppressed ? `, and ${o.suppressed} more matched the known-good list and were filed automatically.` : '.'),
    blocks: [
      {
        heading: 'Grouped by campaign',
        items: o.campaigns.map((c) => ({
          title: `${c.count} ×  ${c.subject}`,
          meta: [c.sender, c.hosts.map(defangUrl).join(', ')].filter(Boolean).join('  ·  '),
          severity: c.count >= 5 ? ('critical' as const) : ('high' as const)
        }))
      },
      {
        note:
          'A report is a person saying “this looks wrong”, not a confirmed finding. ' +
          'Payload hosts are shown defanged and are deliberately not clickable.'
      }
    ],
    cta: { label: 'Triage reports', href: `${baseUrl}/reports` },
    baseUrl
  });
  return { subject, text, html };
}

/** New Alert Center alerts worth waking someone for. */
export function alertDigest(
  o: {
    items: Array<{ type: string; who: string; detail: string; severity: Severity }>;
    autoFiled: number;
    total: number;
    /**
     * How many of the items are Google tenant-admin alerts (Settings → Alerts → "Always email these
     * alert types"). They lead the list, and the subject says so: these hand over the whole tenant.
     */
    tenantAdmin?: number;
    /** Alerts worth emailing that were left out of this email to keep it short (never a tenant-admin one). */
    more?: number;
  },
  baseUrl: string
): Message {
  const kinds = [...new Set(o.items.map((i) => i.type))];
  const admin = o.tenantAdmin ?? 0;
  const more = Math.max(0, Math.floor(o.more ?? 0));
  const subject =
    (admin ? `${getBrand().productName}: TENANT-ADMIN ALERT — ` : `${getBrand().productName}: `) +
    (o.items.length === 1 && !more
      ? `${o.items[0].type} — ${o.items[0].who}`
      : `${o.items.length + more} new alerts (${kinds.slice(0, 2).join(', ')}${kinds.length > 2 ? '…' : ''})`);

  const { text, html } = render({
    title: `${o.items.length + more} new alert${o.items.length + more === 1 ? '' : 's'} need a look`,
    lede:
      (admin
        ? `${admin} ${admin === 1 ? 'is a Google tenant-admin alert' : 'are Google tenant-admin alerts'} (an admin granted, an SSO or ` +
          'admin-console setting changed, a domain-wide export…), emailed whatever severity Google gave ' +
          `${admin === 1 ? 'it' : 'them'}. If nobody on the team made the change, treat it as a takeover of the account that did. `
        : '') +
      `Google raised ${o.total} alert${o.total === 1 ? '' : 's'} since the last run. ` +
      (o.autoFiled
        ? `${o.autoFiled} were sign-ins from known residential or carrier networks and were filed automatically; the rest are below.`
        : 'These are the ones that were not filed automatically.'),
    blocks: [
      {
        items: o.items.map((i) => ({
          title: `${i.type} — ${i.who}`,
          detail: i.detail,
          severity: i.severity
        }))
      },
      ...(more
        ? [{ lines: [`…and ${more} more alert${more === 1 ? '' : 's'} not listed here — see the Alerts page.`] }]
        : []),
      {
        note:
          'Gmail’s own “Report phishing” forwards nothing to anybody — it raises an alert ' +
          'and that is the entire record, which is why these never reach a report mailbox.'
      }
    ],
    cta: { label: 'Open alerts', href: `${baseUrl}/alerts` },
    baseUrl
  });
  return { subject, text, html };
}

export function sweepNotice(
  o: { operator: string; query: string; trashed: number; mailboxes: number; domain: string },
  baseUrl: string
): Message {
  const { text, html } = render({
    title: `Sweep trashed ${o.trashed} messages`,
    lede: `${o.operator} ran a sweep against ${o.domain}.`,
    blocks: [
      {
        rows: [
          ['Query', o.query],
          ['Domain', o.domain],
          ['Trashed', `${o.trashed} messages across ${o.mailboxes} mailboxes`]
        ]
      },
      {
        note:
          'Messages went to Trash, not permanent delete — recoverable, and kept as evidence. ' +
          'A verification job was queued automatically; verification is part of the operation, ' +
          'not a follow-up someone might skip.'
      }
    ],
    cta: { label: 'Open jobs', href: `${baseUrl}/jobs` },
    baseUrl
  });
  return { subject: `${getBrand().productName}: sweep trashed ${o.trashed} messages (${o.domain})`, text, html };
}

export function verifyAlert(
  o: { query: string; survivors: number; domain: string; inconclusive?: boolean },
  baseUrl: string
): Message {
  // An inconclusive verify must be as loud as a failed one. Silence from this mailer is
  // the signal that a sweep was confirmed clean, so a run that could not check anything
  // cannot be allowed to look the same as one that checked and found nothing.
  if (o.inconclusive) {
    const { text, html } = render({
      title: 'A sweep could NOT be verified',
      lede: 'Post-sweep verification did not complete, so nothing about this sweep is confirmed.',
      blocks: [
        { rows: [['Query', o.query], ['Domain', o.domain], ['Rows parsed before it stopped', String(o.survivors)]] },
        {
          note:
            'This is not a clean result and must not be read as one. GAM exited early or was ' +
            'killed at the scan timeout, which produces an empty result indistinguishable from ' +
            '"nothing survived". Re-run the verify before closing the incident. A bulk sweep ' +
            'once reported success while a copy sat unlabelled outside the Inbox.'
        }
      ],
      cta: { label: 'Open jobs', href: `${baseUrl}/jobs` },
      baseUrl
    });
    return { subject: `${getBrand().productName}: sweep NOT VERIFIED — check did not complete (${o.domain})`, text, html };
  }

  const { text, html } = render({
    title: `${o.survivors} messages survived a sweep`,
    lede: 'Post-sweep verification found copies still present outside Trash.',
    blocks: [
      { rows: [['Query', o.query], ['Domain', o.domain], ['Remaining', String(o.survivors)]] },
      {
        note:
          'This is why every sweep verifies. A bulk sweep once reported success while a copy ' +
          'sat unlabelled outside the Inbox. Investigate before closing the incident.'
      }
    ],
    cta: { label: 'Open jobs', href: `${baseUrl}/jobs` },
    baseUrl
  });
  return { subject: `${getBrand().productName}: ${o.survivors} messages SURVIVED a sweep (${o.domain})`, text, html };
}

export function scanFailure(error: string, baseUrl: string): Message {
  const { text, html } = render({
    title: 'Scheduled scan failed',
    lede: 'The scheduled sign-in risk scan did not complete.',
    blocks: [
      { pre: error },
      {
        note:
          'No baselines were updated and no flags were raised for this window. If GAM ' +
          'authentication has expired, every scope, sweep and ingest is affected too.'
      }
    ],
    cta: { label: 'Open console', href: baseUrl },
    baseUrl
  });
  return { subject: `${getBrand().productName}: scheduled sign-in scan FAILED`, text, html };
}

/** One watchdog condition, already worded (src/lib/health.ts conditionTitle / conditionFact / conditionAdvice). */
export interface WatchdogNoticeItem {
  title: string;
  fact: string;
  advice?: string;
  severity: Severity;
}

/**
 * The watchdog's email (src/lib/watchdog.ts): the scheduler stopped or hung, a job stuck, overdue or
 * failing run after run — or, with `state: 'cleared'`, that those problems are over. One email per
 * pass lists every condition that started (or cleared) in it, so a Google outage that fails ten jobs
 * at once is one email, not ten. It is sent once per start and once per clear, never every minute.
 */
export function watchdogNotice(
  state: 'started' | 'cleared',
  items: WatchdogNoticeItem[],
  scheduler: Array<[string, string]>,
  baseUrl: string
): Message {
  const p = getBrand().productName;
  const first = items[0]?.title ?? 'scheduler health';
  const more = items.length > 1 ? ` (+${items.length - 1} more)` : '';
  const started = state === 'started';
  const { text, html } = render({
    title: started ? `${p} may have gone quiet` : 'Scheduler problem cleared',
    lede: started
      ? `The watchdog found ${items.length === 1 ? 'a problem' : `${items.length} problems`} with ${p}'s scheduled jobs. ` +
        'Until this clears, a page that looks calm or unchanged means "not checked", not "all clear".'
      : `${items.length === 1 ? 'This problem has' : 'These problems have'} cleared.`,
    blocks: [
      {
        items: items.map((i) => ({
          title: i.title,
          detail: i.advice ? `${i.fact} ${i.advice}` : i.fact,
          severity: started ? i.severity : 'ok'
        }))
      },
      ...(scheduler.length ? [{ heading: 'Scheduler', rows: scheduler }] : []),
      {
        note: started
          ? 'You get one email when each problem starts and one when it clears. This email went through the same Google relay as every other alert; if it was late, set an outside heartbeat under Settings → Health.'
          : 'Check the pages these jobs feed: anything that arrived while they were not running is processed on their next run.'
      }
    ],
    cta: { label: 'Open scheduler health', href: `${baseUrl}/jobs#health` },
    baseUrl
  });
  return { subject: started ? `${p}: ${first}${more}` : `${p}: cleared — ${first}${more}`, text, html };
}

/** One kind of open work in the daily digest (src/lib/open-work-digest.ts). */
export interface OpenWorkDigestGroup {
  label: string;
  items: Array<{ title: string; who: string | null; waited: string; owner: string; href: string; red: boolean }>;
  /** Overdue items of this kind left out of the email to keep it short (all are on /queue). */
  more: number;
}

/**
 * The daily "needs a human" digest: every item on /queue past its SLA, grouped by kind, oldest first,
 * with how long it has waited and who has it. Sent once a day and only when something is overdue.
 */
export function openWorkDigest(
  o: { total: number; groups: OpenWorkDigestGroup[]; unreadable: string[] },
  baseUrl: string
): Message {
  const p = getBrand().productName;
  const kinds = o.groups.length;
  const { text, html } = render({
    title: `${o.total} item${o.total === 1 ? ' has' : 's have'} waited too long for a person`,
    lede:
      `These are past the time Settings → Open work allows for their kind${kinds > 1 ? ` (${kinds} kinds)` : ''}. ` +
      'Each one is a detector saying "a person needs to look at this" — and nobody has closed it. ' +
      'Take one on the Needs a human page so the team can see it is being worked.',
    blocks: [
      ...o.groups.map((g) => ({
        heading: `${g.label} (${g.items.length + g.more})`,
        items: g.items.map((i) => ({
          title: i.title,
          meta: [i.who, `waited ${i.waited}`, `owner: ${i.owner}`].filter(Boolean).join('  ·  '),
          detail: i.href,
          severity: (i.red ? 'critical' : 'high') as Severity
        })),
        ...(g.more ? { note: `…and ${g.more} more of this kind on the Needs a human page.` } : {})
      })),
      ...(o.unreadable.length
        ? [{
            heading: 'Not checked',
            lines: [`Could not read: ${o.unreadable.join(', ')}. Items of these kinds are NOT in this email — open the Needs a human page.`]
          }]
        : []),
      { note: 'Sent once a day, only when something is overdue. Turn it off or change the hour under Settings → Open work.' }
    ],
    cta: { label: 'Open the Needs a human page', href: `${baseUrl}/queue` },
    baseUrl
  });
  return { subject: `${p}: ${o.total} item${o.total === 1 ? '' : 's'} overdue for a person`, text, html };
}

export function reportsQuietNotice(addresses: string, recentDays: number, baseUrl: string): Message {
  const { text, html } = render({
    title: 'No phish reports are arriving',
    lede:
      `Nothing has landed in the report queue in ${recentDays} days, though this district ` +
      'normally reports steadily. The scheduled scan is running fine — it is just matching nothing, ' +
      'which usually means reports are no longer reaching where Warden looks.',
    blocks: [
      {
        heading: 'Check, in order',
        items: [
          { title: 'The report address', meta: addresses || '(none set)', detail: 'Is it spelled correctly, and is it a real user mailbox (not a group or alias)?' },
          { title: 'The Phish Alert Button', detail: 'Does it still forward to that address?' },
          { title: 'Settings → Reports', detail: 'Confirm the address matches where staff actually forward.' }
        ]
      },
      { note: 'This is a volume check, not an error — a genuinely quiet week will also trip it. Dismiss it if staff simply had nothing to report.' }
    ],
    cta: { label: 'Open reports', href: `${baseUrl}/reports` },
    baseUrl
  });
  return { subject: `${getBrand().productName}: no phish reports arriving — check the report address`, text, html };
}

/**
 * A sign-in verification that resolved CLEAN — the all-clear, shown with the receipts that
 * make it clean: what the person answered, where the verification email ended up, and what the
 * account scan found (nothing). A clean verdict that shows no evidence is not worth sending.
 */
export function signInVerifiedClear(
  o: { mailbox: string; signInTs: string; network: string; replyLine: string; emailState: string; scanLine: string },
  baseUrl: string
): Message {
  const { text, html } = render({
    title: 'Sign-in verified — all clear',
    lede: `${o.replyLine} The account shows none of the takeover persistence this check looks for.`,
    blocks: [
      { rows: [['Mailbox', o.mailbox], ['Sign-in', o.signInTs], ['Network', o.network]] },
      {
        heading: 'What was checked',
        items: [
          { title: o.replyLine, severity: 'ok' },
          { title: `Verification email: ${o.emailState}`, severity: 'ok' },
          { title: `Account scan: ${o.scanLine}`, severity: 'ok' }
        ]
      },
      { note: 'No action needed. This is the clean result, shown with the evidence behind it.' }
    ],
    cta: { label: 'Open sign-in risk', href: `${baseUrl}/risk` },
    baseUrl
  });
  return { subject: `${getBrand().productName}: sign-in verified clear — ${o.mailbox.split('@')[0]}`, text, html };
}

/**
 * A sign-in verification that could NOT be confirmed either way — nobody answered and the
 * account scan did not complete, so "clean" cannot be claimed. Lower severity than the takeover
 * alarm, but surfaced rather than swallowed, because silence from this mailer is the signal
 * that a sign-in was confirmed safe.
 */
export function signInNeedsReview(
  o: { mailbox: string; signInTs: string; network: string; reason: string; replyExcerpt?: string | null },
  baseUrl: string
): Message {
  const { text, html } = render({
    title: 'Sign-in needs review',
    lede: o.reason,
    blocks: [
      { rows: [['Mailbox', o.mailbox], ['Sign-in', o.signInTs], ['Network', o.network]] },
      {
        heading: 'What to do',
        items: [
          { title: 'Confirm with the person whether this sign-in was them', severity: 'high' },
          { title: 'Run a full account check (filters, forwarding, delegates, OAuth grants)', severity: 'high' }
        ]
      },
      ...(o.replyExcerpt ? [{ heading: 'Their reply', lines: [o.replyExcerpt] }] : [])
    ],
    cta: { label: 'Open sign-in risk', href: `${baseUrl}/risk` },
    baseUrl
  });
  return { subject: `${getBrand().productName}: sign-in needs review — ${o.mailbox.split('@')[0]}`, text, html };
}

export function welcomeNotice(
  o: { email: string; displayName: string; role: string; invitedBy: string },
  baseUrl: string
): Message {
  const ROLE: Record<string, string> = {
    ANALYST: 'Analyst — read only. You can scope, triage and review, but not sweep mail.',
    RESPONDER: 'Responder — you can execute sweeps, after previewing exactly what they touch.',
    ADMIN: 'Admin — full access, including settings and user management.'
  };
  const brand = getBrand().productName;
  const { text, html } = render({
    title: `Your ${brand} account`,
    lede: `${o.invitedBy} created a ${brand} account for you.`,
    blocks: [
      { rows: [['Console', baseUrl], ['Sign in as', o.email], ['Role', ROLE[o.role] ?? o.role]] },
      {
        lines: [
          `Your password is not in this email. ${o.invitedBy} will pass it to you another way — ` +
            'this console can delete mail across every mailbox in the district, so its credentials ' +
            'do not travel by email.',
          // S5: this used to say "change it once you have signed in" when there was no way to.
          'That password works for your first sign-in only: the console will ask you to choose ' +
            `your own (at least 12 characters) before it shows you anything else, so ${o.invitedBy} ` +
            'will not know it. You can change it again at any time from "Change password" in the sidebar.'
        ],
        note: `If you were not expecting this, contact ${o.invitedBy} directly and do not sign in.`
      }
    ],
    cta: { label: `Open ${brand}`, href: baseUrl },
    baseUrl
  });
  return { subject: `Your ${brand} account`, text, html };
}

export function passwordResetNotice(o: { email: string; resetBy: string }, baseUrl: string): Message {
  const brand = getBrand().productName;
  const { text, html } = render({
    title: `Your ${brand} password was reset`,
    lede: `${o.resetBy} reset the password on your ${brand} account (${o.email}).`,
    blocks: [
      { rows: [['Console', baseUrl]] },
      {
        lines: [
          `The new password is not in this email; ${o.resetBy} will pass it to you another way. ` +
            'Any existing sessions were signed out. You will be asked to choose your own password ' +
            'when you next sign in.'
        ],
        note: `If you did not expect this, contact ${o.resetBy}. A reset you did not request is worth asking about.`
      }
    ],
    cta: { label: `Open ${brand}`, href: baseUrl },
    baseUrl
  });
  return { subject: `Your ${brand} password was reset`, text, html };
}
