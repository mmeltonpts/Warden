/**
 * Settings live in the database and the Settings UI — see CLAUDE.md.
 *
 * `.env` carries three bootstraps only: DATABASE_URL, SESSION_SECRET, WARDEN_MASTER_KEY.
 * Anything an operator might plausibly want different is a row here with a form field.
 *
 * Sensitive values are encrypted at rest (AES-256-GCM, src/lib/crypto.ts) and are never
 * sent to the browser in plaintext — the Settings page renders them masked.
 *
 * THE ONE EXCEPTION: WARDEN_ALLOW_DESTRUCTIVE is not here and must never be. It gates
 * district-wide mail deletion and lives in a root-owned systemd drop-in, so a stolen
 * session cannot flip it. See destructiveAllowed() at the bottom.
 */
import type { PrismaClient } from '@prisma/client';
import { DEFAULT_PROTECTED_SUBJECTS, type GamSettings } from './gam';
import { enforceSweepProtections, withoutLockedSweepSettings, staffDomainChangeReason } from './sweep-gate';
import { encryptFields, decryptFields, maskFields } from './crypto';
import { KB4_DEFAULTS, type Kb4Settings } from './knowbe4';
import { MAIL_DEFAULTS, type MailSettings, setBrand } from './mailer';
import { DEFAULT_WATCH } from './remote-tools';

export interface WardenSettings extends GamSettings {
  districtIpPrefix: string;
  consoleUrl: string;
  theme: string;
  timezone: string;
  /**
   * Branding, so a district running its own Warden can make the console and every
   * notification read as theirs rather than as "Warden". All UI-settable; nothing here is
   * hardcoded. `productName` names the tool in its own operator notifications and chrome;
   * `orgName` is the district/organisation; `senderName` is the name staff see on the
   * sign-in verification mail (its `{sender}` placeholder and default signature).
   */
  branding: {
    productName: string;
    tagline: string;
    orgName: string;
    senderName: string;
    /** Optional logo as a data: URI (PNG/JPEG/GIF/WebP). Embedded as an inline CID image in
     *  the HTML notifications — not a hosted URL, which mail clients block and which leaks a
     *  tracking pixel. Blank means the text wordmark is used. */
    logo: string;
  };
  reports: { addresses: string; lookbackDays: number; autoIncident: boolean };
  schedule: {
    alertsMinutes: number;
    reportsMinutes: number;
    loginScanMinutes: number;
    knowbe4Minutes: number;
    notifyOnNewReports: boolean;
    notifyOnNewAlerts: boolean;
    notifySeverities: string;
    stuckAfterMinutes: number;
    feedsMinutes: number;
    huntMinutes: number;
    quarantineMinutes: number;
    falconMinutes: number;
    verifyMinutes: number;
    studentVpnMinutes: number;
    oauthGrantsMinutes: number;
    forwardWatchMinutes: number;
    exfilWatchMinutes: number;
    retentionMinutes: number;
    updateCheckMinutes: number;
    flagScanMinutes: number;
  };
  retention: {
    loginEventDays: number;
    riskFlagBenignDays: number;
    reportBodyDays: number;
    studentNoticeDays: number;
  };
  feeds: {
    enabled: boolean;
    abuseChAuthKey: string;
    urlhaus: boolean;
    threatfox: boolean;
    openphish: boolean;
    retentionDays: number;
  };
  hunt: {
    senderWindowDays: number;
  };
  quarantine: {
    notify: boolean;
  };
  sweep: {
    notifyUsers: boolean;
    helpdesk: string;
    notifySubject: string;
    notifyBody: string;
  };
  signinVerify: {
    enabled: boolean;
    replyMailbox: string;
    minScore: number;
    onlyVpnOrForeign: boolean;
    cooldownDays: number;
    checkMinutes: string;
    helpdesk: string;
    subject: string;
    body: string;
    /** When a verification resolves, scan the account for takeover persistence (forwarding,
     *  delegates, mail-capable OAuth grants) to back the verdict with receipts. */
    scanAccount: boolean;
    /** Email the team an all-clear (with the scan receipts) when a verification resolves clean. */
    notifyOnClear: boolean;
    /** Email the team a needs-review when a verification cannot be confirmed either way. */
    notifyOnReview: boolean;
  };
  /**
   * Proactive account scan of newly-flagged sign-ins. The verification flow only scans the
   * narrow slice it emails (staff, VPN/foreign, above threshold, outside cooldown); this scans
   * every NEW flag so a flagged account arrives in /risk already checked for forwarding,
   * delegates and mail-capable OAuth grants — instead of a responder running the account check
   * by hand on each one.
   */
  flagScan: {
    enabled: boolean;
    minScore: number;     // 0 = use riskFlagThreshold
    maxPerRun: number;    // cap on GAM load per run
    scanStudents: boolean;
    notify: boolean;
    /** Close a NEW flag as BENIGN once its auto-scan is clean and no verification is pending. */
    autoCloseClean: boolean;
  };
  studentVpn: {
    enabled: boolean;
    buildingAdmins: string;
    schoolHoursOnly: boolean;
    utcOffsetMinutes: number;
    schoolDays: string;
    schoolWindow: string;
    noticeSubject: string;
    noticeBody: string;
  };
  sound: {
    enabled: boolean;
    alertSeverities: string;
    falcon: boolean;
    falconSeverities: string;
    tone: string;
    volume: number;
    repeatSeconds: number;
    pollSeconds: number;
  };
  crowdstrike: {
    enabled: boolean;
    cloud: string;
    clientId: string;
    clientSecret: string;
    minSeverity: string;
    notify: boolean;
    watchTools: string;
    bannedTools: string;
    approvedTools: string;
  };
  oauthWatch: {
    enabled: boolean;
    lookbackHours: number;
    scanStudents: boolean;
    notify: boolean;
    allowClientIds: string[];
    allowNames: string[];
  };
  forwardWatch: {
    enabled: boolean;
    scanStudents: boolean;
    notify: boolean;
  };
  exfilWatch: {
    enabled: boolean;
    windowHours: number;
    maxMessages: number;
    maxExternal: number;
    maxMailboxes: number;
    notify: boolean;
  };
  updates: {
    checkEnabled: boolean;
    repo: string;
    includePrerelease: boolean;
  };
  alerts: {
    enabled: boolean;
    types: string;
    excludeTypes: string;
    lookbackDays: number;
    fetchBodies: boolean;
    rdapEnabled: boolean;
    residentialOrgs: string;
    anonymizerOrgs: string;
    benignNetworks: string;
  };
  baselineWindowDays: number;
  scanLookbackHours: number;
  scanStudentSignIns: boolean;
  homeCountries: string;
  riskFlagThreshold: number;
  ai: { enabled: boolean; engine: string; command: string[]; timeoutSeconds: number; assistantAccess: string };
  knowbe4: Kb4Settings;
  mail: MailSettings;
}

export const DEFAULTS: WardenSettings = {
  gamPath: '/opt/gam7/gam',
  // Blank until the first-run setup wizard fills them in. Nothing scheduled runs while
  // setup is unfinished, so an empty domain is never handed to GAM.
  domains: { staff: '', students: '' },
  maxToTrashPerMailbox: 25,
  // Label put on everything a sweep trashes. Blank disables.
  sweepWarningLabel: '⚠ PHISHING — DO NOT OPEN',
  scanTimeoutSeconds: 1800,
  protectedSubjects: DEFAULT_PROTECTED_SUBJECTS,
  protectInternalSenders: true,
  districtIpPrefix: '',
  consoleUrl: '',
  theme: 'warden',
  // Blank means render in the host VM's own zone, which on a district box is already local.
  // Set an IANA zone (e.g. America/Chicago) to pin it regardless of the server clock.
  timezone: '',
  // Defaults reproduce the historic hardcoded strings exactly, so an install that never
  // touches this section looks and reads exactly as before. A district sets these in the UI.
  branding: {
    productName: 'Warden',
    tagline: 'incident response',
    orgName: '',
    senderName: 'District Security',
    logo: ''
  },
  reports: {
    // The mailboxes your Phish Alert Button (or staff) forward suspected phish to. Adding
    // phisher.knowbe4.com reconstructs history from staff Sent folders if the PAB was
    // ever pointed only at KnowBe4.
    addresses: '',
    lookbackDays: 7,
    autoIncident: false
  },
  schedule: {
    // A timer fires every couple of minutes and tick.ts runs only what is due. These are
    // the intervals it checks against, in minutes.
    //
    // Alerts are cheap: one API call, no per-mailbox scan, so they can be polled hard.
    alertsMinutes: 5,
    // Reports are expensive: GAM walks every mailbox in the domain regardless of how
    // narrow the query is, so this is minutes-to-tens-of-minutes of work each time.
    reportsMinutes: 30,
    loginScanMinutes: 180,
    knowbe4Minutes: 720,
    notifyOnNewReports: true,
    notifyOnNewAlerts: true,
    // Which alert severities are worth an email. Everything is still stored and visible.
    notifySeverities: 'HIGH',
    // A run that claims to be in progress for longer than this had its process killed.
    stuckAfterMinutes: 90,
    feedsMinutes: 360,
    // The hunt scopes the domain through GAM, so it is expensive. Twice a day is plenty
    // for indicators that are days or weeks old; live detection is the ingests job.
    huntMinutes: 720,
    // The Gmail delivery log lags delivery by minutes, so polling faster than this buys nothing.
    quarantineMinutes: 10,
    falconMinutes: 5,
    // Sends new verification emails and re-checks sent ones for a reply or deletion. Must be
    // frequent, because the deletion check only means something within minutes of delivery.
    verifyMinutes: 2,
    // Routes new student VPN sign-ins to building admins. The queue is reviewed by a human,
    // so it does not need to be fast; hourly keeps the queue current without noise.
    studentVpnMinutes: 60,
    // Watches the Admin OAuth token log for new mail-capable grants. Off unless oauthWatch
    // is enabled; 60 min keeps it current — a grant is persistence, not a live-seconds race.
    oauthGrantsMinutes: 60,
    // Tenant-wide forwarding/delegate audit. Heavy (one GAM pass over every mailbox), so it
    // runs daily by default and only when forwardWatch is enabled.
    forwardWatchMinutes: 1440,
    // Checks the sent mail of already-flagged mailboxes for a blast. Cheap (only a handful of
    // mailboxes), so it can run often; off unless exfilWatch is enabled.
    exfilWatchMinutes: 30,
    // How often the PII retention prune runs. Daily is ample; it does nothing unless a
    // retention period below is set.
    retentionMinutes: 1440,
    // How often to ask GitHub whether a newer Warden has shipped. Daily is plenty and does
    // nothing unless the update check below is turned on. 0 disables.
    updateCheckMinutes: 1440,
    // How often to auto-scan NEW sign-in risk flags for takeover persistence. Does nothing
    // unless flagScan.enabled is on.
    flagScanMinutes: 10
  },
  retention: {
    // PII minimisation. 0 = keep indefinitely (default, so an upgrade never surprise-deletes).
    // Set a period to time-box each table. loginEventDays should be >= your baseline window
    // (schedule/baselineWindowDays) or scoring loses history. See prunePii in src/lib/retention.ts.
    loginEventDays: 0,
    riskFlagBenignDays: 0,
    reportBodyDays: 0,
    studentNoticeDays: 0
  },
  feeds: {
    // Public threat feeds. These are URL-heavy, and Gmail cannot match a domain inside
    // a message body — so they are matched LOCALLY against payload hosts Warden has already
    // extracted, never turned into Gmail searches.
    enabled: false,
    // abuse.ch requires a free Auth-Key for URLhaus and ThreatFox. Register at auth.abuse.ch.
    abuseChAuthKey: '',
    urlhaus: true,
    threatfox: true,
    openphish: true,
    // Feeds go stale fast; an indicator nobody has seen in months is noise.
    retentionDays: 30
  },
  crowdstrike: {
    // Read-only pull of Falcon alerts. Off until a key exists.
    enabled: false,
    // us-1 | us-2 | eu-1 | us-gov-1 | us-gov-2 — must match the console the key came from.
    cloud: 'us-1',
    clientId: '',
    clientSecret: '',
    // Informational is ~80% of alerts on this tenant. Kept only if it hits an indicator.
    minSeverity: 'Low',
    notify: true,
    // Remote-access tools to inventory. Legitimate software, so no detection fires on them;
    // the control is knowing which are approved and flagging the rest.
    watchTools: DEFAULT_WATCH,
    bannedTools: 'ScreenConnect, ConnectWise',
    // Empty on purpose: approving a remote-access tool is a decision for the district.
    approvedTools: ''
  },
  oauthWatch: {
    // Watches the Admin OAuth token log for NEW grants that can read or change mail. Off by
    // default: the first scan surfaces every mail client staff already use, which the operator
    // allow-lists once (by client ID) before this becomes quiet. It is the token-takeover
    // detector the Sept/Oct incidents showed a mailbox sweep cannot provide.
    enabled: false,
    // How far back the first run looks; after that an internal cursor advances each run. Kept
    // short so enabling it does not flag months of historical grants in one batch.
    lookbackHours: 2,
    // Staff only by default. Students authorize ed-tech apps constantly; include them only if
    // you intend to triage that volume.
    scanStudents: false,
    notify: true,
    // The TRUSTWORTHY allow-list: exact OAuth client IDs. An app can rename itself "Outlook",
    // but it cannot forge another app's client ID. Add the ones you recognise (your mail
    // clients, your own GAM service project) — the flag rows show the client ID to copy.
    allowClientIds: [],
    // A convenience allow-list by app-name substring (case-insensitive). Spoofable, so treat a
    // name match as triage help, never proof. Seeded with common mail clients.
    allowNames: [
      'Apple', 'iOS', 'macOS', 'Mac OS', 'Thunderbird', 'Microsoft Outlook', 'Outlook',
      'Mimestream', 'Spark', 'Mailspring', 'eM Client', 'Airmail'
    ]
  },
  forwardWatch: {
    // A scheduled tenant-wide audit of auto-forwarding, registered forwarding addresses and
    // delegates — the BEC persistence that survives a password reset. Off by default: it is a
    // heavy GAM pass over every mailbox. An EXTERNAL destination (outside the district) is the
    // exfil signal and lands in the review queue; internal items are recorded but not alarmed.
    enabled: false,
    // Staff only by default. Students add ~6,000 mailboxes to an already heavy pass.
    scanStudents: false,
    notify: true
  },
  exfilWatch: {
    // Checks the SENT mail of already-flagged mailboxes (open sign-in risk, new mail-capable
    // OAuth grant, new external forward) for a blast — a flagged account now sending in bulk is
    // the active-exfil/BEC shape. Cheap because it only looks at a handful of mailboxes; the
    // finding lands in the /risk queue. Off by default.
    enabled: false,
    // How far back each check looks at sent mail.
    windowHours: 6,
    // Sent-message count in the window that counts as a blast.
    maxMessages: 50,
    // Distinct external recipients in the window that counts as a blast.
    maxExternal: 25,
    // Safety cap on how many suspect mailboxes one run will probe.
    maxMailboxes: 50,
    notify: true
  },
  signinVerify: {
    // A "was this you?" email to staff after a risky VPN or foreign sign-in. Off until a
    // reply mailbox is set, because a verification with nowhere to reply is pointless.
    enabled: false,
    // A mailbox GAM can read (a user or shared mailbox, not a bare Group). Replies land here
    // and Warden matches them back by the code in the subject.
    replyMailbox: '',
    // 0 means "track the risk flag threshold" (the documented default). A specific positive
    // number overrides it to email only stronger flags. Resolved in scripts/verify-signins.ts.
    minScore: 0,
    onlyVpnOrForeign: true,
    // Do not re-ask the same person about the same network within this many days.
    cooldownDays: 30,
    // When to re-check the mailbox after sending, in minutes. A verification resolves (and its
    // outcome email is sent) on a decisive reply, or at the last check if nothing was found.
    // Set a single value like "5" to scan once and close after five minutes.
    checkMinutes: '5, 15, 30',
    helpdesk: 'the help desk',
    subject: 'Security alert: verify your recent sign-in',
    body: [
      'Hi {name},',
      '',
      'This is an automated security check from {org} IT. Our monitoring saw a sign-in to your',
      'district account that did not match your usual pattern, and we want to confirm it was you.',
      'You do not need to do anything else to your account right now.',
      '',
      'The sign-in we are asking about:',
      '  When:  {when}',
      '  Where: {where}',
      '',
      '"Where" is our best guess from the network the sign-in came through, not a street address,',
      'so it can look unfamiliar even when it was you. A VPN, a phone on cellular data, or being',
      'away from the building will all change it, and the name shown is often the internet company,',
      'not a place. If this looks like something you did, it is fine.',
      '',
      'Was this you?',
      '  - If YES: reply to this message with the word YES. That is all — nothing changes.',
      '  - If NO:  reply with NO, then contact {helpdesk} right away so we can secure your account.',
      '            Your password may need to be changed.',
      '',
      'How to tell this message is really from us and not a scam:',
      '  - We will never ask for your password, and never ask you to click a link to confirm a',
      '    sign-in. This email has no links on purpose.',
      '  - If you are unsure it is genuine, do not reply — contact {helpdesk} using details you',
      '    already have, and ask about reference {code}.',
      '',
      'Reply address: {reply}',
      '',
      '— {sender}'
    ].join('\n'),
    scanAccount: true,
    notifyOnClear: true,
    notifyOnReview: true
  },
  // Off by default in the product; a district turns it on. Scans NEW sign-in risk flags for
  // takeover persistence so flagged accounts arrive pre-checked instead of scanned by hand.
  flagScan: {
    enabled: false,
    minScore: 0,
    maxPerRun: 25,
    scanStudents: false,
    notify: true,
    // Off by default: closing flags without a person is a district decision.
    autoCloseClean: false
  },
  studentVpn: {
    // Queue student VPN/relay sign-ins for a building administrator to review. Never
    // auto-sends: sign-in data cannot tell a school device from a personal phone, and an
    // iPhone's default Private Relay looks the same as a VPN.
    enabled: false,
    // One rule per line, "OU-prefix = admin email". Longest matching prefix wins.
    buildingAdmins: '',
    schoolHoursOnly: false,
    // The district's UTC offset in minutes (US Central Daylight = -300, Standard = -360),
    // used only to label a sign-in as during school hours for the administrator.
    utcOffsetMinutes: -300,
    schoolDays: '1,2,3,4,5',
    schoolWindow: '07:30-15:00',
    noticeSubject: 'Notice: VPN use and the student handbook',
    noticeBody: [
      'Hello,',
      '',
      'Our records show your school account signed in through a VPN or anonymising service on {when}.',
      '',
      'The student handbook states that using a VPN on a district device or network without',
      'permission from the technology department is not allowed and may lead to progressive',
      'discipline. Please stop using a VPN with your school account.',
      '',
      'If you have a question about this notice, talk to your building office.',
      '',
      '— {building} Administration'
    ].join('\n')
  },
  sound: {
    // An audible alarm in every open console when a critical alert lands. Email can sit
    // unread for an hour; a sound in the room where the console is open cannot.
    enabled: true,
    // Google Alert Center severities that sound. Google uses HIGH / MEDIUM / LOW.
    alertSeverities: 'HIGH',
    falcon: true,
    falconSeverities: 'High, Critical',
    tone: 'alarm',
    volume: 70,
    // Repeat while the alert is still NEW. 0 sounds once.
    repeatSeconds: 0,
    pollSeconds: 30
  },
  quarantine: {
    // Email the notify list when new messages are held. Quarantined mail is already
    // stopped, so this is awareness, not an emergency — but a BEC aimed at accounts
    // payable is worth knowing about the same hour.
    notify: true
  },
  sweep: {
    // Email each person whose mail a sweep moved to Trash, telling them it was removed and why.
    // OFF by default — turning it on means a 146-mailbox sweep sends 146 emails. The message does
    // NOT include the phishing subject or any link (that would re-expose the lure in a client that
    // renders it); it points the person at the labelled message in their Trash and at the help desk.
    notifyUsers: false,
    helpdesk: 'the IT help desk',
    notifySubject: 'Security: a message was removed from your mailbox',
    notifyBody: [
      'Hi {name},',
      '',
      'Our security team moved {count} to your Trash because it was identified as phishing or a',
      'scam targeting staff. You do not need to do anything.',
      '',
      'The message is labelled "{label}" in your Trash and will be deleted automatically after 30',
      'days. Please do not move it back to your inbox or click any links in it.',
      '',
      'If you think this was a mistake, contact {helpdesk}.',
      '',
      '— District Security'
    ].join('\n')
  },
  hunt: {
    // A compromised account is hostile for days and is the real person either side of
    // that. Unscoped, a sender indicator matches a colleague's ordinary mail forever.
    senderWindowDays: 5
  },
  updates: {
    // OFF by default. Warden is an intranet tool; this is the one call it makes to the public
    // internet, so enabling it is a conscious choice. When on, a daily job asks GitHub whether
    // a newer Warden has shipped and the console offers to show what changed before an admin
    // upgrades. It NEVER upgrades anything — that is a root action on the host.
    checkEnabled: false,
    // Where to look. A fork can point this at the upstream (mmeltonpts/Warden) to track Warden
    // itself, or at its own repo. "owner/name".
    repo: 'mmeltonpts/Warden',
    // Every Warden release so far is a pre-release (the v0.* line), so this must stay on or the
    // check never finds an update. A 1.0+ district wanting only stable releases can turn it off.
    includePrerelease: true
  },
  alerts: {
    // Gmail's own 'Report phishing' raises an Alert Center alert and forwards nothing.
    // Data Loss Prevention is deliberately absent: it is 95% of alert volume here and
    // belongs to a different workflow than phishing response.
    enabled: true,
    // BLANK ON PURPOSE = store every alert type Google raises.
    //
    // This was an include list, and an include list fails silently: a new alert type — a
    // custom activity rule you add next week — is fetched, skipped, and never seen again.
    // That is the same shape as 504 reports going to a dead tenant. Exclusions are now
    // named explicitly below, so the default is to notice things.
    types: '',
    // Data Loss Prevention is ~95% of alert volume here (6,990 of 7,350 over 180 days) and
    // is a different workflow: LOW-severity content matches on internal shares. Everything
    // else is kept.
    excludeTypes: 'Data Loss Prevention',
    lookbackDays: 7,
    fetchBodies: true,
    rdapEnabled: true,
    // Matched against the RDAP-registered owner, NOT against the address. This is what
    // makes the rule portable: a district in Texas gets Spectrum and Frontier named for
    // them without anybody typing a prefix.
    residentialOrgs:
      'Comcast, Charter, Spectrum, T-Mobile, AT&T, Verizon, Frontier, Cox Communi, CenturyLink, Lumen, Windstream, Mediacom, WideOpenWest, Astound, Sparklight, Metronet, Uniti, Surf Air, Cellco, Sprint, US Cellular',
    // Never auto-suppressed. A VPN or datacentre address is not a pupil at home, and
    // hiding these would hide the one sign-in that matters.
    anonymizerOrgs:
      'Cloudflare, OVH, DigitalOcean, Linode, Vultr, Hetzner, GTHost, GLOBALTELEHOST, DataCamp, Netprotect, M247, Choopa, Interserver, tzulo, Fastly, Akamai, Amazon, Google LLC, Microsoft, Oracle, Leaseweb, Contabo, Zenlayer, PacketHub, Psychz, ColoCrossing',
    // `prefix=Label`, comma-separated. A "Suspicious login" from one of these is filed
    // BENIGN with the network named, because it is a pupil on a home or carrier connection,
    // not an intrusion. Only nationwide US carrier blocks ship as defaults, each verified
    // against ARIN RDAP rather than guessed from the address. Add your own region's ISPs,
    // nearby colleges and neighbouring districts in the setup wizard.
    //
    // DELIBERATELY ABSENT, and they must stay absent:
    //   2a09:bac2: / 2a09:bac3:  Cloudflare WARP  — a VPN. Usually a pupil evading the
    //                            content filter, but it is an anonymiser and hiding it
    //                            would hide the one case that matters.
    //   2607:5300:               OVH Hosting      — a VPS. Nobody does homework from a
    //                            datacentre.
    //   2a04:4e41:               Fastly           — a proxy/CDN edge.
    benignNetworks: [
      '2601:=Comcast residential',
      '2603:=Comcast residential',
      '2607:fb90:=T-Mobile US',
      '2607:fb91:=T-Mobile US',
      '172.59.=T-Mobile US',
      '2600:387:=AT&T Mobility',
      '2600:382:=AT&T Mobility',
      '2600:1008:=Verizon Wireless',
      '174.209.=Verizon Wireless',
      '2001:1960:=Frontier Communications'
    ].join(', ')
  },
  baselineWindowDays: 45,
  scanLookbackHours: 8,
  // Off by default: it is a much larger population and a much noisier queue, and a
  // district should choose to take that on. The events cost nothing either way.
  scanStudentSignIns: false,
  // ISO country codes where sign-ins are ordinary. Anything else is flagged on its own.
  homeCountries: 'US',
  riskFlagThreshold: 50,
  ai: {
    enabled: false,
    // Which agent CLI to run: 'claude' (Anthropic Claude Code) or 'codex' (OpenAI Codex). The
    // command is derived from this. A custom `command` contributes ONLY its program (argv[0]) and
    // only when it matches the engine; the flags are fixed in ai.ts and the prompt goes on stdin.
    // Just the program here, so nobody reads a `{prompt}` placeholder as something that is used.
    engine: 'claude',
    command: ['claude'],
    timeoutSeconds: 120,
    // How much the interactive Assistant page may do. off = page hidden; advisory = suggestions
    // only, no data; read = may read Warden's own data (reports, flags, job results) to answer
    // grounded questions; investigate = read PLUS may launch a read-only mailbox scan. No level
    // can mutate mail — a sweep always goes through the dry-run + typed-confirm flow. Report
    // triage is unaffected by this; it only governs the Assistant page.
    assistantAccess: 'read'
  },
  knowbe4: KB4_DEFAULTS,
  mail: MAIL_DEFAULTS
};

const KEY = 'settings';

/** Field descriptors drive the Settings form, so adding a setting adds a field. */
export const FIELDS = [
  { section: 'General', key: 'consoleUrl', label: 'Console URL', type: 'text', required: true,
    help: 'The address staff use to reach this console, including the port — for example https://warden.example.org:8443. Used for links in notification emails.' },
  { section: 'General', key: 'theme', label: 'Colour theme', type: 'select', options: ['warden', 'campuslink'],
    help: 'Cosmetic only.' },
  { section: 'General', key: 'timezone', label: 'Display time zone', type: 'text',
    help: 'An IANA time-zone name (e.g. America/Chicago, America/New_York) used to show every timestamp in the console and in notification emails. Stored times are always UTC; this only changes how they are shown. Leave blank to use the server’s own time zone. Takes effect after the next restart.' },

  { section: 'Branding', key: 'branding.productName', label: 'Product name', type: 'text',
    help: 'What this tool calls itself. Shown in the navigation, the update banner, and as the prefix on the subject and footer of the notifications it emails to your own team (e.g. "Warden: 3 sign-in risk flags"). Defaults to "Warden". This does not change the staff sign-in verification mail — that is signed with the Security sender name below.' },
  { section: 'Branding', key: 'branding.tagline', label: 'Tagline', type: 'text',
    help: 'The small line under the product name in the navigation. Defaults to "incident response".' },
  { section: 'Branding', key: 'branding.orgName', label: 'Organisation name', type: 'text',
    help: 'Your district or organisation, e.g. "Example Unified School District". Available as {org} in the sign-in verification email, and used there when {org} is referenced but no separate sender name is set.' },
  { section: 'Branding', key: 'branding.senderName', label: 'Security sender name', type: 'text',
    help: 'The name staff see as the sender of the sign-in verification email — its {sender} placeholder and the default "— {sender}" signature. Defaults to "District Security". Set it to your district name to make those emails read as yours. The From address itself is the "Send as" field under Notifications.' },
  { section: 'Branding', key: 'branding.logo', label: 'Logo', type: 'image',
    help: 'Optional. Shown in the header of the HTML notifications emailed to your team (risk digests, takeover alarms, sweep notices). Embedded inline so it renders without an external fetch — PNG works best; keep it small (max 256 KB). The staff sign-in verification email stays plain text by design and never carries the logo. Leave blank to show the product name as text instead.' },
  { section: 'Google Workspace', key: 'gamPath', label: 'GAM binary path', type: 'text', sensitive: true,
    help: 'Executed for every scope, sweep and scan. Encrypted at rest. Must be an absolute, canonical path (no "..", "." or repeated slashes) to a program named gam inside /opt, /usr/bin, /usr/local/bin or /usr/local/lib, e.g. /opt/gam7/gam. Anything else is refused before it runs, so a changed setting cannot repoint it at an arbitrary program.' },
  { section: 'Google Workspace', key: 'domains.staff', label: 'Staff domain', type: 'text', required: true,
    help: 'The primary Google Workspace domain staff mailboxes live in, e.g. example.org. Scopes, sweeps and sign-in scans act on this domain, and "Never sweep internal senders" means senders at it. Once set it is locked unless the host sets WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1: changing it would otherwise unprotect internal mail without the host lock.' },
  { section: 'Google Workspace', key: 'domains.students', label: 'Student domain', type: 'text',
    help: 'If students are on a separate domain or subdomain (e.g. students.example.org). Leave blank if staff and students share one domain.' },
  { section: 'Sign-in risk', key: 'districtIpPrefix', label: 'District egress IP prefix', type: 'text',
    help: 'The start of your public egress address as Google sees it, e.g. "203.0.113." for a /24. Sign-ins from it are somebody inside a building and score lower. Search "what is my IP" from a district PC if unsure. Blank disables the on-network adjustment.' },
  { section: 'Google Workspace', key: 'sweepWarningLabel', label: 'Warning label on swept mail', type: 'text',
    help: "After a sweep, everything it trashed gets this label as a red chip beside the subject, visible in Trash and in search for anyone who goes looking. Gmail does not allow a delivered message to have its subject or body changed, so a label is the strongest marker possible without destroying the evidence. Only mailboxes the sweep actually hit receive the label. Leave blank to disable." },
  { section: 'Google Workspace', key: 'maxToTrashPerMailbox', label: 'Max messages to trash per mailbox', type: 'number',
    help: 'GAM silently under-deletes without this. Capped at the host ceiling, 50 unless the host sets WARDEN_SWEEP_MAX_PER_MAILBOX: a larger value, or 0 (which GAM reads as no limit), is treated as the ceiling. The ceiling is a host setting, not a UI one. A sweep whose scope has more than this many matching messages in one mailbox is refused rather than run partially — use the hand-picked path for that mailbox.' },
  { section: 'Google Workspace', key: 'scanTimeoutSeconds', label: 'Job timeout (seconds)', type: 'number',
    help: 'A full-domain scan across 1,360 mailboxes takes 8-15 minutes.' },
  { section: 'Sign-in risk', key: 'baselineWindowDays', label: 'Baseline learning window (days)', type: 'number',
    help: 'How much sign-in history each mailbox is scored against. Used by BOTH the scheduled scan and the backfill script — they previously disagreed, so history was built against one window and scored against another. Wider means better baselines and fewer false positives; a network seen once is never treated as normal.' },
  { section: 'Sign-in risk', key: 'homeCountries', label: 'Home countries (ISO codes, comma-separated)', type: 'text',
    help: 'A sign-in located outside these countries is flagged on its own and is never auto-filed as benign, whatever network it came from. Default US. Add CA or MX if staff routinely cross the border. A VPN exit abroad still flags — the reason text says so, but a person should still confirm it.' },
  { section: 'Sign-in risk', key: 'scanStudentSignIns', label: 'Score student sign-ins too', type: 'boolean',
    help: 'Off by default. The GAM login report is tenant-wide, so student events are already being fetched and discarded — turning this on costs no extra API calls, it only decides what is kept. Expect a much larger and noisier queue: teenagers use VPNs constantly. The Risk page has Staff and Students tabs and a one-click bulk dismiss for the student side, so the noise can be cleared in a pass rather than scrolled past daily. Students get phished too, and a student account sending internal mail is trusted by staff precisely because it is internal.' },
  { section: 'Sign-in risk', key: 'scanLookbackHours', label: 'Scan lookback (hours)', type: 'number',
    help: 'Overlaps the 6-hourly cadence on purpose.' },
  { section: 'Sign-in risk', key: 'riskFlagThreshold', label: 'Risk flag threshold', type: 'number',
    help: 'A sign-in is flagged at or above this score. 50 is the default and what the scoring was tuned against: Google calling a sign-in suspicious is 40 on its own, a network this person has never used is 20, and a relayable MFA challenge passed from an unfamiliar network — what both confirmed takeovers looked like — is 35. Lower it and ordinary travel starts flagging; raise it above 75 and a single strong signal can no longer raise a flag by itself.' },
  // S3: this toggle is honoured only when the host sets WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1
  // (enforceSweepProtections, sweep-gate.ts); otherwise it is locked on and saveSettings drops a
  // change to it. It stays as a toggle because a lure sent FROM a hijacked staff or student
  // account has no other containment path, and a host gate keeps a stolen ADMIN session from
  // flipping it on its own.
  { section: 'Google Workspace', key: 'protectInternalSenders', label: 'Never sweep internal senders', type: 'boolean',
    help: 'Leave this on. Turning it off risks deleting your own warnings: staff forwarding the phish to IT are the record of who caught it. It is locked on unless the host sets WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1 (in the same root-owned drop-in or compose .env as WARDEN_ALLOW_DESTRUCTIVE), so a stolen session cannot turn it off. When the host allows it, turn it off only to remove a lure sent FROM a compromised staff or student account, sweep, then turn it back on. The protected subjects below stay protected either way, and a sweep run with this off says so in its audit row.' },
  { section: 'Google Workspace', key: 'protectedSubjects', label: 'Never sweep messages with these subjects', type: 'list',
    help: 'One per line. Excluded from every sweep — these are the warnings your staff and IT send about an attack, and they are the record of who caught it. Add the subject prefix your own phish-report button uses. The built-in four ([Phish Alert], DO NOT OPEN, Phishing Alert, Heads Up) are always protected and cannot be removed here — this list only adds to them — unless the host sets WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS=1 (same place as WARDEN_ALLOW_DESTRUCTIVE). Then this list is used as written: remove a built-in only to sweep a lure whose subject contains it, then put it back. A subject matches as a phrase ("Heads Up" matches "Fwd: heads-up", not "Heads Upgrade"). Double quotes and invisible characters are dropped from each line.' },
  { section: 'Claude', key: 'ai.enabled', label: 'AI triage & assistant enabled', type: 'boolean',
    help: 'Optional. Runs the agent CLI chosen below. Degrades to manual when the CLI session expires.' },
  { section: 'Claude', key: 'ai.engine', label: 'AI engine', type: 'select',
    options: ['claude', 'codex'],
    help: 'Which agent CLI Warden runs on the host: claude = Anthropic Claude Code; codex = OpenAI Codex. Picking one sets the right command automatically — you do not need to touch the CLI command field below. Sign in once as the warden user: "sudo -u warden -H claude" then /login, or "sudo -u warden -H codex login" (or set OPENAI_API_KEY in the service environment). On Docker: "docker compose run --rm warden claude" then /login — the image ships only the claude CLI. No API key is stored in Settings.' },
  { section: 'Claude', key: 'ai.assistantAccess', label: 'Assistant access level', type: 'select',
    options: ['off', 'advisory', 'read', 'investigate'],
    help: 'Controls the interactive Assistant page only (not report triage). off: the page is hidden. advisory: suggestions only — it has no access to data or mailboxes, so it can describe how to check something but cannot answer whether it happened. read: it may read Warden’s own data (reports, risk/forwarding/grant flags, job and sweep/verify results) to answer grounded questions. investigate: read, plus it may launch a read-only mailbox scan to check for new arrivals and report the count. No level can delete or alter mail — a sweep always requires the dry-run and your typed confirmation.' },
  { section: 'Claude', key: 'ai.timeoutSeconds', label: 'Claude timeout (seconds)', type: 'number' },
  { section: 'Claude', key: 'ai.command', label: 'CLI program (advanced override)', type: 'list',
    help: 'Leave this alone. Only the FIRST line is used, and only to point at a claude or codex binary outside PATH (for example /usr/local/bin/claude); any further lines are ignored. The flags are fixed by the engine and are part of the security boundary — the CLI runs with no tools, no project settings, a read-only sandbox for codex, an empty working directory and a minimal environment — so they cannot be changed from here. A program whose name is not claude or codex is refused; one that does not match the selected engine is ignored and the engine default runs. The program must be a bare claude / codex (found on the service PATH) or an absolute, canonical path inside /usr/bin, /usr/local/bin, /usr/local/lib, /opt, /app/node_modules/.bin or /var/lib/warden/.local/bin.' },

  { section: 'KnowBe4', key: 'knowbe4.enabled', label: 'KnowBe4 integration', type: 'boolean',
    help: 'Master switch. Off means neither direction runs.' },
  { section: 'KnowBe4', key: 'knowbe4.reportingBaseUrl', label: 'Reporting API base URL', type: 'text',
    help: 'Region-specific: us / eu / ca / uk / de.' },
  { section: 'KnowBe4', key: 'knowbe4.reportingToken', label: 'Reporting API token', type: 'text', sensitive: true,
    help: 'Read-only pull of the KSAT roster and phish-prone percentages, shown on the KnowBe4 page as context for who to call first. It does NOT feed the sign-in risk score — no training metric predicted any of the September compromises, all of which had two-step verification enrolled and enforced. Encrypted at rest.' },
  { section: 'KnowBe4', key: 'knowbe4.userEventsEnabled', label: 'Push user events to KnowBe4', type: 'boolean',
    help: 'Sends confirmed compromises and real phish clicks into KSAT / SecurityCoach.' },
  { section: 'KnowBe4', key: 'knowbe4.userEventsUrl', label: 'User Events API URL', type: 'text',
    help: 'Configurable: the endpoint could not be verified from the JS-rendered docs.' },
  { section: 'KnowBe4', key: 'knowbe4.userEventsToken', label: 'User Events API token', type: 'text', sensitive: true,
    help: 'Account Settings -> Account Integrations -> User Event API -> API Key. Encrypted at rest.' },

  { section: 'Notifications', key: 'mail.enabled', label: 'Email notifications', type: 'boolean',
    help: 'Via Google SMTP relay. No credentials — the relay authorises by source IP.' },
  { section: 'Notifications', key: 'mail.host', label: 'SMTP relay host', type: 'text',
    help: 'smtp-relay.gmail.com for Google Workspace. In the Admin console (Apps → Google Workspace → Gmail → Routing → SMTP relay service) add a rule that allows this host\'s public IP, requires TLS, and does not require SMTP authentication.' },
  { section: 'Notifications', key: 'mail.port', label: 'SMTP relay port', type: 'number', help: '587 with STARTTLS.' },
  { section: 'Notifications', key: 'mail.ehloName', label: 'EHLO hostname', type: 'text',
    help: 'Must be a fully-qualified domain name, e.g. warden.example.org. If this host has a bare hostname with no domain, nodemailer announces EHLO [127.0.0.1] and Google closes the connection with 421-4.7.0 — which looks exactly like an unauthorised IP but is not.' },
  { section: 'Notifications', key: 'mail.from', label: 'Send as', type: 'text',
    help: 'No mailbox needed, but replies bounce unless one exists. Templates say not to reply.' },
  { section: 'Notifications', key: 'mail.notifyAdmins', label: 'Notify all admins', type: 'boolean',
    help: 'Every active account with the ADMIN role. Disabled accounts are excluded automatically.' },
  { section: 'Notifications', key: 'mail.notifyResponders', label: 'Notify all responders', type: 'boolean',
    help: 'Every active RESPONDER — the people who can actually execute a sweep.' },
  { section: 'Notifications', key: 'mail.notifyAnalysts', label: 'Notify all analysts', type: 'boolean',
    help: 'Every active ANALYST. Off by default: analysts are read-only, and paging everyone for every flag is how people learn to ignore the mail.' },
  { section: 'Notifications', key: 'mail.recipients', label: 'Also notify (comma-separated)', type: 'text',
    help: 'Extra addresses added to whichever roles are ticked above — a ticketing queue, a shared inbox, an on-call address. If nothing at all resolves, every active admin is notified rather than nobody: a notification that silently goes nowhere is the failure this tool exists to prevent.' },
  { section: 'Notifications', key: 'mail.throttleMinutes', label: 'Repeat suppression (minutes)', type: 'number',
    help: 'Same notification is not resent inside this window.' },

  { section: 'Reports', key: 'reports.addresses', label: 'Phish report mailboxes', type: 'text',
    help: 'Comma-separated. The mailbox(es) your Phish Alert Button or staff forward suspected phish to, e.g. phishing@example.org. Add phisher.knowbe4.com to reconstruct history from staff Sent folders if the button was ever pointed only at KnowBe4.' },
  { section: 'Reports', key: 'reports.lookbackDays', label: 'Report ingestion lookback (days)', type: 'number',
    help: 'Raise temporarily to backfill, then lower.' },
  { section: 'Reports', key: 'reports.autoIncident', label: 'Auto-open incidents from reports', type: 'boolean',
    help: 'Off by default: a report is a human saying "this looks wrong", not a confirmed finding.' },

  { section: 'Alerts', key: 'alerts.enabled', label: 'Ingest Google Alert Center', type: 'boolean',
    help: 'Gmail’s own "Report phishing" forwards nothing to anybody — it only raises an alert. Without this, those reports are invisible to Warden.' },
  { section: 'Alerts', key: 'alerts.excludeTypes', label: 'Alert types to SKIP', type: 'text',
    help: 'Comma-separated. Everything else is stored. Data Loss Prevention is excluded by default — it is ~95% of alert volume and a different workflow. Prefer excluding what you do not want over listing what you do: an allow-list silently misses any new alert type, including custom activity rules you add later.' },
  { section: 'Alerts', key: 'alerts.types', label: 'Alert types to ingest (leave blank for all)', type: 'text',
    help: 'Comma-separated, matched exactly against Google’s type names. Leave blank for all. "Data Loss Prevention" is excluded by default: it is ~95% of alert volume and belongs to a different workflow.' },
  { section: 'Alerts', key: 'alerts.lookbackDays', label: 'Alert ingestion lookback (days)', type: 'number',
    help: 'Raise temporarily to backfill history, then lower.' },
  { section: 'Alerts', key: 'alerts.fetchBodies', label: 'Fetch the reported message body', type: 'boolean',
    help: 'Google only returns a ~100 character snippet. With this on, Warden looks the message up by rfc822msgid in the reporter’s own mailbox and stores the full body, sender and payload links — the same detail a Phish Alert Button report gets. Costs one GAM call per new alert.' },
  { section: 'Schedule', key: 'schedule.alertsMinutes', label: 'Check Alert Center every (minutes)', type: 'number',
    help: 'Cheap — one API call, no per-mailbox scan — so this can be polled hard. This is the channel Gmail’s own "Report phishing" uses, and a credential harvester does its damage in minutes. 0 disables it.' },
  { section: 'Schedule', key: 'schedule.reportsMinutes', label: 'Check the report mailboxes every (minutes)', type: 'number',
    help: 'Expensive: GAM walks every mailbox in the domain no matter how narrow the query, so each run is minutes of work. Lower it if you can afford the load. 0 disables it.' },
  { section: 'Schedule', key: 'schedule.loginScanMinutes', label: 'Sign-in risk scan every (minutes)', type: 'number',
    help: 'Rebuilds baselines and scores new sign-ins. 0 disables it.' },
  { section: 'Schedule', key: 'schedule.knowbe4Minutes', label: 'KnowBe4 roster sync every (minutes)', type: 'number',
    help: 'The roster changes slowly; twice a day is plenty. 0 disables it.' },
  { section: 'Schedule', key: 'schedule.notifyOnNewReports', label: 'Email on new phish reports', type: 'boolean',
    help: 'Sends a digest grouped by campaign whenever an ingest finds reports nobody has seen.' },
  { section: 'Schedule', key: 'schedule.notifyOnNewAlerts', label: 'Email on new alerts', type: 'boolean',
    help: 'Sign-ins auto-filed as residential are never emailed; only what is left for a human.' },
  { section: 'Schedule', key: 'schedule.notifySeverities', label: 'Email only these alert severities', type: 'text',
    help: 'Comma-separated, e.g. "HIGH" or "HIGH, MEDIUM". Blank means every severity. Everything is stored and visible in the console regardless — this only controls the mail.' },
  { section: 'Schedule', key: 'schedule.stuckAfterMinutes', label: 'Assume a run is stuck after (minutes)', type: 'number',
    help: 'A job holds a lock while it runs so two scans cannot overlap. If a process is killed the lock would otherwise persist forever and that job would silently stop — after this long the lock is broken.' },

  { section: 'Threat feeds', key: 'feeds.enabled', label: 'Pull public threat feeds', type: 'boolean',
    help: 'URLhaus, ThreatFox and OpenPhish. Stored apart from your own confirmed indicators so tens of thousands of unverified rows do not bury them. Matched locally against payload hosts already extracted from reports — never turned into Gmail searches, because Gmail cannot match a domain inside a URL.' },
  { section: 'Threat feeds', key: 'feeds.abuseChAuthKey', label: 'abuse.ch Auth-Key', type: 'text', sensitive: true,
    help: 'Free, from auth.abuse.ch. Required for URLhaus and ThreatFox. Encrypted at rest.' },
  { section: 'Threat feeds', key: 'feeds.urlhaus', label: 'URLhaus (malware URLs)', type: 'boolean' },
  { section: 'Threat feeds', key: 'feeds.threatfox', label: 'ThreatFox (IOCs)', type: 'boolean' },
  { section: 'Threat feeds', key: 'feeds.openphish', label: 'OpenPhish (phishing URLs)', type: 'boolean',
    help: 'Community feed, no key needed.' },
  { section: 'Threat feeds', key: 'feeds.retentionDays', label: 'Discard feed entries older than (days)', type: 'number',
    help: 'Feeds go stale quickly. An indicator nobody has seen in months is noise, not intelligence.' },
  { section: 'Data retention', key: 'retention.loginEventDays', label: 'Delete sign-in history older than (days)', type: 'number',
    help: 'Raw sign-in events (IP, ASN, geo of staff and students). 0 keeps them forever. Set a period to minimise stored PII, but keep it at or above your baseline learning window, or sign-in scoring loses the history it compares against.' },
  { section: 'Data retention', key: 'retention.riskFlagBenignDays', label: 'Delete reviewed-benign sign-in flags older than (days)', type: 'number',
    help: 'Only flags you have marked BENIGN are removed. Open flags (NEW/INVESTIGATING) and confirmed compromises are kept as evidence whatever their age. 0 keeps everything.' },
  { section: 'Data retention', key: 'retention.reportBodyDays', label: 'Clear stored report bodies older than (days)', type: 'number',
    help: 'Clears the full forwarded email body from old phish reports, keeping the report and its metadata. A report confirmed as phishing keeps its body as evidence. 0 keeps all bodies.' },
  { section: 'Data retention', key: 'retention.studentNoticeDays', label: 'Delete student VPN notices older than (days)', type: 'number',
    help: 'Student handbook notices are an education record (likely FERPA). Set a period to match your records-retention policy; a notice still awaiting review is always kept. 0 keeps them forever.' },
  { section: 'CrowdStrike', key: 'crowdstrike.enabled', label: 'Pull Falcon detections', type: 'boolean',
    help: 'Read-only. Alerts and hosts only — Warden never takes action in Falcon.' },
  { section: 'CrowdStrike', key: 'crowdstrike.cloud', label: 'Falcon cloud or API base URL', type: 'text',
    help: 'Paste the Base URL shown on the Falcon API-client page (for example https://api.crowdstrike.com, or https://api.laggar.gcw.crowdstrike.com for GovCloud), or a cloud name: us-1, us-2, eu-1, us-gov-1, us-gov-2. A key only works against its own cloud — GovCloud keys are rejected by the commercial API with HTTP 400. Only CrowdStrike API hosts are accepted.' },
  { section: 'CrowdStrike', key: 'crowdstrike.clientId', label: 'API client ID', type: 'text',
    help: 'Falcon console → Support and resources → API clients and keys → Add new API client. Grant Alerts: Read and Hosts: Read (Assets: Read adds the remote-tool inventory). Do NOT grant Real Time Response: it runs commands on every endpoint, and anything that stole a Warden session would inherit it.' },
  { section: 'CrowdStrike', key: 'crowdstrike.clientSecret', label: 'API client secret', type: 'text', sensitive: true,
    help: 'Shown once by Falcon when the client is created. Encrypted at rest.' },
  { section: 'CrowdStrike', key: 'crowdstrike.watchTools', label: 'Remote-access tools to inventory', type: 'text',
    help: 'Comma-separated name fragments matched against Falcon’s application inventory. Shown on the Endpoints page with who last used each one, on which PC.' },
  { section: 'CrowdStrike', key: 'crowdstrike.bannedTools', label: 'Banned remote-access tools', type: 'text',
    help: 'Always flagged red, whoever runs them — the approved list cannot override a ban. Attackers favour remote-access tools precisely because they are legitimate software: no detection fires for "ScreenConnect ran".' },
  { section: 'CrowdStrike', key: 'crowdstrike.approvedTools', label: 'Approved remote-access tools', type: 'text',
    help: 'Comma-separated. "Splashtop" approves it for anyone; "PuTTY@jane.tech" only for that person; "Parsec@LAB-PC-01" only on that PC. Anything installed but not listed is flagged.' },
  { section: 'CrowdStrike', key: 'crowdstrike.minSeverity', label: 'Lowest severity to keep', type: 'text',
    help: 'Informational, Low, Medium, High or Critical. Informational is typically most of a tenant\'s alerts. Anything matching a Warden indicator, and every OverWatch lead, is kept regardless.' },
  { section: 'CrowdStrike', key: 'crowdstrike.notify', label: 'Email on high/critical, OverWatch, or indicator match', type: 'boolean',
    help: 'Goes to the notify list, and says plainly whether Falcon BLOCKED it or only DETECTED it. Detected means it ran.' },
  { section: 'Schedule', key: 'schedule.falconMinutes', label: 'Pull CrowdStrike detections every (minutes)', type: 'number',
    help: '0 disables.' },
  { section: 'Schedule', key: 'schedule.verifyMinutes', label: 'Send & re-check sign-in verifications every (minutes)', type: 'number',
    help: 'Keep this low (2-5): the deletion check only means something within minutes of the email arriving. 0 disables.' },
  { section: 'Schedule', key: 'schedule.studentVpnMinutes', label: 'Queue student VPN sign-ins every (minutes)', type: 'number',
    help: 'The queue is reviewed by a human, so hourly is fine. 0 disables.' },
  { section: 'Schedule', key: 'schedule.oauthGrantsMinutes', label: 'Check for new mail-capable OAuth grants every (minutes)', type: 'number',
    help: 'A grant is persistence, not a live-seconds race, so hourly is plenty. 0 disables (so does turning the watch off below).' },
  { section: 'OAuth grants', key: 'oauthWatch.enabled', label: 'Watch for new OAuth apps that can read or change mail', type: 'boolean',
    help: 'Watches the Admin token log for grants carrying a Gmail scope — the token-takeover persistence a password reset does not revoke and a mailbox sweep cannot see. The first scan surfaces every mail client staff already use; allow-list those by client ID once and it goes quiet.' },
  { section: 'OAuth grants', key: 'oauthWatch.scanStudents', label: 'Watch student mailboxes too', type: 'boolean',
    help: 'Off by default. Students authorize ed-tech apps constantly; only turn this on if you intend to triage that volume.' },
  { section: 'OAuth grants', key: 'oauthWatch.lookbackHours', label: 'First-scan lookback (hours)', type: 'number',
    help: 'How far back the very first run looks. After that an internal cursor advances each run, so this only bounds the initial batch.' },
  { section: 'OAuth grants', key: 'oauthWatch.allowClientIds', label: 'Allowed OAuth client IDs', type: 'list',
    help: 'One per line. The trustworthy allow-list: a client ID cannot be forged. Add your mail clients and your own GAM service project here — each flag row shows the client ID to copy. A grant to any other app with mail access is flagged.' },
  { section: 'OAuth grants', key: 'oauthWatch.allowNames', label: 'Allowed app names (substring)', type: 'list',
    help: 'One per line, case-insensitive substring match. A convenience only — an app can rename itself, so a name match is triage help, never proof. Seeded with common mail clients.' },
  { section: 'OAuth grants', key: 'oauthWatch.notify', label: 'Email when a new mail-capable grant is flagged', type: 'boolean' },
  { section: 'Schedule', key: 'schedule.forwardWatchMinutes', label: 'Audit forwarding & delegates every (minutes)', type: 'number',
    help: 'A heavy GAM pass over every mailbox, so daily (1440) is sensible. 0 disables (so does turning the watch off).' },
  { section: 'Forwarding watch', key: 'forwardWatch.enabled', label: 'Audit mailboxes for forwarding and delegates', type: 'boolean',
    help: 'Scheduled tenant-wide check for auto-forwarding, registered forwarding addresses and delegates — the BEC persistence that survives a password reset. A destination OUTSIDE the district is flagged for review; internal ones are recorded but not alarmed. Heavy: it reads every mailbox, so it runs on the cadence above.' },
  { section: 'Forwarding watch', key: 'forwardWatch.scanStudents', label: 'Include student mailboxes', type: 'boolean',
    help: 'Off by default — students add ~6,000 mailboxes to an already heavy pass.' },
  { section: 'Forwarding watch', key: 'forwardWatch.notify', label: 'Email when a new external forward or delegate appears', type: 'boolean' },
  { section: 'Schedule', key: 'schedule.exfilWatchMinutes', label: 'Check flagged mailboxes for mass-mail every (minutes)', type: 'number',
    help: 'Cheap — only looks at already-flagged mailboxes — so it can run often. 0 disables (so does turning the watch off).' },
  { section: 'Mass-mail watch', key: 'exfilWatch.enabled', label: 'Check flagged mailboxes for a sending blast', type: 'boolean',
    help: 'When a mailbox is already flagged (sign-in risk, a new mail-capable OAuth grant, or a new external forward), check its sent mail for a blast — a flagged account now sending in bulk is the active exfil/BEC shape. The finding is raised as a high-severity sign-in risk flag so responders act in one place.' },
  { section: 'Mass-mail watch', key: 'exfilWatch.windowHours', label: 'Look back over (hours)', type: 'number' },
  { section: 'Mass-mail watch', key: 'exfilWatch.maxMessages', label: 'Flag at this many sent messages in the window', type: 'number' },
  { section: 'Mass-mail watch', key: 'exfilWatch.maxExternal', label: 'Flag at this many distinct external recipients', type: 'number' },
  { section: 'Mass-mail watch', key: 'exfilWatch.maxMailboxes', label: 'Most mailboxes to probe per run', type: 'number',
    help: 'A safety cap so one run never probes more than this many flagged mailboxes.' },
  { section: 'Mass-mail watch', key: 'exfilWatch.notify', label: 'Email when a blast is flagged', type: 'boolean' },
  { section: 'Verify', key: 'signinVerify.enabled', label: 'Email staff to verify risky sign-ins', type: 'boolean',
    help: 'After a sign-in Warden rates risky (a VPN or a foreign address Google flagged), email the person to ask whether it was them. A reply of NO, or the email being deleted or filtered within minutes, raises an alarm. A reply of YES lowers the score. Warden never suspends anyone — this puts a human in the loop. Needs a reply mailbox below and email notifications switched on.' },
  { section: 'Verify', key: 'signinVerify.replyMailbox', label: 'Reply mailbox', type: 'text',
    help: 'Where replies go, e.g. signin-verify@your-district.org. Must be a real mailbox GAM can read (a user or shared mailbox), not a bare Google Group. Create it and point the verification email there.' },
  { section: 'Verify', key: 'signinVerify.minScore', label: 'Only verify at or above this score', type: 'number',
    help: 'Leave at 0 to track your risk flag threshold (the default). Set a specific score to email only stronger flags than that threshold.' },
  { section: 'Verify', key: 'signinVerify.onlyVpnOrForeign', label: 'Only for VPN or foreign sign-ins', type: 'boolean',
    help: 'On by default — these are the cases a person can actually answer. Off emails for every flag at or above the score.' },
  { section: 'Verify', key: 'signinVerify.cooldownDays', label: "Don't re-ask the same person about the same network within (days)", type: 'number',
    help: 'Stops someone who lives behind one VPN from being emailed daily, which is how people learn to ignore it.' },
  { section: 'Verify', key: 'signinVerify.checkMinutes', label: 'Re-check the mailbox after (minutes)', type: 'text',
    help: 'Comma-separated, e.g. "2, 10, 30". After sending, Warden looks at whether the email is still in the inbox at each of these times. A message deleted, trashed or filtered away this quickly is the fingerprint of an attacker\'s auto-delete rule — which is why the subject uses words those rules target.' },
  { section: 'Verify', key: 'signinVerify.helpdesk', label: 'Help desk (shown in the email)', type: 'text' },
  { section: 'Verify', key: 'signinVerify.subject', label: 'Email subject', type: 'text',
    help: 'Deliberately contains "security" so an attacker\'s delete-the-warnings rule catches it. {code} is added automatically if you leave it out, so replies can be matched back.' },
  { section: 'Verify', key: 'signinVerify.body', label: 'Email body', type: 'textarea',
    help: 'One line per row. Placeholders: {name} {when} {where} {reply} {helpdesk} {sender} {org} {code}. {sender} is the Security sender name under Branding ("District Security" by default), {org} your organisation name, and {code} the per-message reference staff can quote to the help desk. No links — the message asks the person to reply or call, because our own training says not to click links in security email.' },
  { section: 'Verify', key: 'signinVerify.scanAccount', label: 'Scan the account when a verification resolves', type: 'boolean',
    help: 'On by default. When a verification closes, read the account for takeover persistence — forwarding, forwarding addresses, delegates and mail-capable OAuth grants — so the all-clear carries receipts and a hidden forward is caught even when the person never replies. Read-only; it changes nothing.' },
  { section: 'Verify', key: 'signinVerify.notifyOnClear', label: 'Email an all-clear when it resolves clean', type: 'boolean',
    help: 'On by default. Sends the notification recipients a short all-clear — who confirmed, where the email ended up, and that the scan found nothing — so a resolved verification is a record, not silence. Turn it off if only the problems should email.' },
  { section: 'Verify', key: 'signinVerify.notifyOnReview', label: 'Email a needs-review when it cannot be confirmed', type: 'boolean',
    help: 'On by default. When nobody answered and the scan could not complete, "clean" cannot be claimed, so this surfaces it for a human rather than letting it pass silently. The louder "account takeover likely" alarm always sends regardless of this setting.' },

  { section: 'Student notices', key: 'studentVpn.enabled', label: 'Queue student VPN sign-ins for building admins', type: 'boolean',
    help: 'When a student account signs in through a VPN or privacy relay, add it to a queue for that building\'s administrator to review. Nothing is emailed to a student automatically — an administrator reviews each one and chooses to send the handbook notice or dismiss it (for example, an iPhone\'s default Private Relay). Needs student sign-in scanning on (Sign-in risk tab).' },
  { section: 'Student notices', key: 'studentVpn.buildingAdmins', label: 'Building administrators', type: 'textarea',
    help: 'One rule per line, "OU-prefix = admin email", e.g. "/Student Accounts/PHS = phs.admin@your-district.org". The longest matching Org Unit prefix wins, so a grade-level line overrides a building default. A student whose OU matches nothing is still queued, routed to nobody, visible to admins.' },
  { section: 'Student notices', key: 'studentVpn.schoolHoursOnly', label: 'Only queue sign-ins during school hours', type: 'boolean',
    help: 'Off by default. On limits the queue to school days and hours — useful if you only care about filter evasion on campus. Every row still shows whether it was during school hours either way.' },
  { section: 'Student notices', key: 'studentVpn.schoolDays', label: 'School days (0=Sun … 6=Sat)', type: 'text' },
  { section: 'Student notices', key: 'studentVpn.schoolWindow', label: 'School hours (local, HH:MM-HH:MM)', type: 'text' },
  { section: 'Student notices', key: 'studentVpn.utcOffsetMinutes', label: 'District UTC offset (minutes)', type: 'number',
    help: 'Used only to label a sign-in as during school hours. US Central: -300 (daylight) or -360 (standard).' },
  { section: 'Student notices', key: 'studentVpn.noticeSubject', label: 'Notice subject', type: 'text' },
  { section: 'Student notices', key: 'studentVpn.noticeBody', label: 'Notice to the student', type: 'textarea',
    help: 'One line per row. Placeholders: {when} {building}. Sent only when a building administrator approves a row. Quote your own handbook here — the default paraphrases the PHS VPN rule.' },

  { section: 'Sounds', key: 'sound.enabled', label: 'Sound an alarm in the console for critical alerts', type: 'boolean',
    help: 'Every open console tab plays a sound and shows a banner when a qualifying alert arrives. Each person can still mute their own browser with the speaker button at the bottom right. Browsers only allow sound after you have clicked somewhere on the page once — the banner says so if it is blocked.' },
  { section: 'Sounds', key: 'sound.alertSeverities', label: 'Google Alert Center severities that sound', type: 'text',
    help: 'Comma-separated: HIGH, MEDIUM, LOW. Default HIGH — Google rates confirmed phishing, suspicious sign-ins to admin accounts and government-backed attacks as HIGH. Adding MEDIUM sounds far more often.' },
  { section: 'Sounds', key: 'sound.falcon', label: 'Also sound for CrowdStrike detections', type: 'boolean',
    help: 'Only when the CrowdStrike integration is on.' },
  { section: 'Sounds', key: 'sound.falconSeverities', label: 'CrowdStrike severities that sound', type: 'text',
    help: 'Comma-separated: Informational, Low, Medium, High, Critical.' },
  { section: 'Sounds', key: 'sound.tone', label: 'Sound', type: 'select', options: ['alarm', 'chime', 'beep'],
    help: 'alarm: two-tone siren, hard to miss. chime: three notes, for a quiet office. beep: three short beeps. Use Test sound to hear it.' },
  { section: 'Sounds', key: 'sound.volume', label: 'Volume (0-100)', type: 'number' },
  { section: 'Sounds', key: 'sound.repeatSeconds', label: 'Repeat every (seconds) until someone triages it', type: 'number',
    help: 'Keeps sounding while the alert is still NEW. 0 sounds once per alert. Something like 120 suits a console left open on a wall screen.' },
  { section: 'Sounds', key: 'sound.pollSeconds', label: 'Check for new alerts every (seconds)', type: 'number',
    help: 'How often each open console asks the server. New alerts are only as fresh as the ingest schedule (Schedule tab), so going below 15 buys nothing.' },
  { section: 'Swept-mail notice', key: 'sweep.notifyUsers', label: 'Email users when their mail is swept to Trash', type: 'boolean',
    help: 'Off by default. When on, each person whose mail a sweep moves to Trash gets an email telling them it was removed and why. The message never includes the phishing subject or any link — that would re-expose the lure — it points them at the labelled message in their Trash. A large sweep sends one email per affected mailbox. Needs email notifications on (Notifications tab).' },
  { section: 'Swept-mail notice', key: 'sweep.helpdesk', label: 'Help desk (shown in the email)', type: 'text' },
  { section: 'Swept-mail notice', key: 'sweep.notifySubject', label: 'Email subject', type: 'text' },
  { section: 'Swept-mail notice', key: 'sweep.notifyBody', label: 'Email body', type: 'textarea',
    help: 'One line per row. Placeholders: {name} {count} {label} {helpdesk}. {count} renders as "a message" or "N messages"; {label} is the warning label put on swept mail. Deliberately no link to the message — a mail client would re-render the lure.' },
  { section: 'Quarantine', key: 'quarantine.notify', label: 'Email when messages are held in quarantine', type: 'boolean',
    help: 'A digest to the notify list for new holds, at most one per ten minutes. Held mail never reached anyone, so this is awareness rather than an alarm — but a superintendent-impersonation ACH request aimed at accounts payable is worth knowing about the same hour, because the attacker will usually try again by phone.' },
  { section: 'Hunt', key: 'hunt.senderWindowDays', label: 'Search sender indicators within (days) of first sighting', type: 'number',
    help: 'A compromised account is hostile for a few days and is the real person either side of that. Searching a sender indicator with no date window matched a partner district athletic director\'s genuine cross-country and weather-protocol mail — 1,981 findings, almost all of them a colleague doing their job. This is the same trap as sweeping on from: alone, which is refused outright.' },

  { section: 'Schedule', key: 'schedule.feedsMinutes', label: 'Refresh threat feeds every (minutes)', type: 'number',
    help: '0 disables.' },
  { section: 'Schedule', key: 'schedule.quarantineMinutes', label: 'Read admin quarantine every (minutes)', type: 'number',
    help: 'Reads the Gmail delivery log for messages your content-compliance rules quarantined. Quarantined mail never reaches a mailbox, so no scope can see it — this is the only way Warden knows it exists. Google writes the log a few minutes behind delivery. 0 disables.' },
  { section: 'Schedule', key: 'schedule.huntMinutes', label: 'Hunt indicators across the domain every (minutes)', type: 'number',
    help: 'Scopes every curated sender and lure string through GAM, so it walks all mailboxes and is expensive. Twice a day is usually right — live detection is the ingests job, this is for indicators learned after the fact. 0 disables.' },

  { section: 'Alerts', key: 'alerts.rdapEnabled', label: 'Look up who owns each sign-in IP', type: 'boolean',
    help: 'Queries RDAP (the registries’ JSON API — no key needed) and caches the result, so an alert reads "Comcast Cable Communications" instead of an opaque IPv6 address. One outbound lookup per new network, then cached.' },
  { section: 'Alerts', key: 'alerts.residentialOrgs', label: 'Residential / carrier network owners', type: 'text',
    help: 'Comma-separated, matched against the REGISTERED OWNER rather than the address. A suspicious login from one of these is a pupil at home and is filed BENIGN. Because it matches on owner, your own ISPs get identified without you listing a single prefix.' },
  { section: 'Alerts', key: 'alerts.anonymizerOrgs', label: 'VPN / hosting network owners', type: 'text',
    help: 'Never auto-suppressed, whatever else matches. A datacentre or VPN address is not somebody at home — Cloudflare WARP alone is a large share of student sign-ins. Anonymiser wins over residential on a tie.' },
  { section: 'Alerts', key: 'alerts.benignNetworks', label: 'Known-benign login networks (by prefix)', type: 'text',
    help: 'Comma-separated "prefix=Label", e.g. "203.0.113.=Neighbouring district". A Suspicious login from one of these is filed BENIGN with the network named. Add your region\'s home ISPs and nearby colleges (dual enrolment). Residential and mobile carriers only — do NOT add VPN, proxy or hosting ranges (Cloudflare WARP, OVH, Fastly), or you will hide the logins that actually matter.' },

  { section: 'Updates', key: 'updates.checkEnabled', label: 'Check GitHub for new Warden releases', type: 'boolean',
    help: 'Off by default. Warden is an intranet tool and makes no outbound calls you have not turned on; this is one of them. When enabled, a daily job asks the public GitHub Releases API whether a newer Warden has shipped and shows what changed on the Updates page. It never downloads or installs anything — upgrading stays a deliberate action you run on the host.' },
  { section: 'Updates', key: 'updates.repo', label: 'Release source (owner/name)', type: 'text',
    help: 'Which GitHub repository to check, as "owner/name". The default tracks Warden itself (mmeltonpts/Warden); point it at your own fork if you cut your own releases.' },
  { section: 'Updates', key: 'updates.includePrerelease', label: 'Include pre-releases', type: 'boolean',
    help: 'Every Warden release so far is a pre-release (the 0.x line), so leave this on or the check never finds an update. Turn it off once you only want to be told about stable 1.0+ releases.' },
  { section: 'Sign-in risk', key: 'flagScan.enabled', label: 'Auto-scan flagged accounts for takeover persistence', type: 'boolean',
    help: 'When a sign-in is flagged, automatically read the account for forwarding, forwarding addresses, delegates and mail-capable OAuth grants, and write the result onto the flag — so a flagged account shows up in /risk already checked, instead of a responder running the account check by hand on each one. Read-only; it changes nothing. A flag where persistence is found is moved to INVESTIGATING and (below) can email the team.' },
  { section: 'Sign-in risk', key: 'flagScan.minScore', label: 'Only auto-scan flags at or above this score', type: 'number',
    help: 'Leave at 0 to use the risk flag threshold. A specific score scans only stronger flags.' },
  { section: 'Sign-in risk', key: 'flagScan.maxPerRun', label: 'Max accounts to auto-scan per run', type: 'number',
    help: 'A cap on GAM load. Each account is four quick reads; 25 per run at the cadence below is plenty for a normal flag rate.' },
  { section: 'Sign-in risk', key: 'flagScan.scanStudents', label: 'Auto-scan student accounts too', type: 'boolean',
    help: 'Off by default — flags are overwhelmingly staff and students add volume. Turn on to scan flagged student accounts as well.' },
  { section: 'Sign-in risk', key: 'flagScan.notify', label: 'Email when a flagged account has persistence', type: 'boolean',
    help: 'Send the notification recipients a short digest when the auto-scan finds forwarding, delegates or a mail-capable grant on a flagged account. A clean scan is recorded on the flag silently.' },
  { section: 'Sign-in risk', key: 'flagScan.autoCloseClean', label: 'Auto-close flags whose scan is clean', type: 'boolean',
    help: 'Mark a NEW flag BENIGN when its auto-scan completed and found nothing, so only flags that need a person stay in /risk. A flag that got a sign-in verification email waits for it instead, and is closed only if the verification comes back all-clear; a NO reply, hidden email, finding or incomplete scan always stays open. Recorded in the audit log as system:flagscan / system:verify.' },

  { section: 'Schedule', key: 'schedule.flagScanMinutes', label: 'Auto-scan flagged accounts every (minutes)', type: 'number',
    help: 'How often to scan NEW flags. Does nothing unless auto-scan is turned on under Sign-in risk.' },
  { section: 'Schedule', key: 'schedule.updateCheckMinutes', label: 'Check for Warden updates every (minutes)', type: 'number',
    help: 'Daily (1440) is plenty — a release is not an emergency. 0 disables (so does turning the update check off above).' }
] as const;

/**
 * Read settings, filling anything absent from storage with its default.
 *
 * This MUST deep-merge, for the same reason `saveSettings` does. A shallow
 * `{ ...DEFAULTS, ...stored }` lets the stored `knowbe4` object replace the whole default
 * `knowbe4` block, so any nested key the operator has never set through the form —
 * `knowbe4.eventTypes`, `ai.command` — silently becomes `undefined` at runtime.
 *
 * It is also self-perpetuating, which is what made it hard to see: the lossy read feeds
 * `saveSettings`, which deep-merges the patch onto the already-lossy object and writes it
 * back still missing those keys. Every save re-entrenches the loss. Observed 2026-09-23,
 * when `Object.values(s.eventTypes)` threw in `kb4Health` against a settings row that had
 * been saved several times.
 *
 * Any key added to DEFAULTS after a settings row exists depends on this merge.
 */
export async function getSettings(prisma: PrismaClient): Promise<WardenSettings> {
  /**
   * S3: the responder protections and the per-mailbox ceiling are applied on EVERY read, so no
   * caller — sweep, verify, label, hand-pick, the job page — can see them disabled. Emptying
   * "Never sweep these subjects" once removed `[Phish Alert]` from every sweep's exclusions, and
   * `maxToTrashPerMailbox` had no upper bound (0 is "no limit" to GAM). Settings can now only
   * add subjects; the ceiling is a host env var, never a UI value.
   */
  const s = enforceSweepProtections(await loadSettings(prisma));
  // Apply branding as a module default, the same once-and-forget pattern as setDefaultTz. Every
  // path that sends mail reads settings first, so the mailer's product/org name is always current
  // without threading branding through render() and every digest call site.
  setBrand(s.branding);
  return s;
}

async function loadSettings(prisma: PrismaClient): Promise<WardenSettings> {
  const row = await prisma.wardenSetting.findUnique({ where: { key: KEY } });
  if (!row) return DEFAULTS;
  try {
    const stored = decryptFields(JSON.parse(row.value) as Record<string, unknown>);
    return deepMerge(
      DEFAULTS as unknown as Record<string, unknown>,
      stored
    ) as unknown as WardenSettings;
  } catch {
    return DEFAULTS;
  }
}

/** Settings for the browser: secrets masked, never decrypted over the wire. */
export async function getSettingsForDisplay(prisma: PrismaClient) {
  const s = await getSettings(prisma);
  return maskFields(JSON.parse(JSON.stringify(s))) as unknown as WardenSettings;
}

/**
 * Deep merge for nested settings.
 *
 * The Settings form builds its patch with dotted paths, so changing one KnowBe4 token
 * produces `{ knowbe4: { reportingToken: "..." } }` — an object containing ONLY that
 * field. A shallow `{...current, ...next}` then replaces the entire `knowbe4` block and
 * silently wipes the other token. Same trap for `domains` and `ai`.
 *
 * Arrays are replaced wholesale, not merged: `protectedSubjects` and `ai.command` are
 * meant to be set as a unit, and element-wise merging would produce nonsense.
 */
function deepMerge<T extends Record<string, unknown>>(base: T, patch: Record<string, unknown>): T {
  const out: Record<string, unknown> = { ...base };
  for (const [k, v] of Object.entries(patch)) {
    if (v === undefined) continue;
    const cur = out[k];
    if (
      v && typeof v === 'object' && !Array.isArray(v) &&
      cur && typeof cur === 'object' && !Array.isArray(cur)
    ) {
      out[k] = deepMerge(cur as Record<string, unknown>, v as Record<string, unknown>);
    } else {
      out[k] = v;
    }
  }
  return out as T;
}

export async function saveSettings(
  prisma: PrismaClient,
  patch: Partial<WardenSettings>,
  updatedBy: string
): Promise<WardenSettings> {
  // S3: internal-sender protection is locked on unless the host allows the toggle. A change to it
  // is dropped here, so neither the stored value nor the audit row records a switch that has no
  // effect. `current` below is the enforced read, so any save also rewrites a stale stored `false`
  // as `true` — it cannot sit in the row waiting for the host gate to be opened.
  const next = withoutLockedSweepSettings(patch);
  const current = (await getSettings(prisma)) as unknown as Record<string, unknown>;
  // The staff domain is what internal-sender protection keys on, so while the host keeps that
  // protection locked, a set staff domain cannot move (staffDomainChangeReason). The Settings and
  // setup actions check this first and say why; this is the backstop for any other caller.
  const locked = staffDomainChangeReason(next, (current.domains as Record<string, string> | undefined)?.staff);
  if (locked) throw new Error(`Settings not saved: ${locked}`);
  const merged = deepMerge(current, next as Record<string, unknown>) as unknown as WardenSettings;
  const stored = encryptFields(merged as unknown as Record<string, unknown>);
  await prisma.wardenSetting.upsert({
    where: { key: KEY },
    create: { key: KEY, value: JSON.stringify(stored), updatedBy },
    update: { value: JSON.stringify(stored), updatedBy }
  });
  /**
   * Record the VALUES, not just which keys moved.
   *
   * This used to be `Object.keys(next).join(', ')`, so turning off
   * `protectInternalSenders` — the switch whose own help text says "turning this off risks
   * deleting your own warnings" — audited as the bare word `protectInternalSenders`. After
   * a bad sweep, "was responder protection on at the time?" was unanswerable: WardenSetting
   * keeps only the latest updatedBy/updatedAt, so there is no value history anywhere else.
   *
   * Secrets are named but never printed. A password in an audit log is a password in a log.
   */
  const changed: string[] = [];
  const sensitiveKeys = new Set<string>(
    FIELDS.filter((f) => 'sensitive' in f && f.sensitive).map((f) => f.key as string)
  );
  const walk = (obj: Record<string, unknown>, prefix = '') => {
    for (const [k, v] of Object.entries(obj)) {
      const path = prefix ? `${prefix}.${k}` : k;
      if (v && typeof v === 'object' && !Array.isArray(v)) {
        walk(v as Record<string, unknown>, path);
      } else if (sensitiveKeys.has(path)) {
        changed.push(`${path}=<changed>`);
      } else {
        changed.push(`${path}=${Array.isArray(v) ? v.join('|') : String(v)}`);
      }
    }
  };
  walk(next as unknown as Record<string, unknown>);

  await prisma.wardenAudit.create({
    data: {
      operator: updatedBy,
      action: 'settings_update',
      detail: changed.join(', ').slice(0, 1000)
    }
  });
  return merged;
}

/**
 * NOT a database setting, and never will be. Root-owned systemd drop-in at
 * /etc/systemd/system/warden-web.service.d/10-destructive.conf.
 *
 * A UI toggle for this could be flipped by anyone who steals a session cookie. This
 * requires root on the host and a service restart.
 */
export function destructiveAllowed(): boolean {
  return process.env.WARDEN_ALLOW_DESTRUCTIVE === '1';
}

/**
 * Who gets notified. An explicit recipients list wins; otherwise every active ADMIN,
 * so a new admin starts receiving alerts without anyone remembering to add them here.
 */
/**
 * Resolve who gets a notification.
 *
 * Roles are additive and combine with the typed list — ticking "responders" and also
 * naming a shared mailbox gives you both. Resolving by ROLE rather than by a typed list
 * means adding somebody to the console adds them to the paging list; a hand-maintained
 * list goes stale the first time somebody changes jobs and nobody finds out until an
 * incident.
 *
 * Disabled accounts are excluded: revoking someone's access should stop the mail too.
 *
 * The fallback matters. A notification that resolves to nobody fails SILENTLY, which is
 * the exact failure this tool exists to fix — 504 staff reports went to a decommissioned
 * tenant for six months because nothing ever said "this went nowhere". If the settings
 * would produce an empty list, every active admin is notified instead.
 */
export async function notifyRecipients(prisma: PrismaClient): Promise<string[]> {
  const s = await getSettings(prisma);
  const out = new Set<string>();

  const roles: string[] = [];
  if (s.mail.notifyAdmins) roles.push('ADMIN');
  if (s.mail.notifyResponders) roles.push('RESPONDER');
  if (s.mail.notifyAnalysts) roles.push('ANALYST');

  if (roles.length) {
    const users = await prisma.wardenUser.findMany({
      where: { role: { in: roles as never }, disabled: false },
      select: { email: true }
    });
    for (const u of users) out.add(u.email.trim().toLowerCase());
  }

  for (const extra of (s.mail.recipients ?? '').split(',')) {
    const t = extra.trim().toLowerCase();
    if (t) out.add(t);
  }

  if (!out.size) {
    const admins = await prisma.wardenUser.findMany({
      where: { role: 'ADMIN', disabled: false },
      select: { email: true }
    });
    for (const a of admins) out.add(a.email.trim().toLowerCase());
  }

  return [...out];
}
