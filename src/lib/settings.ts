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
import { MAIL_DEFAULTS, type MailSettings, type Message, setBrand, getBrand, render, sendMessage } from './mailer';
import { delivery, trySend } from './notice';
import { errText } from './errors';
import { DEFAULT_WATCH } from './remote-tools';
import { EXPORT_WATCH_DEFAULTS, type ExportWatchSettings } from './export-watch';
import { ADMIN_AUDIT_DEFAULTS, type AdminAuditSettings } from './admin-audit';
import { ADMIN_LOG_DEFAULTS, type AdminLogSettings } from './admin-log';
import { DEFAULT_ALWAYS_NOTIFY_TYPES } from './alert-center';
import { DEFAULT_CONSUMER_DOMAINS, EXPOSURE_DAYS_DEFAULT } from './forwarding-watch';
import { currentDestructiveGate, trustedGateEnv } from './app-env';
import type { DestructiveGate } from './host-gate';
import { ALLOWLIST_COOL_OFF_HOURS, ALLOWLIST_COOL_OFF_MAX_HOURS, COOL_OFF_LIST_KEYS, clientListChangeText } from './oauth-clients';
import { KEY_WATCH_DEFAULTS, KEY_WATCH_LIST_KEYS, KEY_WATCH_MINUTES_DEFAULT, prefixListChangeText, type KeyWatchSettings } from './key-watch';
import { GAM_RUN_DAYS_DEFAULT, LEDGER_MODE_DEFAULT, type LedgerMode } from './gam-ledger-settings';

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
    exportWatchMinutes: number;
    adminAuditMinutes: number;
    adminLogMinutes: number;
    retentionMinutes: number;
    updateCheckMinutes: number;
    flagScanMinutes: number;
    /** How often the 'openwork' job looks whether the daily digest is due (0.1.30). */
    openWorkMinutes: number;
    /** How often the key watch reads the token log for the district's keys (0.1.36; 5–60, src/lib/key-watch.ts). */
    keyWatchMinutes: number;
  };
  /**
   * The "needs a human" queue (/queue, src/lib/open-work.ts): how long each kind of item may wait for a
   * person before it is overdue (amber in the navigation; red past twice that), and the optional daily
   * digest of overdue items (tick job 'openwork'). Hours, whole numbers.
   */
  openWork: {
    digest: boolean;
    digestHour: number;
    riskHours: number;
    grantHours: number;
    forwardHours: number;
    /** A forward to a partner agency (0.1.31): medium, usually a working arrangement, so a longer limit. */
    forwardPartnerHours: number;
    verifyHours: number;
    adminEventCriticalHours: number;
    adminEventHours: number;
    adminLogGapHours: number;
    exportHours: number;
    adminFindingHours: number;
    dependencyHours: number;
    huntHours: number;
    jobHours: number;
  };
  retention: {
    loginEventDays: number;
    riskFlagBenignDays: number;
    reportBodyDays: number;
    studentNoticeDays: number;
    exportEventDays: number;
    adminSnapshotDays: number;
    adminFindingDays: number;
    adminEventDays: number;
    /**
     * District-app traces (0.1.36, WardenGrantTrace): service apps and district keys used from the district network.
     * Default 180 — unlike the others it is not 0, because the table grows by thousands of rows a day; never below 30
     * days in code (retention.ts GRANT_TRACE_MIN_DAYS); 0 keeps them forever.
     */
    grantTraceDays: number;
    /**
     * The GAM run ledger (0.1.37, WardenGamRun / WardenGamRunEnd): every GAM command Warden ran, with its mailbox
     * lists and search queries. Default 90, 14–400 (src/lib/gam-ledger-settings.ts) — never 0: the key watch matches
     * its own service account's token-log events against these rows, so they must outlive its 7-day catch-up.
     */
    gamRunDays: number;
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
    /**
     * Auto-close (by either the flag scan or a verification all-clear) only a flag scoring BELOW
     * this, and only when every reason is on the low-severity list in src/lib/flag-close.ts.
     */
    autoCloseMaxScore: number;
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
    /**
     * 0.1.34 (panel rule C3): the allow-listed client IDs that are DISTRICT SERVICE apps — IT installed them
     * for the domain and nobody can point them at an account of their choosing. Must be a subset of
     * allowClientIds; never a built-in public client or a native one (src/lib/oauth-clients.ts). Their
     * authorizations are never flags: since 0.1.36 they are kept as traces (WardenGrantTrace, one row per app,
     * mailbox and day); every other allow-listed client is public and recorded as a listed row. ADMIN-only and
     * watched; adding one starts the cool-off on the bulk close.
     */
    serviceClientIds: string[];
    allowNames: string[];
    /**
     * Scope classes (src/lib/scope-classes.ts) that make a grant a FLAG: on /grants and the needs-a-human
     * queue, a finding for the flag auto-scan and the verification's closing scan. A grant whose classes
     * are all outside this list is recorded only (0.1.31).
     */
    flagClasses: string[];
    /** Flagged classes that are also emailed. Must be a subset of flagClasses. */
    notifyClasses: string[];
  };
  /**
   * The key watch (0.1.36, src/lib/key-watch.ts, scripts/scan-keys.ts): every authorization by a district key —
   * Warden's own GAM keys, read from its key file, and the keys listed here — checked against the district's egress.
   * ON by default. Every field is watched (audited before → after and emailed).
   */
  /** 0.1.37: plus the GAM run ledger's reconcile mode (src/lib/gam-ledger-settings.ts). */
  keyWatch: KeyWatchSettings & { ledgerMode: LedgerMode };
  forwardWatch: {
    enabled: boolean;
    scanStudents: boolean;
    notify: boolean;
    /**
     * Destination classes (0.1.31, src/lib/forwarding-watch.ts classifyDestination). A destination
     * on a personal-mail provider is "personal" (high); on a partner domain "partner" (medium);
     * anything else outside the district "other" (critical). Exact or dot-boundary subdomain match.
     */
    consumerDomains: string[];
    partnerDomains: string[];
    /** Measure exposure (src/lib/forward-exposure.ts): one count per term, each a quoted Gmail phrase. */
    sensitiveTerms: string[];
    /** How many days of received mail Measure exposure counts. 1–365. */
    exposureDays: number;
  };
  exfilWatch: {
    enabled: boolean;
    windowHours: number;
    maxMessages: number;
    maxExternal: number;
    maxMailboxes: number;
    notify: boolean;
  };
  /**
   * Data-export watch: contacts exports/prints and Google Takeout from the Admin audit logs.
   * mode off | alert | suspend. Suspend ALSO needs the host gate WARDEN_ALLOW_AUTOCONTAIN=1 on
   * the scheduler (never a setting) and is held to host caps; see src/lib/export-watch.ts.
   */
  exportWatch: ExportWatchSettings;
  /**
   * Admin-rights audit: a scheduled, READ-ONLY inventory of who holds which Workspace admin role,
   * alerting on changes and on risky standing conditions. See src/lib/admin-audit.ts.
   */
  adminAudit: AdminAuditSettings;
  /**
   * Admin console activity watch: reads the Admin audit log every few minutes and alerts on the
   * moves that hand over the tenant (new admins, DWD clients, SSO, mail routing, 2-Step policy).
   * READ-ONLY toward Google. See src/lib/admin-log.ts.
   */
  adminLog: AdminLogSettings;
  /**
   * Scheduler health (src/lib/health.ts, src/lib/watchdog.ts, src/lib/heartbeat.ts): the watchdog in
   * warden-web that emails when the scheduler stops, hangs, skips a job or a job keeps failing, and
   * the outside heartbeat — a URL the scheduler fetches between jobs and after every pass, so a service outside
   * the Google tenant notices when Warden goes quiet. ON by default (it is health, not a detector);
   * the ping URL is blank (off) until an ADMIN sets one. Encrypted at rest (SENSITIVE_KEYS).
   */
  health: {
    /** Whether the watchdog EMAILS. Its checks, the banner, the card and the webhook run either way. */
    watchdog: boolean;
    tickStaleMinutes: number;
    failStreakAlert: number;
    /** A job reported failing stays so until it has gone this long without a failure (0 = first success). */
    failClearMinutes: number;
    pingUrl: string;
  };
  /**
   * Out-of-band notification for the watchdog's critical conditions (the scheduler stopped or hung, a
   * job stuck). A JSON POST with no personal data; blank = off. Encrypted at rest (SENSITIVE_KEYS).
   */
  notify: {
    webhookUrl: string;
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
    /**
     * Alert Center types (one per line, case-insensitive exact match on the stored `type`) that are
     * always stored and always emailed, whatever their severity. See src/lib/alert-center.ts.
     */
    alwaysNotifyTypes: string;
  };
  baselineWindowDays: number;
  scanLookbackHours: number;
  scanStudentSignIns: boolean;
  homeCountries: string;
  /**
   * Home regions (0.1.32): comma-separated ISO 3166-2 codes (e.g. US-XX) whose sign-ins get a neutral
   * "home" tag and the opt-in home/away filter on /queue and /risk. A LABEL, never trust: nothing that
   * scores, scans, verifies or closes a flag reads it (assessRisk, scan-flags, verify-signins,
   * canAutoClose, bulkCloseHold). Read it with parseHomeRegions(). District data: DB only.
   */
  homeRegions: string;
  riskFlagThreshold: number;
  /**
   * The evidence-gated "close scanned novelty-only flags" action on /risk (0.1.32, src/lib/bulk-close.ts).
   * OFF by default — closing flags without a person reading each one is a district decision. The rule's
   * safety floors (score cap 70, the reason subset, the hosting-ASN list, the 2SV gate, 180-day retention
   * of bulk-closed flags) are code constants, not settings: these can only TIGHTEN it. Read it through
   * bulkCloseOptions(), which clamps a stored value back inside the limits.
   */
  bulkClose: {
    enabled: boolean;
    /** Most flags one batch may close; a preview over this is refused, never trimmed. 1–100. */
    maxPerBatch: number;
    /** A flag younger than this is never bulk-closed (it belongs to auto-scan / verification). 7–90. */
    minAgeDays: number;
    /** The account scan must be newer than this. 1–7. */
    scanFreshDays: number;
    /** One address per line: mailboxes never bulk-closed (superintendent, business office, payroll, HR). */
    protectedMailboxes: string;
    /**
     * Hours the bulk close (and the one-time backlog close) stay refused after the client-ID allow-list or
     * its service list is loosened (0.1.34). 24–720; the code floor ALLOWLIST_COOL_OFF_HOURS applies whatever
     * this says, so it can only lengthen the cool-off.
     */
    allowListCoolOffHours: number;
  };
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
    // Reads the contacts and Takeout audit logs (two small report calls, not a mailbox walk), so
    // it can run often. Runs only when exportWatch.mode is not 'off'.
    exportWatchMinutes: 15,
    // The admin-rights audit: a handful of small reads (roles, assignments, the members of each
    // group holding a role, the admins' accounts), so daily is plenty — a change to who is an
    // admin is caught within a day. Runs only when adminAudit.enabled is on.
    adminAuditMinutes: 1440,
    // The admin activity watch: one `gam report admin` over the minutes since the last run (plus
    // the overlap), a user_accounts read and one login read per break-glass account — small, so it
    // runs often: a DWD client or a mail route added at 08:00 is emailed by about 08:10. Runs only
    // when adminLog.enabled is on.
    adminLogMinutes: 10,
    // How often the PII retention prune runs. Daily is ample; it does nothing unless a
    // retention period below is set.
    retentionMinutes: 1440,
    // How often to ask GitHub whether a newer Warden has shipped. Daily is plenty and does
    // nothing unless the update check below is turned on. 0 disables.
    updateCheckMinutes: 1440,
    // How often to auto-scan NEW sign-in risk flags for takeover persistence. Does nothing
    // unless flagScan.enabled is on.
    flagScanMinutes: 10,
    // How often the 'openwork' job looks whether the daily needs-a-human digest is due. A few small
    // queries; it emails at most once a day, and only when openWork.digest is on.
    openWorkMinutes: 30,
    // The key watch (0.1.36): a few small filtered token-log reads, one per district key. Every 15 minutes, so a
    // stolen key used from outside the district network is emailed within about a quarter of an hour. 5–60.
    keyWatchMinutes: KEY_WATCH_MINUTES_DEFAULT
  },
  openWork: {
    // The daily digest of overdue items is OFF until an ADMIN turns it on and picks the hour: an email
    // the team did not ask for is how people learn to ignore Warden's email.
    digest: false,
    // Local time (Settings → General → time zone). 7 = the first run at or after 07:00.
    digestHour: 7,
    // How long an item may wait for a person before it is overdue. The likely-takeover kinds are short.
    riskHours: 24,
    grantHours: 24,
    forwardHours: 24,
    // A forward to a known partner agency is usually a working arrangement to confirm, not a takeover.
    forwardPartnerHours: 72,
    verifyHours: 4,
    adminEventCriticalHours: 4,
    adminEventHours: 24,
    adminLogGapHours: 24,
    exportHours: 72,
    adminFindingHours: 72,
    dependencyHours: 72,
    huntHours: 72,
    jobHours: 24
  },
  retention: {
    // PII minimisation. 0 = keep indefinitely (default, so an upgrade never surprise-deletes).
    // Set a period to time-box each table. loginEventDays should be >= your baseline window
    // (schedule/baselineWindowDays) or scoring loses history. See prunePii in src/lib/retention.ts.
    loginEventDays: 0,
    riskFlagBenignDays: 0,
    reportBodyDays: 0,
    studentNoticeDays: 0,
    // Data-export watch events that are reviewed or were ignored. Never shorter than the longest
    // possible lookback (31 days), or a pruned event would be read again as new.
    exportEventDays: 0,
    // Admin-rights audit snapshots. The newest good snapshot is always kept: it is the baseline the
    // next run diffs against, and losing it would make the next run's changes invisible.
    adminSnapshotDays: 0,
    // Admin-rights audit findings that resolved, and reviewed change findings. Open and unreviewed
    // ones are kept whatever their age.
    adminFindingDays: 0,
    // Admin activity watch events a person marked reviewed. Unreviewed ones are kept whatever their
    // age, and never shorter than the watch's longest possible re-read (32 days).
    adminEventDays: 0,
    // District-app traces (0.1.36): one row per app, mailbox and day for service apps and district keys — thousands
    // of rows a day, so 180 days by default (not 0 like the others); never below 30 days in code.
    grantTraceDays: 180,
    // The GAM run ledger (0.1.37): every GAM command Warden ran, with its mailbox lists and queries. 90 days by
    // default, 14–400 — never 0, and never below 14 in code: the key watch matches its own key's uses against it.
    gamRunDays: GAM_RUN_DAYS_DEFAULT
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
    // Empty: no allow-listed app is a district service app until an ADMIN says so (on /grants or here).
    // Public is the safe class: its new authorizations are kept and watched.
    serviceClientIds: [],
    // A convenience allow-list by app-name substring (case-insensitive). Spoofable, so treat a
    // name match as triage help, never proof. Seeded with common mail clients.
    allowNames: [
      'Apple', 'iOS', 'macOS', 'Mac OS', 'Thunderbird', 'Microsoft Outlook', 'Outlook',
      'Mimestream', 'Spark', 'Mailspring', 'eM Client', 'Airmail'
    ],
    // Mail read, mail write and admin/cloud are flagged and emailed. Drive and contacts are RECORDED
    // (stored with their classes, shown apart on /grants) but not flagged or emailed until a district
    // has measured 30 days of them: npx tsx scripts/scan-oauth-grants.ts --dry-run --days 30.
    flagClasses: ['mailWrite', 'mailRead', 'admin'],
    notifyClasses: ['mailWrite', 'mailRead', 'admin']
  },
  // The key watch (0.1.36): ON for every install — it needs only GAM. Egress empty = the Sign-in risk district
  // prefix; no other district keys and no alert-on-use keys until an ADMIN lists them.
  // 0.1.37: the GAM run ledger's reconcile starts in measure mode — it records unmatched uses of Warden's own key and
  // never alarms until an ADMIN switches it to alarm (the posture check says when the last 7 days were clean).
  keyWatch: { ...KEY_WATCH_DEFAULTS, ledgerMode: LEDGER_MODE_DEFAULT, egressPrefixes: [], districtClientIds: [], alertOnUseClientIds: [] },
  forwardWatch: {
    // A scheduled tenant-wide audit of auto-forwarding, registered forwarding addresses and
    // delegates — the BEC persistence that survives a password reset. Off by default: it is a
    // heavy GAM pass over every mailbox. An EXTERNAL destination (outside the district) is the
    // exfil signal and lands in the review queue; internal items are recorded but not alarmed.
    enabled: false,
    // Staff only by default. Students add ~6,000 mailboxes to an already heavy pass.
    scanStudents: false,
    notify: true,
    // 0.1.31: where an external destination goes. Personal-mail providers (freemail and consumer ISP
    // mail) are "personal" (high); partner domains — blank until the district names its agencies —
    // are "partner" (medium); everything else outside the district stays "other" (critical).
    consumerDomains: [...DEFAULT_CONSUMER_DOMAINS],
    partnerDomains: [],
    // Measure exposure counts received mail, and one count per term here. Blank: received mail only.
    sensitiveTerms: [],
    exposureDays: EXPOSURE_DAYS_DEFAULT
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
  exportWatch: {
    // Watches the contacts and Takeout audit logs for data leaving an account — an attacker who
    // takes over a staff account exports the contact list to phish everyone the victim knows, or
    // runs Takeout. OFF by default. Measured on a district tenant over 180 days, every contacts
    // export and nearly every staff Takeout (mostly Chrome bookmarks) was routine, so 'suspend'
    // acts only on VOLUME (suspendContacts summed over windowMinutes) or an export CORROBORATED by
    // an open risk/grant/forward flag, never on a student, an exempt account or a stale event —
    // and only when the host also sets WARDEN_ALLOW_AUTOCONTAIN=1, within the host caps.
    // Everything else alerts.
    ...EXPORT_WATCH_DEFAULTS
  },
  adminAudit: {
    // A scheduled inventory of Workspace admin roles: who holds what, through which group, with
    // what 2-Step and sign-in history. OFF by default. Read-only — it never changes a role. Alerts
    // on every CHANGE (an assignment added or removed, a role's privileges changing, a new super
    // admin, someone moving up a tier) and once on each risky standing condition.
    ...ADMIN_AUDIT_DEFAULTS
  },
  adminLog: {
    // Reads the Admin console audit log every few minutes. OFF by default, like the other takeover
    // detectors: measure first with `scripts/scan-adminlog.ts --dry-run`. Read-only toward Google.
    // Critical events (a new admin, a DWD client with mail/admin/Drive scopes, SSO, a domain, mail
    // routing, 2-Step policy, …) are always emailed; high ones per notifyHigh.
    ...ADMIN_LOG_DEFAULTS
  },
  health: {
    // The watchdog: ON by default, because it watches Warden itself rather than the tenant — a
    // stopped timer or a hung tick otherwise leaves every page calm and green. It emails the
    // notification recipients once when a problem starts and once when it clears.
    watchdog: true,
    // The timer fires every ~2 minutes; 15 minutes without a pass starting is a stopped scheduler.
    tickStaleMinutes: 15,
    // One failure is often a Google blip; three in a row is a job that is not working.
    failStreakAlert: 3,
    // A job that fails on and off is one problem: it is reported clear only after an hour with no
    // failure, not on the first success between two streaks.
    failClearMinutes: 60,
    // Blank = no outside heartbeat. A healthchecks.io-style ping URL (https only).
    pingUrl: ''
  },
  notify: {
    // Blank = off. Receives a JSON POST (no personal data) for critical watchdog conditions.
    webhookUrl: ''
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
    autoCloseClean: false,
    // Even with auto-close on, a flag scoring 80+ ("high" and above) always waits for a person.
    autoCloseMaxScore: 80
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
    ].join(', '),
    // Google's tenant-admin alerts: a new admin, a super admin password reset, an SSO change, a
    // domain-wide export. These hand over the whole tenant, and Google rates several of them below
    // HIGH, so schedule.notifySeverities alone would never mail them. Product strings, not data.
    alwaysNotifyTypes: DEFAULT_ALWAYS_NOTIFY_TYPES.join('\n')
  },
  baselineWindowDays: 45,
  scanLookbackHours: 8,
  // Off by default: it is a much larger population and a much noisier queue, and a
  // district should choose to take that on. The events cost nothing either way.
  scanStudentSignIns: false,
  // ISO country codes where sign-ins are ordinary. Anything else is flagged on its own.
  homeCountries: 'US',
  // A label and filter only (0.1.32). Blank: no "home" tag. The district's own regions live in the DB.
  homeRegions: '',
  riskFlagThreshold: 50,
  bulkClose: {
    // Off until the district has read the dry run (scripts/bulk-close-dryrun.ts) and decided.
    enabled: false,
    maxPerBatch: 100,
    minAgeDays: 7,
    scanFreshDays: 7,
    // Blank in the product; a district lists its superintendent, business office, payroll and HR here.
    protectedMailboxes: '',
    // 0.1.34: the code floor. Raise it to wait longer after the client-ID allow-list is loosened.
    allowListCoolOffHours: ALLOWLIST_COOL_OFF_HOURS
  },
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

/** The WardenSetting row that holds the settings blob. The Host posture check (posture-host.ts) reads it raw. */
export const SETTINGS_KEY = 'settings';
const KEY = SETTINGS_KEY;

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
    help: 'The start of your public egress address as Google sees it, e.g. "203.0.113." for a /24. Sign-ins from it are somebody inside a building and score lower. Search "what is my IP" from a district PC if unsure. Blank disables the on-network adjustment. Since 0.1.36 it is also the key watch\'s district network while Settings → Key watch lists no egress prefixes: a district key used from an address outside it is an alarm, and the flag auto-scan sets aside a district key\'s authorizations from inside it. Too wide lets a stolen key pass as the district\'s; blank or unusable leaves district keys unchecked. Every change is recorded with its old and new value, emailed to the notification recipients, and stops the bulk close and the backlog close for the cool-off (below).' },
  { section: 'Google Workspace', key: 'sweepWarningLabel', label: 'Warning label on swept mail', type: 'text',
    help: "After a sweep, everything it trashed gets this label as a red chip beside the subject, visible in Trash and in search for anyone who goes looking. Gmail does not allow a delivered message to have its subject or body changed, so a label is the strongest marker possible without destroying the evidence. Only mailboxes the sweep actually hit receive the label. Leave blank to disable." },
  { section: 'Google Workspace', key: 'maxToTrashPerMailbox', label: 'Max messages to trash per mailbox', type: 'number',
    help: 'GAM silently under-deletes without this. Capped at the host ceiling, 50 unless the host sets WARDEN_SWEEP_MAX_PER_MAILBOX: a larger value, or 0 (which GAM reads as no limit), is treated as the ceiling. The ceiling is a host setting, not a UI one. A sweep whose scope has more than this many matching messages in one mailbox is refused rather than run partially — use the hand-picked path for that mailbox.' },
  { section: 'Google Workspace', key: 'scanTimeoutSeconds', label: 'Job timeout (seconds)', type: 'number',
    help: 'The kill timer, in seconds, for each GAM run of a job (scope, verify, sweep, the trash label pass, account checks) and, since 0.1.37, for the scheduled quarantine pull and the sign-in scan\'s login report. 60 to 7200: Warden stops every GAM run after 2 hours, so more is refused. Default 1800; a full-domain scan of about 1,400 mailboxes takes 8-15 minutes. Too low: domain-wide scans, the quarantine pull and the sign-in read are killed and fail every run (shown as INCOMPLETE, never clean). Too high: a hung GAM holds its job that long.' },
  { section: 'Sign-in risk', key: 'baselineWindowDays', label: 'Baseline learning window (days)', type: 'number',
    help: 'How much sign-in history each mailbox is scored against. Used by BOTH the scheduled scan and the backfill script — they previously disagreed, so history was built against one window and scored against another. Wider means better baselines and fewer false positives; a network seen once is never treated as normal.' },
  { section: 'Sign-in risk', key: 'homeCountries', label: 'Home countries (ISO codes, comma-separated)', type: 'text',
    help: 'A sign-in located outside these countries is flagged on its own and is never auto-filed as benign, whatever network it came from. Default US. Add CA or MX if staff routinely cross the border. A VPN exit abroad still flags — the reason text says so, but a person should still confirm it.' },
  { section: 'Sign-in risk', key: 'homeRegions', label: 'Home regions (ISO 3166-2 codes, comma-separated — a label only)', type: 'text',
    help: 'A label, not trust. Up to 4 state or province codes — the country, a hyphen and the region, for example US-OH, CA-ON — each in a country under Home countries. A sign-in Google located in one gets a neutral "home" tag in the Where column on Needs a human and Sign-in risk, and those pages offer opt-in home / away filters. It never lowers a score, never skips an auto-scan or a sign-in verification, never makes a flag closable (by auto-close or bulk close), never changes the sort, and is never the default filter: nothing that scores, scans, verifies or closes a flag reads it. Blank by default (no tag). Set badly it only mislabels, but do not add a region because a carrier or VPN lands there: VPN, cloud and phishing-kit proxies near a district geolocate to its own region more than anywhere else, and AT&T Mobility IPv6 geolocates to US-TX wherever the handset is. A "home" tag is never evidence the person was at home. Every change is recorded with its old and new value and emailed to the notification recipients.' },
  { section: 'Sign-in risk', key: 'scanStudentSignIns', label: 'Score student sign-ins too', type: 'boolean',
    help: 'Off by default. The GAM login report is tenant-wide, so student events are already being fetched and discarded — turning this on costs no extra API calls, it only decides what is kept. Expect a much larger and noisier queue: teenagers use VPNs constantly. The Risk page has Staff and Students tabs and a one-click bulk dismiss for the student side, so the noise can be cleared in a pass rather than scrolled past daily. Students get phished too, and a student account sending internal mail is trusted by staff precisely because it is internal.' },
  { section: 'Sign-in risk', key: 'scanLookbackHours', label: 'Scan lookback (hours)', type: 'number',
    help: 'Overlaps the 6-hourly cadence on purpose.' },
  { section: 'Sign-in risk', key: 'riskFlagThreshold', label: 'Risk flag threshold', type: 'number',
    help: 'A sign-in is flagged at or above this score. 50 is the default and what the scoring was tuned against: Google calling a sign-in suspicious is 40 on its own, a network this person has never used is 20, and a relayable MFA challenge passed from an unfamiliar network — what both confirmed takeovers looked like — is 35. Lower it and ordinary travel starts flagging; raise it above 75 and a single strong signal can no longer raise a flag by itself. Every change is recorded with its old and new value and emailed to the notification recipients.' },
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
  { section: 'Claude', key: 'ai.timeoutSeconds', label: 'Claude timeout (seconds)', type: 'number',
    help: 'How long one triage or Assistant answer may take before Warden stops the CLI and records a timeout. Default 120. Too low and long reports time out with no answer; too high and a hung CLI holds the page that long. The connection test always uses 30.' },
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
    help: 'Gmail’s own "Report phishing" forwards nothing to anybody — it only raises an alert. Without this, those reports are invisible to Warden, and so are Google\'s tenant-admin alerts (see "Always email these alert types"). A read that does not complete — Alert Center refusing access (403), a revoked scope, a timeout — or output that is not the alerts list fails the run: every page then shows a failed-scan banner instead of a quiet "0 new alerts".' },
  { section: 'Alerts', key: 'alerts.excludeTypes', label: 'Alert types to SKIP', type: 'text',
    help: 'Comma-separated. Everything else is stored. Data Loss Prevention is excluded by default — it is ~95% of alert volume and a different workflow. Prefer excluding what you do not want over listing what you do: an allow-list silently misses any new alert type, including custom activity rules you add later. A type on "Always email these alert types" is stored even if it is listed here.' },
  { section: 'Alerts', key: 'alerts.types', label: 'Alert types to ingest (leave blank for all)', type: 'text',
    help: 'Comma-separated, matched exactly against Google’s type names. Leave blank for all. "Data Loss Prevention" is excluded by default: it is ~95% of alert volume and belongs to a different workflow. Types on "Always email these alert types" are stored whatever this says.' },
  { section: 'Alerts', key: 'alerts.lookbackDays', label: 'Alert ingestion lookback (days)', type: 'number',
    help: 'Raise temporarily to backfill history, then lower.' },
  { section: 'Alerts', key: 'alerts.fetchBodies', label: 'Fetch the reported message body', type: 'boolean',
    help: 'Google only returns a ~100 character snippet. With this on, Warden looks the message up by rfc822msgid in the reporter’s own mailbox and stores the full body, sender and payload links — the same detail a Phish Alert Button report gets. Costs one GAM call per new alert.' },
  { section: 'Alerts', key: 'alerts.alwaysNotifyTypes', label: 'Always email these alert types (any severity)', type: 'textarea',
    help: 'One Alert Center alert type per line, exactly as Google names it (the Type column on the Alert Center page); capital letters and extra spaces are ignored, nothing else is. A new alert of one of these types is ALWAYS stored and ALWAYS emailed to the notification recipients — whatever severity Google gives it, whatever "Email only these alert severities" and "Email on new alerts" say, and even if the type is in "Alert types to SKIP" — and it is listed on the Admin rights page. The default is Google\'s tenant-admin alerts: a user granted admin privilege, a super admin password reset, an SSO profile added, updated or deleted, the primary admin changed, a domain data export or customer Takeout started, a suspended user made active, Email/Calendar/Drive/Mobile settings changed, government-backed attacks and suspicious programmatic login. These are how an attacker takes the whole tenant, and Google rates several of them MEDIUM or LOW, so the severity filter alone (default HIGH) never mailed them. Safe default: keep the list. Removing a line means that alert type is mailed only if its severity passes the filter; a misspelt line matches nothing (no error), so after editing, compare with the Type names on the Alerts page. At most 100 types.' },
  { section: 'Schedule', key: 'schedule.alertsMinutes', label: 'Check Alert Center every (minutes)', type: 'number',
    help: 'Cheap — one API call, no per-mailbox scan — so this can be polled hard. This is the channel Gmail’s own "Report phishing" uses, and a credential harvester does its damage in minutes. 0 disables it.' },
  { section: 'Schedule', key: 'schedule.reportsMinutes', label: 'Check the report mailboxes every (minutes)', type: 'number',
    help: 'Expensive: GAM walks every mailbox in the domain no matter how narrow the query, so each run is minutes of work. Lower it if you can afford the load. 0 disables it.' },
  { section: 'Schedule', key: 'schedule.loginScanMinutes', label: 'Sign-in risk scan every (minutes)', type: 'number',
    help: 'Rebuilds baselines and scores new sign-ins. 0 disables it.' },
  { section: 'Schedule', key: 'schedule.knowbe4Minutes', label: 'KnowBe4 roster sync every (minutes)', type: 'number',
    help: 'The roster changes slowly; twice a day is plenty. 0 disables it.' },
  { section: 'Schedule', key: 'schedule.notifyOnNewReports', label: 'Email on new phish reports', type: 'boolean',
    help: 'Sends a digest grouped by campaign whenever an ingest finds reports nobody has seen. A digest that did not go is sent again on the next ingest (reports still NEW), and the job shows as failed until it does. Off: reports still land on the Reports page, and nobody is told.' },
  { section: 'Schedule', key: 'schedule.notifyOnNewAlerts', label: 'Email on new alerts', type: 'boolean',
    help: 'Sign-ins auto-filed as residential are never emailed; only what is left for a human. Alert types on Settings → Alerts → "Always email these alert types" are emailed even when this is off.' },
  { section: 'Schedule', key: 'schedule.notifySeverities', label: 'Email only these alert severities', type: 'text',
    help: 'Comma-separated, e.g. "HIGH" or "HIGH, MEDIUM". Blank means every severity. Everything is stored and visible in the console regardless — this only controls the mail. It does not apply to the types on Settings → Alerts → "Always email these alert types" (Google\'s tenant-admin alerts by default), which are emailed at any severity.' },
  { section: 'Schedule', key: 'schedule.stuckAfterMinutes', label: 'Assume a run is stuck after (minutes)', type: 'number',
    help: 'A job holds a lock while it runs so two scans cannot overlap. If a process is killed the lock would otherwise persist forever and that job would silently stop — after this long the lock is broken. Default 90. The watchdog (Settings → Health) also uses it: a job holding its lock longer than this is "stuck", and a scheduler pass running longer than this is "hung", and each is emailed. Too low and a long but healthy scan (a full report ingest can take 20 minutes) is broken and emailed as stuck; too high and a hung scan blocks every other job that long before anyone hears.' },
  { section: 'Schedule', key: 'schedule.retentionMinutes', label: 'Run the data-retention prune every (minutes)', type: 'number',
    help: 'How often the PII retention prune runs. Daily (1440, the default) is ample. It always prunes the GAM run ledger (90 days by default) and the district-app traces (180 days); the other periods under Settings → Data retention only when set. 0 stops it, and then nothing is ever pruned — including the GAM run ledger, whose rows hold mailbox lists and search queries.' },

  { section: 'Threat feeds', key: 'feeds.enabled', label: 'Pull public threat feeds', type: 'boolean',
    help: 'URLhaus, ThreatFox and OpenPhish. Stored apart from your own confirmed indicators so tens of thousands of unverified rows do not bury them. Matched locally against payload hosts already extracted from reports — never turned into Gmail searches, because Gmail cannot match a domain inside a URL.' },
  { section: 'Threat feeds', key: 'feeds.abuseChAuthKey', label: 'abuse.ch Auth-Key', type: 'text', sensitive: true,
    help: 'Free, from auth.abuse.ch. Required for URLhaus and ThreatFox. Encrypted at rest.' },
  { section: 'Threat feeds', key: 'feeds.urlhaus', label: 'URLhaus (malware URLs)', type: 'boolean',
    help: 'abuse.ch list of URLs serving malware: each sync reads the newest 1,000 (about 14 hours of URLhaus on a normal day), so keep the feed sync interval well under that or URLs in between are missed. On by default, but it needs the abuse.ch Auth-Key above: switched on without one, or with a key abuse.ch refuses, the feed sync fails (the red failed-scan banner) instead of quietly storing nothing. Turn it off if you will not get a key.' },
  { section: 'Threat feeds', key: 'feeds.threatfox', label: 'ThreatFox (IOCs)', type: 'boolean',
    help: 'abuse.ch indicators of compromise (domains, URLs, IPs). On by default and, like URLhaus, needs the abuse.ch Auth-Key: without one the feed sync fails loudly rather than storing nothing. Turn it off if you will not get a key.' },
  { section: 'Threat feeds', key: 'feeds.openphish', label: 'OpenPhish (phishing URLs)', type: 'boolean',
    help: 'Community feed, no key needed.' },
  { section: 'Threat feeds', key: 'feeds.retentionDays', label: 'Discard feed entries older than (days)', type: 'number',
    help: 'Feeds go stale quickly. An indicator nobody has seen in months is noise, not intelligence.' },
  { section: 'Data retention', key: 'retention.loginEventDays', label: 'Delete sign-in history older than (days)', type: 'number',
    help: 'Raw sign-in events (IP, ASN, geo of staff and students). 0 keeps them forever. Set a period to minimise stored PII, but keep it at or above your baseline learning window, or sign-in scoring loses the history it compares against. The same period prunes the OAuth grant watch\'s listed rows (each recorded authorization of an allow-listed public app, with its IP) — never one from the last 90 days, and never one at or after the oldest open sign-in flag\'s sign-in, which the bulk close and the backlog close still read. Every change is recorded with its old and new value and emailed to the notification recipients.' },
  { section: 'Data retention', key: 'retention.riskFlagBenignDays', label: 'Delete reviewed-benign sign-in flags older than (days)', type: 'number',
    help: 'Only flags marked BENIGN are removed. Open flags (NEW/INVESTIGATING) and confirmed compromises are kept as evidence whatever their age. The period counts from the later of the sign-in and the close, so a flag that waited weeks and was closed today is kept the full period from today; a flag closed by a bulk close is kept at least 180 days after it was closed, whatever this says, so a batch can still be reopened and audited. 0 keeps everything. Every change is recorded with its old and new value and emailed to the notification recipients.' },
  { section: 'Data retention', key: 'retention.reportBodyDays', label: 'Clear stored report bodies older than (days)', type: 'number',
    help: 'Clears the full forwarded email body from old phish reports, keeping the report and its metadata. A report confirmed as phishing keeps its body as evidence. 0 keeps all bodies. Every change is recorded with its old and new value and emailed to the notification recipients.' },
  { section: 'Data retention', key: 'retention.studentNoticeDays', label: 'Delete student VPN notices older than (days)', type: 'number',
    help: 'Student handbook notices are an education record (likely FERPA). Set a period to match your records-retention policy; a notice still awaiting review is always kept. 0 keeps them forever. Every change is recorded with its old and new value and emailed to the notification recipients.' },
  { section: 'Data retention', key: 'retention.exportEventDays', label: 'Delete reviewed or ignored data-export events older than (days)', type: 'number',
    help: 'Contacts-export and Takeout events from the Data-export watch. Only rows that were ignored as routine or that someone marked reviewed are removed; anything still open is kept. Never less than 31 days, whatever is set here, so an event the watch can still read back is never recorded twice. 0 keeps them forever. Every change is recorded with its old and new value and emailed to the notification recipients.' },
  { section: 'Data retention', key: 'retention.adminSnapshotDays', label: 'Delete admin-rights audit snapshots older than (days)', type: 'number',
    help: 'Each run of the Admin-rights audit stores a snapshot of every role and who holds it. The newest good snapshot is always kept, because the next run measures its changes against it. 0 keeps them forever. Every change is recorded with its old and new value and emailed to the notification recipients.' },
  { section: 'Data retention', key: 'retention.adminFindingDays', label: 'Delete closed admin-rights findings older than (days)', type: 'number',
    help: 'Removes standing findings that resolved more than this long ago, and change findings someone reviewed more than this long ago. Open findings and unreviewed changes are kept whatever their age. 0 keeps them forever. Every change is recorded with its old and new value and emailed to the notification recipients.' },
  { section: 'Data retention', key: 'retention.adminEventDays', label: 'Delete reviewed admin activity events older than (days)', type: 'number',
    help: 'Critical, high and unknown events kept by the Admin activity watch. Only events someone marked reviewed are removed; unreviewed ones are kept whatever their age. Never less than 32 days, whatever is set here, so an event the watch can still read back is never recorded (and emailed) twice. 0 keeps them forever. Every change is recorded with its old and new value and emailed to the notification recipients.' },
  { section: 'Data retention', key: 'retention.grantTraceDays', label: 'Delete district-app traces older than (days)', type: 'number',
    help: 'One row per app, mailbox and day for the district\'s service apps and district keys used from the district network (OAuth grants → District apps) — thousands of rows a day, so unlike the others this is 180 by default, and never less than 30 days whatever is set here; 0 keeps them forever. A trace is never a flag and nothing holds or closes on one, so pruning removes only the record of routine use; an alert-on-use row whose email has not gone yet is kept. Every change is recorded with its old and new value and emailed to the notification recipients.' },
  { section: 'Data retention', key: 'retention.gamRunDays', label: 'Delete GAM run ledger rows older than (days)', type: 'number',
    help: 'The GAM run ledger (GAM runs page): one row for every GAM command Warden ran — when, from which job, page or by-hand script, by whom, whose mailboxes, and the command itself, search queries and mailbox lists included, so it is personal data and is pruned with the rest. Default 90; a whole number from 14 to 400. It cannot be 0 and is never shorter than 14 days whatever is stored: the key watch matches every use of Warden\'s own key against these rows (the token log arrives late, and the watch catches up over up to 7 days), so pruned too early, Warden\'s own work would read as uses no GAM run explains. Longer keeps more history for an investigation; shorter keeps less personal data. Every change is recorded with its old and new value and emailed to the notification recipients.' },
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
    help: 'Comma-separated. "Splashtop" approves it for anyone; "PuTTY@jdoe" only for that person (their sign-in name); "Parsec@LAB-PC-01" only on that PC. Anything installed but not listed is flagged.' },
  { section: 'CrowdStrike', key: 'crowdstrike.minSeverity', label: 'Lowest severity to keep', type: 'text',
    help: 'Informational, Low, Medium, High or Critical. Informational is typically most of a tenant\'s alerts. Anything matching a Warden indicator, and every OverWatch lead, is kept regardless.' },
  { section: 'CrowdStrike', key: 'crowdstrike.notify', label: 'Email on high/critical, OverWatch, or indicator match', type: 'boolean',
    help: 'Goes to the notify list, and says plainly whether Falcon BLOCKED it or only DETECTED it. Detected means it ran. An email that did not go is sent again on every pull (until Falcon closes the detection), and the job shows as failed until it does.' },
  { section: 'Schedule', key: 'schedule.falconMinutes', label: 'Pull CrowdStrike detections every (minutes)', type: 'number',
    help: '0 disables.' },
  { section: 'Schedule', key: 'schedule.verifyMinutes', label: 'Send & re-check sign-in verifications every (minutes)', type: 'number',
    help: 'Keep this low (2-5): the deletion check only means something within minutes of the email arriving. 0 disables.' },
  { section: 'Schedule', key: 'schedule.studentVpnMinutes', label: 'Queue student VPN sign-ins every (minutes)', type: 'number',
    help: 'The queue is reviewed by a human, so hourly is fine. 0 disables.' },
  { section: 'Schedule', key: 'schedule.oauthGrantsMinutes', label: 'Check for new OAuth grants every (minutes)', type: 'number',
    help: 'A grant is persistence, not a live-seconds race, so hourly is plenty. Each run re-reads the 3 hours before the last one, because Google writes token events to the log late; a grant read twice is recorded and emailed once. 0 disables (so does turning the watch off below). Every change is recorded with its old and new value and emailed to the notification recipients (0.1.36): slowing or stopping a detector is never silent.' },
  { section: 'OAuth grants', key: 'oauthWatch.enabled', label: 'Watch for new OAuth apps that can read mail, Drive or admin data', type: 'boolean',
    help: 'Watches the Admin token log for grants that can read or change mail, read every Drive file, read contacts or the directory, or reach admin or cloud APIs — the token-takeover persistence a password reset does not revoke and a mailbox sweep cannot see. Which of those are flagged is the next setting; the rest are recorded. The first scan surfaces every mail client staff already use; allow-list those by client ID once and it goes quiet. Turning it off (or back on) is recorded with its old and new value and emailed to the notification recipients (0.1.36).' },
  { section: 'OAuth grants', key: 'oauthWatch.flagClasses', label: 'Flag these classes', type: 'list',
    help: 'One per line, from: mailRead (can read every email — gmail.readonly, gmail.metadata, and full mail access), mailWrite (can send and change mail), admin (admin or cloud access), driveFull (can read every Drive file — drive, drive.readonly; not drive.file), contacts (contacts or the directory). Default mailWrite, mailRead, admin — and those three must stay: this list can only ADD driveFull or contacts, and a list without any of them is refused (it also decides what the flag auto-scan and the verification\'s closing scan call a finding, and which flags may never be closed automatically, so taking mail off it would let a mail-reading takeover app read as clean). A grant with any of these is a flag: on the OAuth grants page and the Needs a human page, and a finding for the flag auto-scan and the verification\'s closing scan (except an app whose client ID is allow-listed). A grant with only other classes is RECORDED: stored with its classes and shown apart on the OAuth grants page, never on the queue or emailed. Adding a class applies to grants recorded from then on; grants already on the Recorded only tab stay there (mark one Investigating or Confirmed there to work it). driveFull and contacts are recorded by default until you have measured 30 days of them (npx tsx scripts/scan-oauth-grants.ts --dry-run --days 30): ed-tech apps ask for Drive constantly, and flagging them unmeasured buries the mail grants that matter. To stop the watch, turn it off.' },
  { section: 'OAuth grants', key: 'oauthWatch.notifyClasses', label: 'Email these classes', type: 'list',
    help: 'One per line; each must also be in "Flag these classes". Default mailWrite, mailRead, admin. A new flag carrying one of these is in the grant-watch email; a flag with only other flagged classes is on the pages but nobody is told. An app that matched only an allowed NAME (its client ID is not allow-listed) is never emailed on its own, whatever this says. Adding a class later emails the NEW flags of that class not yet emailed, in one email — flags, not grants on the Recorded only tab, which are never emailed. Cannot be empty; to stop the email, turn it off below.' },
  { section: 'OAuth grants', key: 'oauthWatch.scanStudents', label: 'Watch student mailboxes too', type: 'boolean',
    help: 'Off by default. Students authorize ed-tech apps constantly; only turn this on if you intend to triage that volume.' },
  { section: 'OAuth grants', key: 'oauthWatch.lookbackHours', label: 'First-scan lookback (hours)', type: 'number',
    help: 'How far back the very first run looks. After that an internal cursor advances each run, so this only bounds the initial batch.' },
  { section: 'OAuth grants', key: 'oauthWatch.allowClientIds', label: 'Allowed OAuth client IDs', type: 'list',
    help: 'One per line. The trustworthy allow-list: a client ID cannot be forged. Add your mail clients and your own service apps here — each flag row shows the client ID to copy. A grant to any other app with mail access is flagged. Also used by the flag auto-scan and the sign-in verification\'s closing scan: a mail-capable app with one of these client IDs is recorded as expected, not as a finding or an alarm (a public one still keeps a flag from being closed automatically, because an attacker can add a stolen account to the same public mail client; since 0.1.35 an app also on Service client IDs never holds a flag, and a public one stops holding it only when Google\'s token log shows its token predates the sign-in, or since 0.1.38 that it was re-authorized after it only from a known network for the user — then clean, basis prior, which closes like service once the read behind it is a day old). Every entry is PUBLIC unless it is also on the service list below: since 0.1.34 a public app\'s new authorizations are still recorded, as listed rows on the OAuth grants page (watched, never queued or emailed), so a stolen account added to iPhone Mail is still seen. Empty by default. Add only clients you recognise: an entry here turns that app\'s grants from flags into receipts on every account. Adding one holds, for the cool-off below (Sign-in risk), the sign-in flags whose scan saw it from the bulk and backlog closes (since 0.1.38 every other flag can close at once); every change is recorded with the IDs added and removed and emailed to the notification recipients.' },
  { section: 'OAuth grants', key: 'oauthWatch.serviceClientIds', label: 'Service client IDs (district apps, a subset of the allowed IDs)', type: 'list',
    help: 'One per line, each also on Allowed OAuth client IDs. A SERVICE app is one IT installed for the whole domain whose data goes only to the district\'s own vendor account, so nobody can point it at an account of their choosing — a Phish Alert add-on, a district-wide add-on that only inserts mail, your own GAM project. Its authorizations are never flags: since 0.1.36 they are kept as traces, one row per app, mailbox and day (OAuth grants → District apps). A GAM key the district runs belongs under Key watch as well, where every use is checked against the district network. Since 0.1.35 a service app never holds a sign-in flag: flags it held turn clean (basis service) on their next scan or re-check, and auto-close and a verification may then close them — that is what goes wrong if a public app is entered here. A change saved here queues no re-check; use Make service / Make public on OAuth grants (which queues them), or Re-check all on Sign-in risk. Empty by default (every allowed app is public, the safe class). Refused: the built-in list of apps anyone connects their own account to (Apple Mail on iOS and macOS, Microsoft/Outlook, Thunderbird, Aqua Mail, OpenAI, Claude) and any app Google has reported as installed on a device. Never enter any other app a person signs up for or connects themselves (another mail client, an AI or productivity service): set badly, a public app marked service would hide an intruder adding a stolen account to it. ADMIN only, also on the OAuth grants page; adding one holds, for the cool-off, the sign-in flags whose scan saw it from the bulk and backlog closes (Sign-in risk), and every change is recorded and emailed to the notification recipients.' },
  { section: 'OAuth grants', key: 'oauthWatch.allowNames', label: 'Allowed app names (substring) — names only, never allow an app', type: 'list',
    help: 'One per line, case-insensitive substring match. A convenience only — an app can rename itself, so a name match never clears a grant: an app whose name matches but whose client ID is not allow-listed is still flagged (on the OAuth grants and Needs a human pages, marked "name matches the allow-list") and still counts on an account check and the flag auto-scan, but it is not emailed on its own. If it is the real app, allow-list its client ID. Seeded with common mail clients.' },
  { section: 'OAuth grants', key: 'oauthWatch.notify', label: 'Email when a new grant is flagged', type: 'boolean',
    help: 'On by default. Emails the notification recipients a digest of new flagged grants in the classes under "Email these classes" (default: read mail, send or change mail, admin) to apps not on the client-ID allow-list. A flag is marked emailed only once the email went: one that did not go is sent again on every run, and the job shows as failed until it does. Off: flags still appear on the OAuth grants page and the Needs a human page, but nobody is told, so a targeted token takeover waits until someone looks; NEW flags not yet emailed go in one email when it is turned back on.' },
  { section: 'Key watch', key: 'keyWatch.enabled', label: 'Watch every use of the district\'s Google keys', type: 'boolean',
    help: 'On by default. Every few minutes Warden reads Google\'s token log for each DISTRICT KEY — its own GAM keys, read from its key file (the service account\'s client ID and GAM\'s admin OAuth client ID; never the private key), and any listed below — and checks every authorization\'s IP address against the district network (the egress prefixes below). A use from outside it, or with no IP address in the log, is an ALARM: an open grant flag on that mailbox that holds the bulk close and the backlog close, emailed at once whatever the OAuth grant watch\'s email setting says. A use from inside is kept as a trace (OAuth grants → District apps). Read-only toward Google: Warden never changes a key or a delegation. Once a day it also lists the keys of its service account (gam show sakeys) and alarms on a NEW key it is not using (an extra key already there at the first inventory is a Host posture warning). With no district network set — neither the prefixes below nor Sign-in risk → District egress IP prefix — nothing can alarm, so the job shows as failing until one is set. Off: nothing alarms on a use of a district key — only a flagged account\'s auto-scan (a FOUND finding) and the admin activity watch (break-glass accounts) still check where one was used, and the OAuth grant watch keeps the uses as service traces. Turning it off is recorded, emailed to the notification recipients and stops the bulk close for the cool-off (Sign-in risk).' },
  { section: 'Key watch', key: 'schedule.keyWatchMinutes', label: 'Check district key use every (minutes)', type: 'number',
    help: 'How often the key watch reads the token log: one small filtered read per district key (two for an OAuth client ID), each re-reading the 3 hours before that key\'s last recorded read because Google writes token events late (a longer stretch is read 4 hours at a time). A whole number from 5 to 60; default 15, so a key used from outside the district network is emailed within about a quarter of an hour. Slower means later alarms, never fewer: every authorization is still read. It cannot be 0 — to stop the watch, turn it off above. Every change is recorded with its old and new value and emailed to the notification recipients.' },
  { section: 'Key watch', key: 'keyWatch.egressPrefixes', label: 'District network (egress prefixes as Google sees them)', type: 'list',
    help: 'One per line: the start of the district\'s PUBLIC address as Google\'s token log shows it, ending with a dot — 203.0.113. for a /24, 203.0. for a /16; an IPv6 /48 as its first three groups and a colon, such as 2001:db8:0: — or one whole address (that address only). Each is matched as an address range, so IPv6 written short by Google (2001:db8::5) still matches. Empty (the default) uses Sign-in risk → District egress IP prefix; then, if NONE of Warden\'s own uses come from that prefix (a cloud or Docker host, say), the key watch raises one critical notice and keeps them unchecked instead of an alarm per mailbox — set this list to end it. Every use of a district key from an address outside all of these is an ALARM, so list every internet line the Warden box and the district\'s GAM machines can leave by (a second provider, a backup line, the box\'s IPv6 prefix on a dual-stack host); run scripts/scan-keys.ts --dry-run to see the networks first. Too narrow: Warden\'s own routine work alarms (each alarm names the address — add it here once you have confirmed it is the district\'s). Too wide: a stolen key used from a neighbouring network passes, so these are refused: CIDR notation (/24), a prefix that stops inside a number, anything wider than a /16 (a /48 for IPv6) and private ranges. With neither this nor the district prefix set, every use is "unchecked" and the posture page warns. At most 20. Every change is recorded with the prefixes added and removed, emailed, and stops the bulk close for the cool-off (Sign-in risk).' },
  { section: 'Key watch', key: 'keyWatch.districtClientIds', label: 'Other district keys (client IDs)', type: 'list',
    help: 'One per line: the client ID of a Google key the district runs on its own machines besides Warden — above all an admin workstation\'s GAM service account (the numeric client_id in its oauth2service.json). Each is watched like Warden\'s own key: a use from outside the district network is an alarm, a use from inside is a trace — and a SERVICE ACCOUNT\'s uses from inside no longer hold sign-in flags. An OAuth client ID (that GAM\'s client_secrets.json) can be listed too unless Google reports it as an app installed on a device, which a GAM Desktop client usually is: its secret is not secret, anyone can put their own account through its consent screen, so it is refused — and when it is accepted, its uses from inside still go through the OAuth grant watch and hold sign-in flags as before; only its uses from outside alarm. Warden\'s own keys are read from its key file and refused here as redundant. Refused too: the built-in list of apps anyone connects their own account to (Apple Mail, Microsoft/Outlook, Thunderbird, Aqua Mail, OpenAI, Claude) and any app Google has reported as installed on a device — a key someone adds their own account to is not a district key. Never list a vendor\'s app or anything a person signs into: a service account\'s uses from the district network stop holding sign-in flags. Empty by default; at most 20. Every change is recorded with the IDs added and removed, emailed, and stops the bulk close for the cool-off (Sign-in risk).' },
  { section: 'Key watch', key: 'keyWatch.alertOnUseClientIds', label: 'Alert on every use (client IDs)', type: 'list',
    help: 'One per line, each also under Other district keys: a key the district rarely uses (an admin workstation\'s GAM) whose every use you want emailed — one line per key, mailbox and day, and again when a day shows a new IP address, even from the district network. Warden\'s own keys are refused: Warden uses them all day and checks every use anyway. Empty by default; at most 20. A busy key here floods the inbox — keep it for keys nobody should use unannounced. Every change is recorded with the IDs added and removed and emailed (removing one does not stop the bulk close).' },
  { section: 'Key watch', key: 'keyWatch.maxKeyAgeDays', label: 'Warn when Warden\'s key is older than (days)', type: 'number',
    help: 'The posture page warns when the key Warden\'s service account authenticates with (from the daily key inventory) was created longer ago than this. A whole number from 30 to 730; default 180. A key that never expires and is never rotated is a copy that keeps working wherever it went; rotate it (the Key watch section of the runbook) and the warning clears. Too high hides an old key; too low warns about one you have just rotated. Every change is recorded with its old and new value and emailed to the notification recipients.' },
  { section: 'Key watch', key: 'keyWatch.ledgerMode', label: 'Unledgered use of Warden\'s key (GAM run ledger)', type: 'select', options: ['measure', 'alarm', 'off'],
    help: 'Since 0.1.37 Warden records every GAM command it runs — when, from which job, page or by-hand script, and whose mail it acts on (the GAM runs page) — and the key watch matches each use of Warden\'s own service-account key from the district network to one of those runs. A use no run explains is "unledgered": a copy of the key used from another machine on the district network, or GAM typed by hand on the box without npm run gam — both look exactly like Warden\'s own work otherwise. Each run explains at most 2 uses per mailbox per hour it ran, so a long run is not a hiding place. measure (the default): unledgered uses are counted and sampled on the GAM runs page and the Host posture check, never alarmed. Run it this way for at least 7 days; the posture check says when the last 7 full days had none and switching is safe. alarm: each unledgered use is an ALARM on that mailbox (a grant flag that holds the bulk close and the backlog close) and a critical email — unless many come at once (the box clock off, a raw command over many mailboxes): then one critical notice instead of an alarm per mailbox. off: not checked. Uses from outside the district network alarm under the key watch whatever this says; GAM\'s admin OAuth client and the other district keys are not judged here. Set badly: alarm before measuring emails an alarm for every routine run that is not ledgered yet (a by-hand GAM command, another machine sharing the key); off hides a copied key used from inside the network. Every change is recorded with its old and new value and emailed; a move down (alarm to measure or off, measure to off) also stops the bulk close for the cool-off (Sign-in risk).' },
  { section: 'Schedule', key: 'schedule.forwardWatchMinutes', label: 'Audit forwarding & delegates every (minutes)', type: 'number',
    help: 'A heavy GAM pass over every mailbox, so daily (1440) is sensible. 0 disables (so does turning the watch off).' },
  { section: 'Forwarding watch', key: 'forwardWatch.enabled', label: 'Audit mailboxes for forwarding and delegates', type: 'boolean',
    help: 'Scheduled tenant-wide check for auto-forwarding, registered forwarding addresses and delegates — the BEC persistence that survives a password reset. A destination OUTSIDE the district is flagged for review, and so is one in another of the district\'s own domains than the mailbox\'s (a staff mailbox forwarding into the student domain, or the reverse); ones in the mailbox\'s own domain are recorded but not alarmed. Heavy: it reads every mailbox, so it runs on the cadence above.' },
  { section: 'Forwarding watch', key: 'forwardWatch.scanStudents', label: 'Include student mailboxes', type: 'boolean',
    help: 'Off by default — students add ~6,000 mailboxes to an already heavy pass.' },
  { section: 'Forwarding watch', key: 'forwardWatch.notify', label: 'Email when a new external forward or delegate appears', type: 'boolean',
    help: 'On by default. Emails the notification recipients when a forward, forwarding address or delegate pointing outside the district appears or comes back. Off: they still land on the Forwarding page, but nobody is told.' },
  { section: 'Forwarding watch', key: 'forwardWatch.consumerDomains', label: 'Personal-mail providers (one domain per line)', type: 'list',
    help: 'A forward or delegate to one of these domains (or a subdomain of one) is sorted as PERSONAL email: raised as high, below an unknown outside address. Default: about 25 well-known freemail and consumer ISP mail domains (gmail.com and Google’s older mail domain, the Microsoft, Yahoo, Apple, AOL, Proton, GMX and Zoho mail domains, and large US cable and phone ISPs). Add the ISPs common in your area. Plain domain names only, matched exactly or as a subdomain on a dot boundary (a look-alike such as gmail.com.example.net is not a match). Emptied, nothing is personal: every outside destination that is not a partner reads as critical. Re-sorted at the forwarding watch\'s next run.' },
  { section: 'Forwarding watch', key: 'forwardWatch.partnerDomains', label: 'Partner agency domains (one domain per line)', type: 'list',
    help: 'Agencies your staff legitimately forward mail to — a county special-education cooperative, a partner district, a contracted service — one domain per line, e.g. partner.example.org (a subdomain such as mail.partner.example.org matches too; evilpartner.example.org does not). A forward there is sorted as PARTNER: raised as medium, with a longer time limit on Needs a human. Blank by default. Add only agencies you have an agreement with: a domain listed here turns a forward to it from critical to medium, and a compromised partner account is exactly how earlier attacks arrived. A personal-mail provider is refused here, and so is a registry suffix many organisations share (a state\'s k12 suffix, or a country\'s school, university or company suffix): it would make every district under it a partner — list each agency\'s own domain. Your own staff and student domains are never partners: a staff forward into the student domain (or the reverse) is sorted as another district domain (high). Re-sorted at the forwarding watch\'s next run.' },
  { section: 'Forwarding watch', key: 'forwardWatch.sensitiveTerms', label: 'Sensitive terms to count when measuring exposure', type: 'list',
    help: 'One term per line, e.g. IEP or 504 plan. Measure exposure on the Forwarding page counts, for each term, how many messages received in the window mention it (as Gmail search finds it: subject, body and attachment text Gmail can read) — an upper bound on how much of that kind of mail could have been forwarded. Letters, digits, spaces, hyphens and periods only, at most 40 characters each and 20 terms; each is searched as one quoted phrase. Blank by default: received mail only. Each term adds one count per measurement; a short common word matches most mail and tells you little.' },
  { section: 'Forwarding watch', key: 'forwardWatch.exposureDays', label: 'Measure exposure over (days)', type: 'number',
    help: 'How many days of received mail Measure exposure counts, ending now (or, for a forward Warden removed, at the removal). Default 30. A whole number from 1 to 365. It is never cut short at the forward\'s "first seen": that is when the watch first noticed it, and it may have been on long before. Longer counts more mail that may never have been forwarded; shorter can miss mail that was. Mail deleted for good (emptied from Trash) is not counted at all, so very long windows also undercount.' },
  { section: 'Schedule', key: 'schedule.exfilWatchMinutes', label: 'Check flagged mailboxes for mass-mail every (minutes)', type: 'number',
    help: 'Cheap — only looks at already-flagged mailboxes — so it can run often. 0 disables (so does turning the watch off).' },
  { section: 'Mass-mail watch', key: 'exfilWatch.enabled', label: 'Check flagged mailboxes for a sending blast', type: 'boolean',
    help: 'When a mailbox is already flagged (sign-in risk, a new mail-capable OAuth grant, or a new external forward), check its sent mail for a blast — a flagged account now sending in bulk is the active exfil/BEC shape. The finding is raised as a high-severity sign-in risk flag so responders act in one place.' },
  { section: 'Mass-mail watch', key: 'exfilWatch.windowHours', label: 'Look back over (hours)', type: 'number',
    help: 'How much of a flagged mailbox’s sent mail each check counts. Default 6. Longer windows catch a slow blast but also count a busy, legitimate day; shorter ones miss a blast spread over an afternoon.' },
  { section: 'Mass-mail watch', key: 'exfilWatch.maxMessages', label: 'Flag at this many sent messages in the window', type: 'number',
    help: 'Default 50. A flagged account that sends this many messages in the window is raised as a high-severity sign-in risk flag. Too low and a teacher emailing a class trips it; too high and a real blast slips under.' },
  { section: 'Mass-mail watch', key: 'exfilWatch.maxExternal', label: 'Flag at this many distinct external recipients', type: 'number',
    help: 'Default 25. Distinct addresses outside the district that a flagged account mailed in the window. Phishing a victim’s contacts looks like this, so it flags even when the total message count is low.' },
  { section: 'Mass-mail watch', key: 'exfilWatch.maxMailboxes', label: 'Most mailboxes to probe per run', type: 'number',
    help: 'A safety cap so one run never probes more than this many flagged mailboxes. Accounts with a new flagged grant or external forward are read every run; the rest (open sign-in flags, and sign-in flags closed in bulk in the last 30 days) take turns, longest-unread first, so every suspect is read within a few runs.' },
  { section: 'Mass-mail watch', key: 'exfilWatch.notify', label: 'Email when a blast is flagged', type: 'boolean',
    help: 'On by default. Emails the notification recipients when a flagged account is caught sending in bulk. That is an active incident, so leave it on unless another tool already pages you. An email that did not go is sent again on every run (while the flag is open), and the job shows as failed until it does.' },
  { section: 'Schedule', key: 'schedule.exportWatchMinutes', label: 'Read the contacts & Takeout logs every (minutes)', type: 'number',
    help: 'Two small audit-log reports per run, not a mailbox walk, so it can run often: an exported contact list is used for phishing within the hour. 15 is the default. Runs only when the Data-export watch mode is not off; 0 also disables it.' },
  { section: 'Data-export watch', key: 'exportWatch.mode', label: 'Mode', type: 'select', options: ['off', 'alert', 'suspend'],
    help: 'off: nothing runs. alert: each run reads the contacts and Google Takeout audit logs, records every export on the Data exports page and emails the team; nothing is ever suspended, and what suspend mode would have done is recorded as "would suspend" so you can measure it first (run it this way for a few weeks). suspend: as alert, and a STAFF account whose export crosses the volume threshold below, or that exports while it has an open sign-in risk, OAuth-grant or external-forward flag, is signed out and suspended with GAM, read back to confirm, and an account check is queued for an ADMIN to review and Un-suspend. Auto-suspend ALSO needs the host gate WARDEN_ALLOW_AUTOCONTAIN=1 on the scheduler (a root-owned drop-in for warden-loginscan.service, or the Docker compose .env) — without it, suspend mode records "would suspend" and alerts. It never acts on a Google Workspace admin (super or delegated), a student, a Warden user, the exempt list below or an event older than the age limit, and never more often than the host caps (WARDEN_AUTOCONTAIN_MAX_PER_HOUR, default 2; WARDEN_AUTOCONTAIN_MAX_PER_DAY, default 5, counting every attempt in the same run). It suspends nobody while staff and students share one domain (no separate student domain under Google Workspace), because a student could not be told apart — every qualifying export alerts instead. After a person un-suspends an account, for 24 hours only a new export over the volume threshold suspends it again. Settings is ADMIN-only, so only an ADMIN can choose suspend.' },
  { section: 'Data-export watch', key: 'exportWatch.suspendContacts', label: 'Suspend-eligible at this many contacts exported within the window', type: 'number',
    help: 'Contacts exported or printed by one account, summed over the window below — several small exports in a row count together. Default 300: on a measured district tenant the largest routine single export was 269 contacts. Lower it and people who export their own address book start getting suspended. 1 to 1,000,000.' },
  { section: 'Data-export watch', key: 'exportWatch.windowMinutes', label: 'Window (minutes)', type: 'number',
    help: 'The sliding window the contacts count is summed over. Default 60. 1 to 1440.' },
  { section: 'Data-export watch', key: 'exportWatch.corroborate', label: 'Suspend any export by an account that already has an open flag', type: 'boolean',
    help: 'On by default. An export — of any size, or a Takeout that is not only benign products — by an account with an open sign-in risk flag, a new flagged OAuth grant or a new external forward (raised in the last 24 hours) is suspend-eligible. A recorded-only grant, or one flagged only because its app NAME matches Allowed app names, does not count. That is the takeover shape: the account was already suspicious, and now its data is leaving. Off: those exports only alert.' },
  { section: 'Data-export watch', key: 'exportWatch.takeoutAlertProducts', label: 'Takeout products that matter', type: 'text',
    help: 'Comma-separated Google Takeout product names (as the audit log writes them). A Takeout including any of these alerts, and can suspend if the next setting is on. Default: gmail, contacts, drive, calendar, all. A Takeout of products on neither list (or whose products the log does not say) also alerts.' },
  { section: 'Data-export watch', key: 'exportWatch.takeoutBenignProducts', label: 'Takeout products that are routine', type: 'text',
    help: 'Comma-separated. A Takeout of ONLY these products is ignored. Default chrome — most staff Takeouts are Chrome bookmarks before a device change. A product in both lists counts as one that matters.' },
  { section: 'Data-export watch', key: 'exportWatch.suspendOnTakeout', label: 'Suspend on a Takeout of the products that matter', type: 'boolean',
    help: 'Off by default: staff do take their own Drive or Gmail out, and a Takeout takes hours to build, so an alert usually reaches a person in time. On makes such a Takeout suspend-eligible by itself, without volume or an open flag.' },
  { section: 'Data-export watch', key: 'exportWatch.includeStudents', label: 'Watch student accounts too', type: 'boolean',
    help: 'Off by default — students run Takeout constantly (hundreds over six months on a measured tenant). On records and alerts on student exports. A student account is never auto-suspended, whatever this says — and with no separate student domain set, Warden cannot tell a student from staff, so suspend mode suspends nobody.' },
  { section: 'Data-export watch', key: 'exportWatch.exempt', label: 'Never auto-suspend these accounts', type: 'textarea',
    help: 'One full email address per line. Every Warden user is exempt automatically — suspending the people who respond is how an attacker would want this used. An exempt account still alerts.' },
  { section: 'Data-export watch', key: 'exportWatch.maxActAgeMinutes', label: 'Act only on exports newer than (minutes)', type: 'number',
    help: 'If the newest triggering event is older than this, it alerts instead of suspending: Google delivers these logs with a delay, and suspending someone for something hours old — often already explained — does more harm than good. Default 180. 1 to 10080.' },
  { section: 'Data-export watch', key: 'exportWatch.lookbackHours', label: 'Read the logs back (hours)', type: 'number',
    help: 'How far back each run reads. Overlaps runs on purpose — an event is recorded and decided once, by a stable id — and covers the audit-log delay. Default 48. 1 to 720.' },
  { section: 'Data-export watch', key: 'exportWatch.notify', label: 'Email the team about new exports', type: 'boolean',
    help: 'One digest per run listing each account, what it exported, when, from where, and what Warden decided. An account Warden suspended, or tried to, is always emailed, whatever this says — a lock-out nobody hears about is the failure this tool exists to prevent. A digest that did not go is sent again on every run (events nobody has marked reviewed), and the job shows as failed until it does.' },
  { section: 'Schedule', key: 'schedule.adminAuditMinutes', label: 'Audit Workspace admin rights every (minutes)', type: 'number',
    help: 'A handful of small reads — the roles, who holds them, the members of each group that holds one, those accounts and (for dormant admins) their token log — so daily (1440) is plenty: a new admin is reported within a day. Runs only when the Admin-rights audit is on; 0 also disables it.' },
  { section: 'Admin-rights audit', key: 'adminAudit.enabled', label: 'Audit who holds Workspace admin roles', type: 'boolean',
    help: 'Read-only: it never creates, changes or removes a role or a user. Each run reads every admin role and its privileges, every assignment (expanding groups that hold a role, so a member is listed "via" the group), and each admin account\'s suspension, 2-Step and last sign-in, and keeps a snapshot. It alerts on every CHANGE since the last good run — a role assigned or removed, a role\'s privileges changing, a new super admin, someone moving to a higher tier, someone added to a group that holds a role — because granting yourself or an accomplice an admin role is how an attacker keeps access after a password reset. It also raises the standing findings below, each emailed once when first seen (not every day). Tiers: 1 = super admin; 2 = whole-organisation billing, domains, turning services on/off, SSO/security settings or directory sync; 3 = whole-organisation user deletion/suspension, password resets, org units, data deletion/holds/exports, device wipes, groups or security rules; 4 = everything else (org-unit-scoped or read-only).' },
  { section: 'Admin-rights audit', key: 'adminAudit.maxSuperAdmins', label: 'Flag when more than this many accounts are super admins', type: 'number',
    help: 'Every super admin is a full tenant takeover if it is phished. Keep a small number of dedicated super admin accounts; default 3. 1 to 100.' },
  { section: 'Admin-rights audit', key: 'adminAudit.dedicatedAdmins', label: 'Dedicated admin accounts', type: 'textarea',
    help: 'One full email address per line: the accounts that exist only to administer the tenant and are not used for everyday mail. When this list is set, any OTHER account holding tier 1 or 2 rights is flagged — a daily-use mailbox is the one that gets phished. Blank (the default) turns that finding off until you fill it in.' },
  { section: 'Admin-rights audit', key: 'adminAudit.dormantDays', label: 'Flag admins with no sign-in for (days)', type: 'number',
    help: 'An admin account nobody signs in to is a forgotten credential with full rights. Default 90. The Directory reports the last sign-in a few days late, so keep this well above a week. An account that has never signed in counts once it is older than this. 7 to 3650.' },
  { section: 'Admin-rights audit', key: 'adminAudit.checkTokens', label: 'Check dormant admins\' token log for app use', type: 'boolean',
    help: 'On by default. For each dormant admin, read the OAuth token log for the window below (default 30 days). An integration that impersonates an admin through domain-wide delegation leaves no sign-in at all — only token activity — so a "dormant" admin can be in daily use by an app nobody remembers. Such an account is flagged separately ("dormant admin used by an app"). Off: dormant admins are flagged without saying whether an app uses them.' },
  { section: 'Admin-rights audit', key: 'adminAudit.tokenDays', label: 'Token-log window for dormant admins (days)', type: 'number',
    help: 'How many days of the token log the daily audit reads for each dormant admin. Default 30; 1 to 180 (Google keeps 180). The daily read is repeated for every dormant admin every day, so a long window re-reads the same months daily and slows the audit without finding anything new; too short and an integration that runs monthly or termly looks unused. Before suspending an account, run Check dependencies on the Admin rights page instead: it reads the dependency-check window below once, on demand.' },
  { section: 'Admin-rights audit', key: 'adminAudit.maxTokenChecks', label: 'Most dormant admins to check per run', type: 'number',
    help: 'A cap on token-log reads per run, most privileged first. Default 25. 1 to 200. Any beyond it are flagged as dormant with "not checked this run".' },
  { section: 'Admin-rights audit', key: 'adminAudit.ignoreClientIds', label: 'App client ids to ignore in the token log', type: 'textarea',
    help: 'One OAuth client id per line, exactly as the token log prints it (a long number, or an id ending .apps.googleusercontent.com). Activity by these apps does not make a dormant admin count as "used by an app", and Check dependencies lists their token-log activity as ignored rather than as a dependency (a current OAuth grant to one still counts). Put Warden\'s own GAM project here: its tenant-wide mailbox scans touch every account, so without it every dormant admin looks in use and no dependency check can ever come back CLEAR. Blank by default. Add only apps you own; an ignored app that starts impersonating an admin will not be reported. The flag auto-scan leaves these apps\' authorizations out of its history read too, so (0.1.34) adding a public app anyone connects their own account to (Apple Mail, Outlook, Thunderbird, Aqua Mail, OpenAI, Claude), an app on the client-ID allow-list as public, or an app Google reports as installed on a device is refused, and the flag scan never ignores a public one whatever is stored. A change is recorded with the IDs added and removed and emailed to the notification recipients, and an addition stops the bulk close and the backlog close for the allow-list wait (Settings, Sign-in risk).' },
  { section: 'Admin-rights audit', key: 'adminAudit.notify', label: 'Email new standing findings', type: 'boolean',
    help: 'One digest per run, and only when something is NEW: a standing finding first seen — more super admins than the limit, a tier 1 or 2 admin on an account not on the dedicated list, an admin without 2-Step, a dormant admin, a dormant admin used by an app, a suspended user still holding a role, a role held by a service account or an unknown id at tier 3 or above, an assignment set to expire, a role whose privileges could not be read, an admin the Directory does not return. The same finding is never re-emailed daily; one that clears and comes back is new again. Changes to who holds admin rights are always emailed, whatever this says — a new super admin nobody hears about is the persistence this audit exists to catch.' },
  { section: 'Admin-rights audit', key: 'adminAudit.breakGlass', label: 'Break-glass accounts', type: 'textarea',
    help: 'One full email address per line: emergency super admin accounts that nobody uses day to day (for example breakglass@example.org). With the Admin activity watch on, any sign-in by one of these, anything one does in the Admin console, and any app or API acting as one (its token log — a domain-wide delegation client impersonating it leaves no sign-in) is a CRITICAL email within minutes; Warden\'s own GAM client, listed under App client ids to ignore, is not. A password, recovery or 2-Step change on one is high, and so is a failed sign-in attempt: someone is trying its password. Blank (the default) turns this off. Do not list an account people actually use, or every one of their sign-ins becomes a critical email.' },
  { section: 'Admin-rights audit', key: 'adminAudit.dependencyDays', label: 'Dependency check looks back (days)', type: 'number',
    help: 'How far back Check dependencies (the "safe to suspend?" report on the Admin rights page) reads an account\'s token log, the Admin console actions it took and its sign-ins. Default 180, which is also the most: Google keeps these reports for 180 days. Read-only, and only when someone presses the button. A shorter window is faster but can miss an integration that runs once a term or once a year — the report says "no activity in N days", never "unused", for exactly that reason.' },
  { section: 'Admin-rights audit', key: 'adminAudit.knownIntegrations', label: 'Known integrations (client id = name)', type: 'textarea',
    help: 'One "client id = name" per line, for example "123456789012345678901 = Roster sync (vendor)". Check dependencies shows these names beside the OAuth client ids it finds in an account\'s token log and grants, so a report reads "Roster sync" rather than a 21-digit number. Lines starting with # are notes. Blank by default. Names only: a listed app is still reported as a dependency — naming it does not hide it. A wrong name misleads whoever reads the report, so copy the id from the token log or the Admin console (Security → API controls).' },
  { section: 'Schedule', key: 'schedule.adminLogMinutes', label: 'Read the Admin console audit log every (minutes)', type: 'number',
    help: 'One small read of the Admin audit log covering the minutes since the last run (plus the overlap), one user-accounts read, and one sign-in and one token-log read per break-glass account. Default 10: a domain-wide delegation client or a mail route added at 08:00 is emailed by about 08:10, instead of a day later by the admin-rights audit. Runs only when the Admin activity watch is on; 0 also disables it, and the Admin activity page then says in red that nothing is being read. 0 to 1440.' },
  { section: 'Admin activity watch', key: 'adminLog.enabled', label: 'Watch the Admin console audit log', type: 'boolean',
    help: 'Off by default. Read-only: Warden never changes anything in Google here. Each run reads the Admin console audit log, the account changes people make to themselves (password, recovery, 2-Step), and the sign-ins and token log of the break-glass accounts listed under Admin-rights audit. CRITICAL — a new admin or role, a domain-wide delegation client with mail, admin, Drive or cloud-platform scopes, a single sign-on change, a domain added or removed, a Gmail routing, gateway, compliance or forwarding-policy change, a mail-routing destination added to a mailbox, a 2-Step or session-control policy change, a trusted app, an export from the security investigation tool, the user list downloaded, Warden\'s own GAM client losing its delegation, or a break-glass account signing in, acting or used by an app — is always emailed. HIGH covers other changes worth a look; password, recovery, 2-Step, suspend, delete, rename, org-unit and token changes only on admin and break-glass accounts (on anyone else they are routine); and a burst of user suspends or deletes by one account (the threshold below). Event names Warden does not know, in security categories or about an admin, are kept as UNKNOWN. Everything else is counted, not stored. One email per admin per ten minutes. Measure first: npx tsx scripts/scan-adminlog.ts --dry-run.' },
  { section: 'Admin activity watch', key: 'adminLog.notifyHigh', label: 'Email high and unknown events too', type: 'boolean',
    help: 'On by default. Critical events are always emailed while the watch is on, whatever this says. Off: high and unknown events are still kept on the Admin activity page, but nobody is told, and any not yet emailed are not retried. On a measured district tenant the high events ran at a few dozen a month, mostly rule and Gmail-setting edits, grouped into far fewer emails.' },
  { section: 'Admin activity watch', key: 'adminLog.overlapMinutes', label: 'Re-read the last (minutes) each run', type: 'number',
    help: 'Each run reads from where the last one stopped minus this overlap, because Google can deliver an event to the audit log after later ones. Re-reading costs a few dozen events and nothing else: each event is kept, and emailed, once. Default 60. Too short and an event Google delivers late is never read; 5 to 1440.' },
  { section: 'Admin activity watch', key: 'adminLog.maxCatchUpHours', label: 'After an outage, catch up at most (hours)', type: 'number',
    help: 'After the scheduler was down, the next run reads back to where the last one stopped — up to this many hours. Longer than that (the watch was switched off for a while), it starts this far back, so turning the watch back on does not email weeks of history; the stretch it skipped is shown in red on the Admin activity page, with the --dry-run command that reads it, until an ADMIN acknowledges it. Default 72 (a long weekend). Too short and an ordinary outage leaves a gap to read by hand. 1 to 720.' },
  { section: 'Admin activity watch', key: 'adminLog.bulkThreshold', label: 'Flag a burst of user suspends or deletes at (accounts)', type: 'number',
    help: 'One at a time, suspending, deleting or archiving a user is routine help-desk work and is not kept. When one account suspends, deletes or archives this many users within about ten minutes (two clock blocks of ten minutes), the burst is kept as one HIGH event naming the account, the count and some of the users — a taken-over admin locking the district out does hundreds. Default 50: on one measured district, 50 was crossed on 5 days in 180, all planned year-end or licence clean-ups. Too low and every clean-up emails; too high and a targeted lockout of a few dozen staff is routine. 0 turns the rule off; 0 to 100000.' },
  { section: 'Verify', key: 'signinVerify.enabled', label: 'Email staff to verify risky sign-ins', type: 'boolean',
    help: 'After a sign-in Warden rates risky (a VPN or a foreign address Google flagged), email the person to ask whether it was them. A reply of NO, or the email being deleted or filtered within minutes, raises an alarm. A reply of YES lowers the score. The verification never suspends anyone — this puts a human in the loop. Needs a reply mailbox below and email notifications switched on.' },
  { section: 'Verify', key: 'signinVerify.replyMailbox', label: 'Reply mailbox', type: 'text',
    help: 'Where replies go, e.g. signin-verify@example.org. Must be a real mailbox GAM can read (a user or shared mailbox), not a bare Google Group. Create it and point the verification email there.' },
  { section: 'Verify', key: 'signinVerify.minScore', label: 'Only verify at or above this score', type: 'number',
    help: 'Leave at 0 to track your risk flag threshold (the default). Set a specific score to email only stronger flags than that threshold.' },
  { section: 'Verify', key: 'signinVerify.onlyVpnOrForeign', label: 'Only for VPN or foreign sign-ins', type: 'boolean',
    help: 'On by default — these are the cases a person can actually answer. Off emails for every flag at or above the score.' },
  { section: 'Verify', key: 'signinVerify.cooldownDays', label: "Don't re-ask the same person about the same network within (days)", type: 'number',
    help: 'Stops someone who lives behind one VPN from being emailed daily, which is how people learn to ignore it.' },
  { section: 'Verify', key: 'signinVerify.checkMinutes', label: 'Re-check the mailbox after (minutes)', type: 'text',
    help: 'Comma-separated, e.g. "2, 10, 30". After sending, Warden looks at whether the email is still in the inbox at each of these times. A message deleted, trashed or filtered away this quickly is the fingerprint of an attacker\'s auto-delete rule — which is why the subject uses words those rules target.' },
  { section: 'Verify', key: 'signinVerify.helpdesk', label: 'Help desk (shown in the email)', type: 'text',
    help: 'How staff should reach you, filling {helpdesk} in the verification email: a phone number or a short phrase. Default "the help desk". Use contact details staff already know; never a link, because the email teaches people not to click links in security mail.' },
  { section: 'Verify', key: 'signinVerify.subject', label: 'Email subject', type: 'text',
    help: 'Deliberately contains "security" so an attacker\'s delete-the-warnings rule catches it. {code} is added automatically if you leave it out, so replies can be matched back.' },
  { section: 'Verify', key: 'signinVerify.body', label: 'Email body', type: 'textarea',
    help: 'One line per row. Placeholders: {name} {when} {where} {reply} {helpdesk} {sender} {org} {code}. {sender} is the Security sender name under Branding ("District Security" by default), {org} your organisation name, and {code} the per-message reference staff can quote to the help desk. No links — the message asks the person to reply or call, because our own training says not to click links in security email.' },
  { section: 'Verify', key: 'signinVerify.scanAccount', label: 'Scan the account when a verification resolves', type: 'boolean',
    help: 'On by default. When a verification closes, read the account for takeover persistence — forwarding, forwarding addresses, delegates, mail-capable OAuth grants and mail filters that hide security mail or forward outside the district — so the all-clear carries receipts and a hidden forward is caught even when the person never replies. A mail-capable app whose client ID is on Settings → OAuth grants → Allowed OAuth client IDs (Outlook, iOS Mail) is expected and does not raise an alarm. Without a YES reply, a read that fails makes the close "needs review", never all-clear; a YES is all-clear even then, but its risk flag is not auto-closed. Turned off, a verification all-clear never auto-closes its flag, because nothing read the account. Read-only; it changes nothing.' },
  { section: 'Verify', key: 'signinVerify.notifyOnClear', label: 'Email an all-clear when it resolves clean', type: 'boolean',
    help: 'On by default. Sends the notification recipients a short all-clear — who confirmed, where the email ended up, and that the scan found nothing — so a resolved verification is a record, not silence. Turn it off if only the problems should email.' },
  { section: 'Verify', key: 'signinVerify.notifyOnReview', label: 'Email a needs-review when it cannot be confirmed', type: 'boolean',
    help: 'On by default. When nobody answered and the scan could not complete, "clean" cannot be claimed, so this surfaces it for a human rather than letting it pass silently. The louder "account takeover likely" alarm always sends regardless of this setting.' },

  { section: 'Student notices', key: 'studentVpn.enabled', label: 'Queue student VPN sign-ins for building admins', type: 'boolean',
    help: 'When a student account signs in through a VPN or privacy relay, add it to a queue for that building\'s administrator to review. Nothing is emailed to a student automatically — an administrator reviews each one and chooses to send the handbook notice or dismiss it (for example, an iPhone\'s default Private Relay). Needs student sign-in scanning on (Sign-in risk tab).' },
  { section: 'Student notices', key: 'studentVpn.buildingAdmins', label: 'Building administrators', type: 'textarea',
    help: 'One rule per line, "OU-prefix = admin email", e.g. "/Student Accounts/North High = north.admin@example.org". The longest matching Org Unit prefix wins, so a grade-level line overrides a building default. A student whose OU matches nothing is still queued, routed to nobody, visible to admins.' },
  { section: 'Student notices', key: 'studentVpn.schoolHoursOnly', label: 'Only queue sign-ins during school hours', type: 'boolean',
    help: 'Off by default. On limits the queue to school days and hours — useful if you only care about filter evasion on campus. Every row still shows whether it was during school hours either way.' },
  { section: 'Student notices', key: 'studentVpn.schoolDays', label: 'School days (0=Sun … 6=Sat)', type: 'text',
    help: 'Comma-separated day numbers, 0 = Sunday. Default 1,2,3,4,5 (Monday to Friday). Used to label each queued sign-in as in or out of school hours, and to limit the queue when "Only queue sign-ins during school hours" is on.' },
  { section: 'Student notices', key: 'studentVpn.schoolWindow', label: 'School hours (local, HH:MM-HH:MM)', type: 'text',
    help: 'The school day in local time, for example 07:30-15:00 (the default). Read with the UTC offset below. A wrong window only mislabels rows as in or out of school hours; it never sends anything.' },
  { section: 'Student notices', key: 'studentVpn.utcOffsetMinutes', label: 'District UTC offset (minutes)', type: 'number',
    help: 'Used only to label a sign-in as during school hours. US Central: -300 (daylight) or -360 (standard).' },
  { section: 'Student notices', key: 'studentVpn.noticeSubject', label: 'Notice subject', type: 'text',
    help: 'Subject of the handbook notice a building administrator chooses to send a student. Keep it plain and factual; it is sent only when a person approves a row.' },
  { section: 'Student notices', key: 'studentVpn.noticeBody', label: 'Notice to the student', type: 'textarea',
    help: 'One line per row. Placeholders: {when} {building}. Sent only when a building administrator approves a row. Quote your own handbook here — the default paraphrases a typical handbook rule against using a VPN to get around the school web filter.' },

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
  { section: 'Sounds', key: 'sound.volume', label: 'Volume (0-100)', type: 'number',
    help: 'Default 70. Applies to every open console tab; each person can still mute their own browser. 0 is silent, which defeats the alarm.' },
  { section: 'Sounds', key: 'sound.repeatSeconds', label: 'Repeat every (seconds) until someone triages it', type: 'number',
    help: 'Keeps sounding while the alert is still NEW. 0 sounds once per alert. Something like 120 suits a console left open on a wall screen.' },
  { section: 'Sounds', key: 'sound.pollSeconds', label: 'Check for new alerts every (seconds)', type: 'number',
    help: 'How often each open console asks the server. New alerts are only as fresh as the ingest schedule (Schedule tab), so going below 15 buys nothing.' },
  { section: 'Swept-mail notice', key: 'sweep.notifyUsers', label: 'Email users when their mail is swept to Trash', type: 'boolean',
    help: 'Off by default. When on, each person whose mail a sweep moves to Trash gets an email telling them it was removed and why. The message never includes the phishing subject or any link — that would re-expose the lure — it points them at the labelled message in their Trash. A large sweep sends one email per affected mailbox. Needs email notifications on (Notifications tab).' },
  { section: 'Swept-mail notice', key: 'sweep.helpdesk', label: 'Help desk (shown in the email)', type: 'text',
    help: 'How people should reach you, filling {helpdesk} in the swept-mail notice. Default "the IT help desk". Contact details staff already know; never a link.' },
  { section: 'Swept-mail notice', key: 'sweep.notifySubject', label: 'Email subject', type: 'text',
    help: 'Subject of the notice a person gets when a sweep moves their mail to Trash. Never include the phishing subject here: that would deliver the lure again.' },
  { section: 'Swept-mail notice', key: 'sweep.notifyBody', label: 'Email body', type: 'textarea',
    help: 'One line per row. Placeholders: {name} {count} {label} {helpdesk}. {count} renders as "a message" or "N messages"; {label} is the warning label put on swept mail. Deliberately no link to the message — a mail client would re-render the lure.' },
  { section: 'Quarantine', key: 'quarantine.notify', label: 'Email when messages are held in quarantine', type: 'boolean',
    help: 'A digest of new holds to every active ADMIN — not the wider notification list, because held mail can be anyone\'s correspondence — one per quarantine read. Held mail never reached anyone, so this is awareness rather than an alarm — but a superintendent-impersonation ACH request aimed at accounts payable is worth knowing about the same hour, because the attacker will usually try again by phone. A digest that did not go (or with no active ADMIN to send to) is sent again on the next read, and the job shows as failed until it does. Since 0.1.49 the digest names each rule and how many it held, never a held message\'s subject, sender or matched words (they are on the Quarantine page): a rule that also scans internal mail held a digest that quoted them, and every read after emailed about that hold (RUNBOOK, *Warden\'s own email held in quarantine*).' },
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
    help: 'When a sign-in is flagged, automatically read the account for forwarding, forwarding addresses, delegates, mail-capable OAuth grants (an app whose client ID is on the OAuth grants allow-list is expected) and mail filters that hide security or account mail or forward outside the district, and write the result onto the flag — so a flagged account shows up in /risk already checked, instead of a responder running the account check by hand on each one. Read-only; it changes nothing. A flag where persistence is found is moved to INVESTIGATING and (below) can email the team. A scan that cannot finish is retried on the next two runs; after three attempts the flag says "could not check — needs a person" and the team is emailed. It is never recorded as clean, and a run in which no scan completed shows as a failed job. A clean scan of an account where a PUBLIC allow-listed mail app (iOS Mail, Outlook) can read mail is "held for a person": not a finding, and never auto-closed while held — until Google\'s token log shows its token predates the sign-in, or (0.1.38) that it was re-authorized only from a known network for the person: then clean, basis prior, which since 0.1.38 may be auto-closed like service once the read behind it is a day old; a district service app does not hold the flag.' },
  { section: 'Sign-in risk', key: 'flagScan.minScore', label: 'Only auto-scan flags at or above this score', type: 'number',
    help: 'Leave at 0 to use the risk flag threshold. A specific score scans only stronger flags.' },
  { section: 'Sign-in risk', key: 'flagScan.maxPerRun', label: 'Max accounts to auto-scan per run', type: 'number',
    help: 'A cap on GAM load. Each account is five quick reads (and two history reports); 25 per run at the cadence below is plenty for a normal flag rate. Retries of an incomplete scan count toward it, and queued re-checks of found and held flags (0.1.35) share it, after new flags and the backlog.' },
  { section: 'Sign-in risk', key: 'flagScan.scanStudents', label: 'Auto-scan student accounts too', type: 'boolean',
    help: 'Off by default — flags are overwhelmingly staff and students add volume. Turn on to scan flagged student accounts as well.' },
  { section: 'Sign-in risk', key: 'flagScan.notify', label: 'Email when a flagged account has persistence', type: 'boolean',
    help: 'Send the notification recipients a short digest when the auto-scan finds forwarding, delegates, a mail-capable grant not on the allow-list or a hiding/forwarding filter on a flagged account, and when a scan could not be completed after three attempts. An email that does not go is retried every run, and the job shows as failed until it does. A clean scan is recorded on the flag, with what it read. Off: nobody is told, and a could-not-check flag waits on /risk until someone looks.' },
  { section: 'Sign-in risk', key: 'flagScan.autoCloseClean', label: 'Auto-close flags whose scan is clean', type: 'boolean',
    help: 'Mark a NEW flag BENIGN when its auto-scan completed and found nothing AND every reason on it is low-severity — a new network, ASN or region, a consumer VPN, or a note that lowers risk (district network, passkey, no baseline yet) — AND its score is below the limit below. Anything else always stays for a person: a filter created, a sensitive Gmail action, an app granted access, Google calling the sign-in suspicious, a foreign sign-in, a relayable MFA challenge, hosting infrastructure, a mass-mail flag, or any reason Warden does not recognise. A flag where a PUBLIC app on the OAuth client-ID allow-list can read the mailbox also stays (an attacker can add a stolen account to the same app) — unless Google\'s token log shows that app, like any app not on the allow-list, was authorized before the sign-in or re-authorized after it only from a known network for the user (the district network, or one they signed in from before): clean basis "prior" (0.1.38), closed once the read behind it is a day old. A district service app does not hold it. A flag a re-check turns clean on basis "service" or "prior" may be closed, so turn this off before pressing Re-check all if you want to read those. A flag whose auto-scan ever found something or could not check always stays, unless a complete newer scan superseded that finding (a "could not check" never is). A flag that got a sign-in verification email waits for it instead, and is closed only if the verification comes back all-clear, its closing account scan ran, completed and found nothing, and it passes the same test; a NO reply, hidden email, finding, incomplete or switched-off scan always stays open. Off by default. Recorded in the audit log as system:flagscan / system:verify; a closed flag can be reopened from /risk (Benign tab).' },
  { section: 'Sign-in risk', key: 'flagScan.autoCloseMaxScore', label: 'Auto-close only flags scoring below', type: 'number',
    help: 'Default 80: a flag scoring 80 or more (high and critical) is never closed without a person, however clean its scan, even when every reason is low-severity. A whole number from 0 to 100; 0 means nothing is ever auto-closed. Raising it lets stronger flags close unseen — a takeover that left no forwarding, grant or hiding filter scans clean, so the score is what holds it for a person. Applies to both the auto-scan close and a verification all-clear, and caps the bulk close below too (which never closes a flag scoring 70 or more, whatever this says). Every change is recorded with its old and new value and emailed to the notification recipients.' },
  { section: 'Sign-in risk', key: 'bulkClose.enabled', label: 'Offer "close scanned flags" on Sign-in risk (bulk close)', type: 'boolean',
    help: 'Off by default: closing flags without a person reading each one is a district decision. On adds a card to the Sign-in risk page (NEW and Investigating tabs) that previews, and after a RESPONDER or ADMIN confirms with a note, closes as Benign the open flags whose ONLY reasons are a new network, ASN or region; that Google did not call suspicious; that are not on a VPN, hosting or proxy network; whose account scan (the version that also reads the account-change and app-authorization history since the sign-in) came back clean within the freshness limit below; whose account showed a second factor before the sign-in; with nothing else open on the account; scoring below 70 and below "Auto-close only flags scoring below"; and at least the minimum age below. Everything else is held for a person, and the preview lists how many and why. Region plays no part in choosing them. An ANALYST sees the preview but cannot confirm. Each batch is recorded flag by flag, a second person spot-checks a sample before the next batch, and Reopen batch on the Benign tab undoes it (back to Investigating, owned by whoever reopens). Nothing in Google changes. The tests above are code, not settings — the values below can only make them stricter. Turn it on only after the backlog scan has run and you have read what a preview would close. Every change is recorded with its old and new value and emailed to the notification recipients.' },
  { section: 'Sign-in risk', key: 'bulkClose.maxPerBatch', label: 'Bulk close: most flags per batch', type: 'number',
    help: 'The most flags one confirm may close. A preview that would close more is refused, not trimmed — narrow the view (a region filter, or the staff or student tab) and preview again. A whole number from 1 to 100; 100 is the default and the most the code allows. Lower it to keep each batch small enough to read. Every change is recorded with its old and new value and emailed to the notification recipients.' },
  { section: 'Sign-in risk', key: 'bulkClose.minAgeDays', label: 'Bulk close: only flags older than (days)', type: 'number',
    help: 'A flag whose sign-in is younger than this is never bulk-closed: recent flags belong to the auto-scan, auto-close and sign-in verification. A whole number from 7 (the default, and the least the code allows) to 90. It can only be made stricter. Every change is recorded with its old and new value and emailed to the notification recipients.' },
  { section: 'Sign-in risk', key: 'bulkClose.scanFreshDays', label: 'Bulk close: account scan no older than (days)', type: 'number',
    help: 'The clean account scan behind a bulk close must be at most this many days old; a flag with an older scan waits for the backlog scan to read the account again. A whole number from 1 to 7 (the default, and the most the code allows). Lower is stricter: fresher evidence, but more flags wait for a re-scan. Every change is recorded with its old and new value and emailed to the notification recipients.' },
  { section: 'Sign-in risk', key: 'bulkClose.protectedMailboxes', label: 'Bulk close: never close flags on these mailboxes', type: 'textarea',
    help: 'One full email address per line, for example superintendent@example.org: mailboxes whose flags are never bulk-closed, whatever their evidence — the superintendent, the business office, payroll and HR, the accounts a takeover goes after first. Google Workspace admins, Warden users and the operator\'s own mailbox are always held without being listed. Blank by default; at most 500 addresses. A removed address can be bulk-closed from the next preview. Every change is recorded (the addresses added and removed) and emailed to the notification recipients.' },
  { section: 'Sign-in risk', key: 'bulkClose.allowListCoolOffHours', label: 'Bulk close: wait after the client-ID allow-list is loosened (hours)', type: 'number',
    help: 'After an app is added to the OAuth client-ID allow-list or its service list (on Settings, the OAuth grants page or an account check\'s Allow), the bulk close and the one-time backlog close hold, for this many hours, only the flags whose scan saw that app — its new class may be what clears them; every other flag can close at once (0.1.38). Removing an ID has no wait. A loosening that changes what every flag\'s evidence means refuses both closes outright for the same hours, with a message saying when they open: any change to the key watch\'s district network (egress prefixes) or other district keys, the district egress IP prefix above, switching the key watch off, moving the GAM run ledger\'s mode down, adding an app to the admin audit\'s apps to ignore, or a list change Warden cannot read app by app. A whole number from 24 (the default, and the least the code allows) to 720. It can only be made longer: a stolen ADMIN session that lists an app and then closes the flags it touches has to wait a day, while the change email reaches the team. Every change is recorded with its old and new value and emailed to the notification recipients.' },

  { section: 'Schedule', key: 'schedule.flagScanMinutes', label: 'Auto-scan flagged accounts every (minutes)', type: 'number',
    help: 'How often to scan NEW flags. Does nothing unless auto-scan is turned on under Sign-in risk.' },
  { section: 'Schedule', key: 'schedule.updateCheckMinutes', label: 'Check for Warden updates every (minutes)', type: 'number',
    help: 'Daily (1440) is plenty — a release is not an emergency. 0 disables (so does turning the update check off above).' },

  { section: 'Health', key: 'health.watchdog', label: 'Email when Warden goes quiet (watchdog)', type: 'boolean',
    help: 'On by default. Once a minute the console checks the scheduler: no pass started for longer than the stale limit below (the timer stopped), a pass running longer than the stuck limit under Schedule (hung, or killed), a job holding its lock past that limit (stuck), an enabled job not run for more than twice its interval plus the time the scheduler\'s passes are taking (overdue; a job switched off or set to 0 never is), and a job failing the number of runs in a row below. Each problem is emailed to the notification recipients once when it starts and once when it clears — not every minute — and a send that fails is retried the next minute. Off: nobody is EMAILED, but the watchdog still checks — the banner and the Jobs page still show every problem, the webhook below (if set) is still posted for the critical ones, and the outside heartbeat still reports a console that has stopped checking. The email goes through the same Google relay as every other alert, so also set an outside heartbeat below.' },
  { section: 'Health', key: 'health.tickStaleMinutes', label: 'The scheduler is stale after (minutes) with no pass', type: 'number',
    help: 'How long without a scheduler pass starting before the watchdog emails that the scheduler has stopped. The timer fires every two minutes, so the default 15 allows several missed ticks (a reboot, an upgrade) without crying wolf. It is also the least a job can be late before it counts as overdue. 5 to 1440. Too low and a restart or upgrade emails; too high and a stopped timer goes unnoticed that long — every scan, ingest and alert email stops with it.' },
  { section: 'Health', key: 'health.failStreakAlert', label: 'Email when a job fails this many runs in a row', type: 'number',
    help: 'Default 3. A single failure is often a Google blip and already shows the red failed-scan banner; this many in a row is a job that is not working (an expired GAM authorisation, a revoked scope, a full disk), and the watchdog emails it once, then once more when it is clear again (see the next setting). 1 to 100. 1 emails every failure; a high number lets a broken detector sit quiet for hours.' },
  { section: 'Health', key: 'health.failClearMinutes', label: 'A failing job is clear again after (minutes) with no failure', type: 'number',
    help: 'Default 60. A job reported as failing stays failing — on the card, for the watchdog and for the outside heartbeat — after a run succeeds, until it has gone this long without a failure. So a job that fails about half its runs (a flaky Google API) is one problem, emailed once, instead of a "keeps failing" and a "cleared" email every time a new streak reaches the count above, and the outside monitor stays DOWN instead of flapping. 0 to 1440; 0 clears on the first success (the old behaviour, which flaps). Too high and a job that really recovered stays red, and the heartbeat keeps saying /fail, that long after its last failure.' },
  { section: 'Health', key: 'health.pingUrl', label: 'Outside heartbeat URL (blank = off)', type: 'text', sensitive: true,
    help: 'A URL the scheduler fetches (GET, 10-second limit, no redirects followed) after each job it runs — at most once a minute — and at the end of every pass, so a service OUTSIDE your Google tenant notices when Warden goes quiet: every email Warden sends goes through the tenant it protects. "/fail" is added to the path (the healthchecks.io convention), on every ping while it holds, when a job is failing or stuck (the watchdog\'s rules above), when the console\'s watchdog has not checked for 5 minutes (the console and its job worker are down), when a queued job has waited past the stuck limit with nothing running, or when a pass crashed — never for one failed run, so the check does not flap. Create a check on healthchecks.io (period 2 minutes; grace above the "Longest in the last 24 h" figure on the Jobs page, about 25 minutes if a report ingest takes 20, and under the stuck limit) and paste its ping URL, https://hc-ping.com/<id>. Any URL monitor that alerts when pings stop works too; one that does not know "/fail" sees it as a bad ping. https:// only, no user name or password in it. Encrypted at rest and shown masked to its host. A ping that fails never fails the pass; its result is on the Jobs page. Blank by default.' },
  { section: 'Open work', key: 'openWork.digest', label: 'Email a daily digest of overdue items', type: 'boolean',
    help: 'Off by default. Once a day, at the first scheduler run at or after the hour below, the notification recipients get ONE email listing every item on the Needs a human page (/queue) that has waited longer than its limit below, grouped by kind, with how long each has waited, who took it (if anyone) and a link. Nothing overdue means no email. A digest that does not go is sent again on the next run, and the job shows as failed until it does; it is marked sent only once the mail relay accepted it. Off: nobody is reminded; the page and the amber or red navigation badges still show what is waiting.' },
  { section: 'Open work', key: 'openWork.digestHour', label: 'Send the digest at (hour, 0-23, local time)', type: 'number',
    help: 'The hour of the day, in the console\'s time zone (Settings → General), after which the daily digest goes out — the first scheduler run at or after it. Default 7 (07:00), before the working day. A whole number from 0 to 23. Set it to when somebody will read it; a digest that arrives at 02:00 is read at 08:00 with everything else.' },
  { section: 'Open work', key: 'openWork.verifyHours', label: 'Sign-in verification needs a person within (hours)', type: 'number',
    help: 'A verification where the person said NO, the email was hidden, the closing scan found persistence (ALARM), nobody could confirm it (REVIEW) or the email could not be sent. Default 4: a NO or a hidden email is a likely takeover, and the attacker is in the mailbox now. A whole number from 1 to 2160 (90 days); the same range applies to every limit on this tab. Too long and a takeover waits a day for a phone call.' },
  { section: 'Open work', key: 'openWork.adminEventCriticalHours', label: 'Critical admin activity needs a person within (hours)', type: 'number',
    help: 'A critical Admin console event nobody has marked reviewed: a new admin or role, a domain-wide delegation client, single sign-on, mail routing, 2-Step policy, a break-glass account used. Default 4: each of these hands over the tenant, and the person who made it should be asked today.' },
  { section: 'Open work', key: 'openWork.adminEventHours', label: 'Other admin activity needs a person within (hours)', type: 'number',
    help: 'A high or unknown Admin console event (a password or 2-Step change on an admin, a burst of suspends, an event Warden does not know) nobody has marked reviewed. Default 24.' },
  { section: 'Open work', key: 'openWork.riskHours', label: 'Sign-in risk flags need a person within (hours)', type: 'number',
    help: 'A NEW sign-in risk flag, or one INVESTIGATING that no person has taken (the flag auto-scan moves a flag with persistence to INVESTIGATING as system:flagscan — that is not a person working it). Includes flags the auto-scan held or could not check. Default 24.' },
  { section: 'Open work', key: 'openWork.forwardHours', label: 'External forwards need a person within (hours)', type: 'number',
    help: 'An active forward, forwarding address or delegate to outside the district that is still NEW — a personal-mail provider, an unknown outside address, or one not sorted yet — or one that came back after Warden removed it. Mail leaves the district every hour it stays. Default 24. A forward to a partner agency uses the next limit instead.' },
  { section: 'Open work', key: 'openWork.forwardPartnerHours', label: 'Forwards to a partner agency need a person within (hours)', type: 'number',
    help: 'An active forward, forwarding address or delegate that is still NEW and goes to a domain on Settings → Forwarding watch → partner agency domains. Usually a working arrangement to confirm, not a takeover, so the default is 72. A forward to a partner that came back after Warden removed it uses the limit above. Too long and a compromised partner account forwarding mail out waits days for a look.' },
  { section: 'Open work', key: 'openWork.grantHours', label: 'OAuth grant flags need a person within (hours)', type: 'number',
    help: 'A NEW flagged OAuth grant to an app whose client ID is not allow-listed — one that can read or change mail or has admin or cloud access, or carries a class added under Settings, OAuth grants, Flag these classes; including one whose app name only matches Allowed app names. Persistence a password reset does not remove. Recorded-only grants are not on the queue. Default 24.' },
  { section: 'Open work', key: 'openWork.adminLogGapHours', label: 'Unread stretches of the admin log need a person within (hours)', type: 'number',
    help: 'A stretch of the Admin console log the activity watch could not read after an outage, until an ADMIN acknowledges it on Admin activity (after reading it with the dry-run shown there). Default 24.' },
  { section: 'Open work', key: 'openWork.jobHours', label: 'Incomplete sweeps and jobs need a person within (hours)', type: 'number',
    help: 'A sweep, verify or account check that ended INCOMPLETE or ERROR, or a verify that found copies still present, until someone records what they did on the job page. A partial sweep can leave the phish in mailboxes. Default 24.' },
  { section: 'Open work', key: 'openWork.exportHours', label: 'Data-export events need a person within (hours)', type: 'number',
    help: 'A contacts export or Takeout the data-export watch recorded (not ignored) that nobody has marked reviewed. Default 72: most are routine; anything suspended was emailed at once.' },
  { section: 'Open work', key: 'openWork.adminFindingHours', label: 'Admin-rights findings need a person within (hours)', type: 'number',
    help: 'An open admin-rights finding (a role change, an admin without 2-Step, a dormant admin) nobody has marked reviewed. Default 72.' },
  { section: 'Open work', key: 'openWork.dependencyHours', label: 'Dependency-check manual items need a person within (hours)', type: 'number',
    help: 'The newest dependency check on an account that still has manual checks (SAML, alert recipients, sync tools, a vendor API user, SMTP relay) not recorded. Default 72.' },
  { section: 'Open work', key: 'openWork.huntHours', label: 'Indicator hunt hits need a person within (hours)', type: 'number',
    help: 'Messages, reports or sign-ins the indicator hunt matched that nobody has marked reviewed on the Needs a human page (hits are grouped by indicator). Default 72.' },
  { section: 'Schedule', key: 'schedule.openWorkMinutes', label: 'Check whether the needs-a-human digest is due every (minutes)', type: 'number',
    help: 'How often the openwork job looks whether the daily digest (Settings → Open work) is due. A few small database reads; it emails at most once a day. Default 30, so the digest goes within half an hour of its hour. 0 to 1440; 0 (or the digest switched off) stops it. Too high and the digest goes later in the morning.' },
  { section: 'Health', key: 'notify.webhookUrl', label: 'Webhook for critical watchdog alerts (blank = off)', type: 'text', sensitive: true,
    help: 'Optional. When the scheduler has stopped or hung, or a job is stuck, the watchdog POSTs a small JSON message here — once when it starts and once when it clears — as well as emailing, and also with the watchdog\'s email switched off above: {"text", "product", "state", "condition", "job", "jobLabel", "since", "at"}. No mailbox, address or job output is ever in it. The "text" field makes it post readably to a Slack or Microsoft Teams incoming webhook. Any 2xx answer counts as delivered; a redirect is not followed and counts as failed (paste the final URL). A post that fails is retried the next minute. It is posted by the console, so it cannot report the console itself being down — the outside heartbeat does. https:// only, no user name or password in it; encrypted at rest. Blank by default (off).' }
] as const;

// ─── home regions and the bulk close (0.1.32) ────────────────────────────────

/** One ISO 3166-2 code: a two-letter country, a hyphen, one to three letters or digits (US-OH, GB-LND). */
export const HOME_REGION_RE = /^[A-Z]{2}-[A-Z0-9]{1,3}$/;
/** At most this many home regions: a label for "here", not a map of everywhere staff go. */
export const HOME_REGIONS_MAX = 4;

function upperCodes(s: unknown): string[] {
  return typeof s === 'string' ? s.split(',').map((x) => x.trim().toUpperCase()).filter(Boolean) : [];
}

/** Home countries as upper-case codes, read the way scripts/scan-logins.ts reads them (blank = US). */
export function parseHomeCountries(s: string | null | undefined): string[] {
  return upperCodes(s || 'US');
}

/**
 * The home regions setting as distinct upper-case ISO 3166-2 codes, at most HOME_REGIONS_MAX, in the
 * order written. Anything that is not a code is left out (Settings refuses it, so only a row edited by
 * hand can carry one). A LABEL for the neutral "home" tag and the opt-in home/away filters: nothing that
 * scores, scans, verifies or closes a flag may read it (WardenSettings.homeRegions).
 */
export function parseHomeRegions(s: string | null | undefined): string[] {
  const out: string[] = [];
  for (const c of upperCodes(s)) {
    if (!HOME_REGION_RE.test(c) || out.includes(c)) continue;
    out.push(c);
    if (out.length === HOME_REGIONS_MAX) break;
  }
  return out;
}

/**
 * Why a Settings patch's home regions are refused, or null: each must be an ISO 3166-2 code in a home
 * country, at most HOME_REGIONS_MAX distinct. Judged against the home countries the save would leave in
 * place (the patch's, else the stored ones), so narrowing Home countries cannot strand a region in a
 * country that is no longer home. The Settings page and the setup wizard refuse the whole tab on it.
 */
export function homeRegionsSettingsProblem(
  patch: Record<string, unknown>,
  current?: { homeCountries?: string | null; homeRegions?: string | null } | null
): string | null {
  if (!('homeRegions' in patch) && !('homeCountries' in patch)) return null;
  const raw = 'homeRegions' in patch ? patch.homeRegions : (current?.homeRegions ?? '');
  if (typeof raw !== 'string') return 'homeRegions must be text: codes separated by commas';
  const countriesRaw = 'homeCountries' in patch ? patch.homeCountries : (current?.homeCountries ?? '');
  const countries = parseHomeCountries(typeof countriesRaw === 'string' ? countriesRaw : '');
  const codes = [...new Set(upperCodes(raw))];
  for (const c of codes) {
    if (!HOME_REGION_RE.test(c)) return `homeRegions: "${c.slice(0, 20)}" is not an ISO 3166-2 code such as US-OH`;
    if (!countries.includes(c.slice(0, 2))) return `homeRegions: ${c} is not in a home country (${countries.join(', ')})`;
  }
  if (codes.length > HOME_REGIONS_MAX) return `homeRegions: at most ${HOME_REGIONS_MAX} codes`;
  return null;
}

/**
 * The bulk close's tunable limits. Each range is also a code floor: the bulk close reads its settings
 * through bulkCloseOptions(), which clamps a stored value back inside it, so no stored value (a row edited
 * by hand, a save that bypassed the form) can loosen the rule past these.
 */
export const BULK_CLOSE_LIMITS = {
  maxPerBatch: [1, 100],
  minAgeDays: [7, 90],
  scanFreshDays: [1, 7],
  /** 0.1.34: the cool-off after a loosening of the client-ID lists; the floor is the code constant. */
  allowListCoolOffHours: [ALLOWLIST_COOL_OFF_HOURS, ALLOWLIST_COOL_OFF_MAX_HOURS]
} as const;
export const BULK_CLOSE_PROTECTED_MAX = 500;
const MAILBOX = /^[^\s@,;<>"]+@[^\s@,;<>"]+\.[^\s@,;<>"]+$/;

/**
 * The protected-mailbox list as lower-case addresses. Read leniently (any whitespace, comma or semicolon
 * separates), because a reader that dropped a badly written line would UNprotect that mailbox; Settings
 * refuses anything but one address per line.
 */
export function parseProtectedMailboxes(s: unknown): string[] {
  if (typeof s !== 'string') return [];
  return [...new Set(s.split(/[\s,;]+/).map((x) => x.trim().toLowerCase()).filter((x) => MAILBOX.test(x)))];
}

/**
 * Why a Settings patch's bulk-close values are refused, or null. The Settings page and the setup wizard
 * refuse the whole tab on any of these, like the other *SettingsProblem checks.
 */
export function bulkCloseSettingsProblem(patch: Record<string, unknown>): string | null {
  if (!('bulkClose' in patch) || patch.bulkClose === undefined) return null;
  const b = patch.bulkClose as Record<string, unknown> | null;
  if (!b || typeof b !== 'object' || Array.isArray(b)) return 'bulkClose must be a section of settings';
  if ('enabled' in b && typeof b.enabled !== 'boolean') return 'bulkClose.enabled must be on or off';
  for (const [key, [lo, hi]] of Object.entries(BULK_CLOSE_LIMITS) as Array<[keyof typeof BULK_CLOSE_LIMITS, readonly [number, number]]>) {
    if (!(key in b)) continue;
    const v = b[key];
    const n = typeof v === 'number' || typeof v === 'string' ? Number(v) : NaN;
    if (!Number.isInteger(n) || n < lo || n > hi) return `bulkClose.${key} must be a whole number from ${lo} to ${hi}`;
  }
  if ('protectedMailboxes' in b) {
    const v = b.protectedMailboxes;
    if (typeof v !== 'string') return 'bulkClose.protectedMailboxes must be text, one address per line';
    const lines = v.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
    if (lines.length > BULK_CLOSE_PROTECTED_MAX) return `bulkClose.protectedMailboxes: at most ${BULK_CLOSE_PROTECTED_MAX} addresses`;
    const bad = lines.find((l) => !MAILBOX.test(l));
    if (bad !== undefined) return `bulkClose.protectedMailboxes: "${bad.slice(0, 80)}" is not one full email address`;
  }
  return null;
}

export interface BulkCloseOptions {
  enabled: boolean;
  maxPerBatch: number;
  minAgeDays: number;
  scanFreshDays: number;
  /** Lower-case addresses. */
  protectedMailboxes: string[];
  /** Hours the bulk close stays refused after a loosening of the client-ID lists (0.1.34; never below 24). */
  allowListCoolOffHours: number;
}

/**
 * The stored bulk-close settings, made safe to act on: only an explicit `true` enables it, and each limit
 * is clamped to the STRICT edge of BULK_CLOSE_LIMITS (a maxPerBatch of 500 reads as 100, a minAgeDays of
 * 1 as 7, a scanFreshDays of 30 as 7). A value that is not a whole number reads as its default.
 */
export function bulkCloseOptions(cfg: Partial<WardenSettings['bulkClose']> | null | undefined): BulkCloseOptions {
  const c = { ...DEFAULTS.bulkClose, ...(cfg ?? {}) };
  const clamp = (v: unknown, [lo, hi]: readonly [number, number], d: number) => {
    const n = typeof v === 'number' || typeof v === 'string' ? Number(v) : NaN;
    return Number.isInteger(n) ? Math.min(hi, Math.max(lo, n)) : d;
  };
  const L = BULK_CLOSE_LIMITS;
  const D = DEFAULTS.bulkClose;
  return {
    enabled: c.enabled === true,
    maxPerBatch: clamp(c.maxPerBatch, L.maxPerBatch, D.maxPerBatch),
    minAgeDays: clamp(c.minAgeDays, L.minAgeDays, D.minAgeDays),
    scanFreshDays: clamp(c.scanFreshDays, L.scanFreshDays, D.scanFreshDays),
    protectedMailboxes: parseProtectedMailboxes(c.protectedMailboxes),
    allowListCoolOffHours: clamp(c.allowListCoolOffHours, L.allowListCoolOffHours, D.allowListCoolOffHours)
  };
}

// ─── watched settings: before → after, audited and emailed (0.1.32) ──────────

const WATCHED_PREFIXES = ['retention.', 'bulkClose.', 'keyWatch.'];
const WATCHED_EXACT = new Set([
  'retention', 'bulkClose', 'homeRegions', 'riskFlagThreshold', 'flagScan.autoCloseMaxScore',
  // 0.1.34 (panel C3): what is an expected app, and what is a district service app nobody can point at their own account.
  'oauthWatch.allowClientIds', 'oauthWatch.serviceClientIds',
  // 0.1.34 (review): the apps the flag auto-scan's history read leaves out — adding one hides its authorizations.
  'adminAudit.ignoreClientIds',
  // 0.1.36: the key watch (every keyWatch.* field, above) and its cadence; and the OAuth grant watch's switch and
  // cadence — switching a detector off or slowing it is never silent. (They were unwatched only because the 0.1.32
  // list covered what closes and deletes; nothing depended on them staying unwatched.)
  'keyWatch', 'schedule.keyWatchMinutes', 'oauthWatch.enabled', 'schedule.oauthGrantsMinutes',
  // 0.1.36 (K7): the district network prefix — it lowers a sign-in's score, and it is the key watch's egress whenever
  // Key watch lists none, so a change starts the bulk-close cool-off (oauth-clients.ts settingsRowLoosens), which reads
  // it back from its `districtIpPrefix: before → after` form.
  'districtIpPrefix'
]);
/** Client-ID list settings: a change is written `N client IDs → M client IDs (added …; REMOVED …)` (clientListChangeText). */
const CLIENT_LIST_KEY_SET = new Set<string>([...COOL_OFF_LIST_KEYS, 'keyWatch.districtClientIds', 'keyWatch.alertOnUseClientIds']);
/** The key watch's egress list: `N prefixes → M prefixes (added …; REMOVED …)` (prefixListChangeText). */
const PREFIX_LIST_KEY_SET = new Set<string>(['keyWatch.egressPrefixes']);
/**
 * Every list written as added/REMOVED, never as the whole list — and therefore left out of the audit row when
 * unchanged: the bulk-close cool-off reads any other form of these keys as a loosening (src/lib/oauth-clients.ts).
 */
const LIST_KEY_SET = new Set<string>([...CLIENT_LIST_KEY_SET, ...PREFIX_LIST_KEY_SET, ...KEY_WATCH_LIST_KEYS]);

/**
 * Settings whose change decides what Warden deletes, flags or closes without a person: every retention
 * period, the flag threshold, the auto-close score limit, the bulk close, the home-regions label, (0.1.34)
 * the OAuth client-ID allow-list, its service list and the admin audit's apps to ignore in the token log, and
 * (0.1.36) every key-watch setting and its cadence, the OAuth grant watch's switch and cadence, and the district
 * network prefix (the key watch's egress when Key watch lists none).
 * saveSettings records each changed one's old and new value in the settings_update audit row and emails
 * the notification recipients — so "bulk-close a batch, then shorten retention" cannot go unseen.
 */
export function isWatchedSettingKey(path: string): boolean {
  return WATCHED_EXACT.has(path) || WATCHED_PREFIXES.some((p) => path.startsWith(p));
}

export interface WatchedSettingChange {
  key: string;
  label: string;
  before: string;
  after: string;
}

function digPath(obj: unknown, path: string): unknown {
  return path.split('.').reduce<unknown>(
    (a, k) => (a && typeof a === 'object' && Object.prototype.hasOwnProperty.call(a, k) ? (a as Record<string, unknown>)[k] : undefined),
    obj
  );
}

function leafPaths(obj: Record<string, unknown>, prefix = ''): string[] {
  const out: string[] = [];
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined) continue;
    const path = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === 'object' && !Array.isArray(v)) out.push(...leafPaths(v as Record<string, unknown>, path));
    else out.push(path);
  }
  return out;
}

function watchedValue(key: string, v: unknown): string {
  if (v === undefined || v === null) return '(not set)';
  if (typeof v === 'boolean') return v ? 'on' : 'off';
  if (key.startsWith('retention.') && Number(v) === 0) return '0 (keep forever)';
  if (typeof v === 'string') return v.trim() === '' ? '(blank)' : v.trim().slice(0, 300);
  if (Array.isArray(v)) return v.join(', ').slice(0, 300);
  return String(v).slice(0, 300);
}

/**
 * The watched settings a save actually changed (before !== after), in the order the patch names them.
 * A field re-posted with its current value — every field of the tab is in each save — is not a change.
 * The protected-mailbox list is reported as the addresses added and removed, not two whole lists.
 */
export function watchedSettingChanges(
  before: Record<string, unknown>,
  after: Record<string, unknown>,
  patch: Record<string, unknown>
): WatchedSettingChange[] {
  const labels = new Map<string, string>(FIELDS.map((f) => [f.key as string, f.label as string]));
  const out: WatchedSettingChange[] = [];
  for (const key of leafPaths(patch)) {
    if (!isWatchedSettingKey(key)) continue;
    const b = digPath(before, key);
    const a = digPath(after, key);
    if (JSON.stringify(b) === JSON.stringify(a)) continue;
    const label = labels.get(key) ?? key;
    if (CLIENT_LIST_KEY_SET.has(key)) {
      // The client IDs added and removed, never two whole lists (the cool-off reads "added" back from this).
      const t = clientListChangeText(b, a);
      out.push({ key, label, before: t.before, after: t.after });
      continue;
    }
    if (PREFIX_LIST_KEY_SET.has(key)) {
      // 0.1.36: the egress prefixes added and removed (the cool-off reads both directions back from this).
      const t = prefixListChangeText(b, a);
      out.push({ key, label, before: t.before, after: t.after });
      continue;
    }
    if (key === 'bulkClose.protectedMailboxes') {
      const was = parseProtectedMailboxes(b);
      const now = parseProtectedMailboxes(a);
      const added = now.filter((x) => !was.includes(x));
      const removed = was.filter((x) => !now.includes(x));
      const what = [
        added.length ? `added ${added.join(', ')}` : '',
        removed.length ? `REMOVED ${removed.join(', ')}` : ''
      ].filter(Boolean).join('; ');
      out.push({
        key,
        label,
        before: `${was.length} address${was.length === 1 ? '' : 'es'}`,
        after: `${now.length} address${now.length === 1 ? '' : 'es'}${what ? ` (${what.slice(0, 600)})` : ' (same addresses, reformatted)'}`
      });
      continue;
    }
    out.push({ key, label, before: watchedValue(key, b), after: watchedValue(key, a) });
  }
  return out;
}

/** The audit text for one watched change: `key: before → after`. */
export function watchedChangeText(c: WatchedSettingChange): string {
  return `${c.key}: ${c.before} → ${c.after}`;
}

/** The email the notification recipients get when a watched setting changes. */
export function settingsChangedNotice(changes: WatchedSettingChange[], by: string, baseUrl: string): Message {
  const brand = getBrand().productName;
  const n = changes.length;
  const { text, html } = render({
    title: 'Settings changed',
    lede: `${by} changed ${n === 1 ? 'a setting' : `${n} settings`} that decide what ${brand} deletes, flags or closes without a person reading it.`,
    blocks: [
      {
        items: changes.map((c) => ({ title: c.label, meta: c.key, detail: `${c.before} → ${c.after}`, severity: 'high' as const }))
      },
      {
        lines: [
          'Each change is in the audit log (action settings_update) with its old and new value.'
        ],
        note:
          `If you did not expect this, ask ${by} and check Settings. A shorter retention period deletes ` +
          'reviewed records at the next prune; the bulk close closes flags without a person reading each one; ' +
          'a higher flag threshold or auto-close limit lets stronger sign-ins pass without a person; an app added to ' +
          'the OAuth client-ID allow-list or its service list turns that app\'s grants into receipts (adding one also ' +
          'stops the bulk close for at least a day); a detector switched off or slowed (the OAuth grant watch, the key watch) ' +
          'stops seeing what it watched; a change to the key watch\'s district network, its district keys or the district ' +
          'network prefix decides which uses of a district Google key raise an alarm or hold a sign-in flag (any such change, ' +
          'and switching the key watch off, also stops the bulk close for at least a day); moving the GAM run ledger\'s mode ' +
          'down (alarm to measure or off, measure to off) stops a use of Warden\'s key that no GAM run explains from alarming ' +
          '(it also stops the bulk close for at least a day).'
      }
    ],
    cta: { label: 'Open Settings', href: `${baseUrl}/settings` },
    baseUrl
  });
  const keys = changes.map((c) => c.key).join(', ');
  return { subject: `${brand}: settings changed by ${by} — ${keys.length > 120 ? `${keys.slice(0, 117)}...` : keys}`, text, html };
}

/**
 * Email the watched changes and record whether the email went, in its own audit row
 * (settings_update_notice): a notice that did not go is a fact, never silence. Never throws — the
 * settings are already saved and audited by the time this runs.
 */
async function noticeWatchedChanges(
  prisma: PrismaClient,
  merged: WardenSettings,
  changes: WatchedSettingChange[],
  by: string
): Promise<void> {
  const keys = changes.map((c) => c.key).join(', ');
  const res = await trySend(async () =>
    sendMessage(merged.mail, await notifyRecipients(prisma), settingsChangedNotice(changes, by, merged.consoleUrl ?? ''), {
      // Never suppressed as a repeat: the same change made twice (on, off, on) is three changes.
      throttleKey: `settings-watch:${Date.now()}:${Math.random()}`
    })
  );
  const d = delivery(res);
  const detail =
    d.kind === 'sent'
      ? `emailed the notification recipients (${res.recipients?.length ?? 0}) about: ${keys}`
      : d.kind === 'off'
        ? `NOT emailed — email notifications are off (Settings → Notifications); changed: ${keys}`
        : `NOT emailed — ${d.why}; changed: ${keys}`;
  if (d.kind !== 'sent') console.error(`settings: the watched-settings email was not sent (${d.kind === 'off' ? 'email off' : d.why})`);
  try {
    await prisma.wardenAudit.create({
      data: { operator: by, action: 'settings_update_notice', detail: detail.slice(0, 1000) }
    });
  } catch (e) {
    console.error(`settings: could not record whether the watched-settings email went: ${errText(e)}`);
  }
}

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
  // The host-gate env with anything the application's own .env sets removed (app-env.ts): a
  // WARDEN_SWEEP_ALLOW_* written there by the warden user must not unlock a protection.
  const s = enforceSweepProtections(await loadSettings(prisma), trustedGateEnv());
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
  const gateEnv = trustedGateEnv();
  const next = withoutLockedSweepSettings(patch, gateEnv);
  const current = (await getSettings(prisma)) as unknown as Record<string, unknown>;
  // The staff domain is what internal-sender protection keys on, so while the host keeps that
  // protection locked, a set staff domain cannot move (staffDomainChangeReason). The Settings and
  // setup actions check this first and say why; this is the backstop for any other caller.
  const locked = staffDomainChangeReason(next, (current.domains as Record<string, string> | undefined)?.staff, gateEnv);
  if (locked) throw new Error(`Settings not saved: ${locked}`);
  const merged = deepMerge(current, next as Record<string, unknown>) as unknown as WardenSettings;
  const stored = encryptFields(merged as unknown as Record<string, unknown>);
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
   *
   * 0.1.32: a WATCHED setting (isWatchedSettingKey — retention, the flag threshold, the auto-close
   * limit, the bulk close, home regions) that this save actually changed is recorded as
   * `key: before → after`, first, so the row's length cap never cuts it off; and the notification
   * recipients are emailed the same (noticeWatchedChanges, outcome in a settings_update_notice row).
   */
  const watched = watchedSettingChanges(current, merged as unknown as Record<string, unknown>, next as Record<string, unknown>);
  const watchedKeys = new Set(watched.map((c) => c.key));
  const changed: string[] = [];
  const sensitiveKeys = new Set<string>(
    FIELDS.filter((f) => 'sensitive' in f && f.sensitive).map((f) => f.key as string)
  );
  const walk = (obj: Record<string, unknown>, prefix = '') => {
    for (const [k, v] of Object.entries(obj)) {
      const path = prefix ? `${prefix}.${k}` : k;
      if (v && typeof v === 'object' && !Array.isArray(v)) {
        walk(v as Record<string, unknown>, path);
      } else if (watchedKeys.has(path)) {
        continue; // listed first, with its old value
      } else if (LIST_KEY_SET.has(path)) {
        // Unchanged (a change is listed first, above). Not written as `key=a|b|c`: the cool-off on the bulk
        // close reads any other form of these keys as a loosening (src/lib/oauth-clients.ts).
        continue;
      } else if (sensitiveKeys.has(path)) {
        changed.push(`${path}=<changed>`);
      } else {
        changed.push(`${path}=${Array.isArray(v) ? v.join('|') : String(v)}`);
      }
    }
  };
  walk(next as unknown as Record<string, unknown>);

  // The save and its settings_update row commit together or not at all (0.1.34): the allow-list cool-off
  // reads its "added" from that row, so a save whose row failed would be a loosening nobody can see.
  // The notice email goes only after the commit.
  await prisma.$transaction([
    prisma.wardenSetting.upsert({
      where: { key: KEY },
      create: { key: KEY, value: JSON.stringify(stored), updatedBy },
      update: { value: JSON.stringify(stored), updatedBy }
    }),
    prisma.wardenAudit.create({
      data: {
        operator: updatedBy,
        action: 'settings_update',
        detail: [...watched.map(watchedChangeText), ...changed].join(', ').slice(0, watched.length ? 4000 : 1000)
      }
    })
  ]);
  if (watched.length) await noticeWatchedChanges(prisma, merged, watched, updatedBy);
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
  return currentDestructiveGate().allowed;
}

/**
 * The destructive gate with its reason, for the console's notices. Closed, with
 * `closedBy: 'app-env'`, when WARDEN_ALLOW_DESTRUCTIVE or any WARDEN_SWEEP_* is set in the
 * application's own .env — systemd's EnvironmentFile= overrides the root-owned drop-in, and the
 * warden user can write that file (src/lib/host-gate.ts).
 */
export function destructiveGateStatus(): DestructiveGate {
  return currentDestructiveGate();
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
