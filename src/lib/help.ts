/**
 * The in-app help registry: ONE source for the "?" icons (src/components/HelpTip.tsx) and the help
 * guide (/help). CLAUDE.md's Documentation rule says every page, finding type and button that
 * changes something in Google explains itself where the operator sees it, and that the help must
 * match the code. Keeping both surfaces on this one table is how they stay in step; help.test.ts
 * fails when a nav page, a detector's finding kind, a triage state or a response action has no
 * entry here, when a settings field has no help, and when any help text carries district data.
 *
 * Client-safe on purpose: no server imports (HelpTip imports it in the browser). Settings entries
 * are not here — they come from the settings field definitions themselves (help-settings.ts), so
 * the guide cannot drift from the form.
 *
 * Writing an entry: plain words for a district IT person, one to four short sentences. A finding
 * says why it fired and what "clear" looks like. An action says what it changes in Google, who may
 * use it (`who`) and how to undo it (`undo`). No district names, domains, addresses or IP ranges:
 * use example.org and invented names.
 */

export type HelpSection = 'start' | 'pages' | 'findings' | 'actions' | 'settings';

/** The guide's sections, in the order it shows them. */
export const HELP_SECTIONS: ReadonlyArray<{ id: HelpSection; title: string; blurb: string }> = [
  { id: 'start', title: 'Getting started', blurb: 'What Warden is for, who can do what, and the order to work in.' },
  { id: 'pages', title: 'Pages', blurb: 'What each page is for, how to read it, and what to do first.' },
  { id: 'findings', title: 'Findings & what they mean', blurb: 'Why each finding fires and what "clear" looks like.' },
  { id: 'actions', title: 'Actions & how to undo them', blurb: 'Every button that changes something: what it changes, who may press it, and how to put it back.' },
  { id: 'settings', title: 'Settings', blurb: 'Every setting on the Settings page, with its help text. ADMIN only.' }
];

/**
 * Sections of docs/RUNBOOK.md, by their exact heading text. help.test.ts checks each one is still a
 * heading there, so a renamed runbook section fails a test instead of leaving a dead reference.
 */
export const RUNBOOK_SECTIONS = {
  phish: '1. A reported phish (Phish Alert Button / forwarded mail)',
  takeover: '2. A compromised account (confirmed takeover)',
  signin: '3. A risky sign-in (sign-in risk queue)',
  export: '4. A data export (contacts exported, or Google Takeout)',
  admin: '5. A change to admin rights (or an admin-rights finding)',
  adminlog: '6. A change in the Admin console (admin activity watch)',
  decommission: '7. Before you suspend an admin or service account',
  grants: '8. An app granted access to mail, Drive or admin data (OAuth grant watch)',
  forward: '9. An external forward: personal vs partner vs other',
  keywatch: '10. A district Google key used from outside the district network (key watch)',
  ledger: '11. A use of Warden\'s own key that no GAM run explains (GAM run ledger)',
  where: 'Where a sign-in came from (IP location and home regions)',
  backlog: 'Clear the sign-in backlog (backlog scan and bulk close)',
  recheck: 'Re-check found and held flags (0.1.35)',
  dismiss: 'Close selected flags as benign (person dismiss, 0.1.38)',
  quiet:'Warden went quiet (watchdog and outside heartbeat)',
  posture: 'Host posture and the deploy key',
  trust: 'Trust the console\'s certificate (browser warnings)',
  openwork: 'Work the needs-a-human queue (and the daily digest)',
  after: 'After any incident',
  stuck: 'When something will not run'
} as const;
export type RunbookKey = keyof typeof RUNBOOK_SECTIONS;

/** GitHub's anchor for a Markdown heading: lower-case, punctuation dropped, spaces to hyphens. */
export function runbookAnchor(heading: string): string {
  return heading
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s-]/gu, '')
    .replace(/\s/g, '-');
}

export interface HelpEntry {
  title: string;
  /** Plain text, one to four short sentences. */
  body: string;
  section: HelpSection;
  /** A sub-heading inside the section, in the guide. */
  group?: string;
  /** The page this is about or appears on, linked from the guide. */
  href?: string;
  runbook?: RunbookKey;
  /**
   * For a finding the detectors write as free text (a sign-in risk reason, a grant reason, an
   * auto-scan finding): the wording it matches, so the page can attach the right "?" to each line.
   */
  match?: RegExp;
  /** Actions: which Warden role may use it. */
  who?: string;
  /** Actions: how to put it back. */
  undo?: string;
  /** Actions: true when it changes something in Google Workspace (mail, an account, a setting). */
  changesGoogle?: boolean;
}

const G_RISK = 'Sign-in risk reasons';
const G_SCAN = 'Flag auto-scan';
const G_ACCT = 'Account check';
const G_FWD = 'Forwarding & delegates';
const G_GRANT = 'OAuth grants';
const G_EXPORT = 'Data-export decisions';
const G_ADMIN = 'Admin-rights findings';
const G_TIER = 'Admin tiers';
const G_ADMINLOG = 'Admin activity';
const G_DEP = 'Dependency check (safe to suspend?)';
const G_ALERT = 'Google Alert Center';
const G_VERIFY = 'Sign-in verification';
const G_STUDENT = 'Student VPN notices';
const G_STATE = 'Triage states';
const G_JOB = 'Job status';
const G_JOBKIND = 'Job kinds';
const G_IOC = 'Indicators';
const G_GOOGLE = 'Changes Google';
const G_WARDEN = 'Changes Warden only';
const G_HEALTH = 'Scheduler health';
const G_OPENWORK = 'Needs a human';
const G_POSTURE = 'Host posture';
const G_KEYWATCH = 'Key watch (district keys)';

export const HELP = {
  // ─── getting started ───────────────────────────────────────────────────────
  'start.what': {
    section: 'start', title: 'What Warden is for',
    body: 'Warden turns the GAM commands you would run by hand during a phishing incident into a console with safety rails. It collects what staff report, finds a campaign across every mailbox, moves it to Trash, and checks nothing survived. It also watches sign-ins, forwarding, app grants, data exports and admin roles for signs of a taken-over account, and every use of the district\'s own Google keys for a copy used from outside the district network.'
  },
  'start.roles': {
    section: 'start', title: 'Roles: who can do what', href: '/users',
    body: 'ANALYST reads and triages. RESPONDER can also sweep mail and contain an account (sign out, revoke tokens, suspend, remove persistence). ADMIN can do everything, including password reset, un-suspend, Settings, users and quarantine. Ask an ADMIN on the Users page to change your role.'
  },
  'start.daily': {
    section: 'start', title: 'Your first look each day', href: '/risk',
    body: 'Check for a red banner first: a failed scan is not an all-clear. Then open Needs a human: everything waiting for a person, overdue first. The counts in the navigation say the same per page; a badge turns amber when something there has waited past its time limit and red past twice it. Take what you are working on so the team can see.'
  },
  'start.phish': {
    section: 'start', title: 'A reported phish: scope, sweep, verify', href: '/scope', runbook: 'phish',
    body: 'Read the report, then Scope on a distinctive lure phrase (never the sender alone) to see how many mailboxes hold a copy. Sweep from the scope result to move the copies to Trash, or tick exact messages. Every sweep queues a Verify; read it before you close the incident.'
  },
  'start.takeover': {
    section: 'start', title: 'A taken-over account', href: '/accounts', runbook: 'takeover',
    body: 'Run an account check to list what survives a password reset: filters, forwarding, delegates, app passwords and app grants. From the check, force sign-out, revoke tokens and reset the password (or suspend at night), then remove the hostile filters and forwards. Re-run the check to confirm it is clean.'
  },
  'start.failed': {
    section: 'start', title: 'A failed scan is not an all-clear', runbook: 'stuck',
    body: 'When a scheduled job fails, or the scheduler stops, hangs or skips a job, a red banner says so on every page and the watchdog emails the team. Until it runs cleanly again, an empty list on that job\'s page means "could not check", not "nothing found". The Jobs page\'s Scheduler health card shows every job; the runbook section "When something will not run" lists the usual causes.'
  },
  'start.undo': {
    section: 'start', title: 'What can be undone',
    body: 'Swept mail goes to Trash, not permanent delete, and stays there 30 days. Sign-out and suspend can be reversed; revoking app passwords and tokens cannot: the person reconnects their apps and makes new backup codes. A reset password can be reset again. Every triage state can be changed back, except that changing a confirmed verdict needs an ADMIN and a note. The audit log records who did what.'
  },
  'start.icons': {
    section: 'start', title: 'The ? icons',
    body: 'A "?" beside a heading, finding, button or setting opens a short explanation. Tab to it and it opens; Escape or a click elsewhere closes it. "More in the help guide" jumps to the same entry here, where you can search everything at once.'
  },
  'start.gam-by-hand': {
    section: 'start', title: 'Running GAM by hand on the Warden box', href: '/gam-runs', runbook: 'ledger',
    body: 'Since 0.1.37 Warden records every GAM command it runs, and the key watch matches each use of its own key to one of them. On the box, run GAM through Warden: npm run gam -- <arguments>, as the warden user from the app directory (--as <your name> is recorded beside the sudo account). It refuses shapes the record cannot describe. A command that changes mail or accounts also needs --changes and is audited and emailed. Ctrl-C stops GAM and records the end. A GAM command typed any other way shows as an unexplained use of the key — an alarm once Key watch, Unledgered use is alarm.'
  },
  'start.certificate': {
    section: 'start', title: 'The browser warns about the certificate', href: '/trust', runbook: 'trust',
    body: 'A console with a self-signed certificate makes every browser warn until that device trusts it. Do not get used to clicking through: install the certificate once per device, from Trust certificate in the navigation (or the link on the sign-in page), after checking its fingerprint. Then a warning means something changed.'
  },

  // ─── pages ─────────────────────────────────────────────────────────────────
  'page.risk': {
    section: 'pages', title: 'Sign-in risk', href: '/risk', runbook: 'signin',
    body: 'Sign-ins scored against each person\'s own normal: a new network, a foreign location, Google calling it suspicious, a relayable MFA challenge or a filter created at sign-in. Start with the highest scores on the New tab and read the reasons and the auto-scan line. The location is where the network comes out, not where the person is: a VPN, a carrier or a home-region tag is a reason to call the person, never a reason a flag is safe. Open shows New and Investigating together; Group by account puts one person\'s flags side by side, with a card to review them in one step. Past 200, Next pages on.'
  },
  'risk.region-filter': {
    section: 'pages', title: 'Region chips (Sign-in risk)', href: '/risk', runbook: 'where',
    body: 'Narrows this view to flags from one region, the home regions, away from them, or with no location. Counted over the whole view in the database, so the chips add up to the total. A location is the exit network, not the person: carriers and VPN and cloud exits land in the home state more than anywhere. It never makes a flag closable; in a bulk-close preview it can only leave flags out, and a flag with no location never matches a region, home or away. Not remembered between visits.'
  },
  'risk.group-by-account': {
    section: 'pages', title: 'Group by account (Sign-in risk)', href: '/risk',
    body: 'Shows the flags on this page grouped by account, with each account\'s count, highest score, locations and oldest sign-in. On the New, Investigating and Open tabs each account also gets its review card (Review this person): scan age, the relay-MFA and Google-suspicious count, and one close of all its open flags with your note. The grouping itself closes nothing. Click an account to see every flag on it in this tab; Needs a human links each person here on the Open tab.'
  },
  'risk.backlog-scan': {
    section: 'pages', title: 'Auto-scan backlog line', href: '/risk', runbook: 'backlog',
    body: 'How many open flags this version\'s auto-scan has read (New first, then Investigating, once per account, with the 2-Step, recovery, password and app history). "Not scanned yet or retrying" counts only flags it picks itself: at or above its minimum score, staff unless student scanning is on. At 0 it says "Backlog drained". Never backlog: flags waiting for a person (found, held, could not check — a found or held one is scanned again only when queued for a re-check), outside its scope, or with an older clean scan (rescanned only while bulk close is on). It never changes a flag\'s state or owner.'
  },
  'page.reports': {
    section: 'pages', title: 'Reports', href: '/reports', runbook: 'phish',
    body: 'What staff reported with the Phish Alert Button, grouped by campaign. Open a report to see the extracted links and, if Claude triage is on, a suggested lure phrase. Mark confirmed phish and scope it; mark benign or spam what is not.'
  },
  'page.alerts': {
    section: 'pages', title: 'Alert Center', href: '/alerts',
    body: 'Google\'s own alerts: user-reported phishing, leaked passwords, suspicious sign-ins and tenant-admin changes. The network owner shown beside a sign-in alert is usually the whole judgement. If the Alert Center job is failing, this page is not current; the red banner says so.'
  },
  'page.edr': {
    section: 'pages', title: 'Endpoint detections', href: '/edr',
    body: 'Read-only CrowdStrike Falcon detections, who was signed in when they fired, and remote-access tools found on devices. Start with Needs action. Warden never contains a device; use the Falcon link for that.'
  },
  'page.grants': {
    section: 'pages', title: 'OAuth grants', href: '/grants', runbook: 'grants',
    body: 'Apps granted access to mail, every Drive file, contacts or admin data: access a password reset does not remove. Chips say what each can do. One mailbox is the targeted-takeover shape; many is usually a rollout. Recorded only holds classes Settings does not flag yet; Listed apps, new authorizations by allow-listed public apps (watched); District apps, the uses of district keys and service apps (never flags). A key-watch alarm is a flag here. The allow-list card shows each app\'s class and last use. Confirm the person recognises an app, or allow-list its client ID if it is yours.'
  },
  'grant.allowlist': {
    section: 'pages', title: 'Client-ID allow-list and classes (OAuth grants)', href: '/grants', runbook: 'grants',
    body: 'Every client ID on Allowed OAuth client IDs, with its class. Public (the default): anyone can add an account to it, so its new authorizations are kept on Listed apps, and it holds a sign-in flag until Google\'s token log shows it predates the sign-in or came only from a known network. District app (service): IT installed it for the domain and nobody can point it at their own account; it never holds a flag, and its uses are kept on District apps. Apple Mail, Outlook, Thunderbird, Aqua Mail, OpenAI, Claude and apps installed on devices are always public. Allowed app names are names only: they never allow an app.'
  },
  'risk.allowlist-cooloff': {
    section: 'pages', title: 'Bulk close waiting after a list or key watch change', href: '/risk', runbook: 'backlog',
    body: 'Since 0.1.38 an app added to the client-ID allow-list or made a service app holds, for 24 hours, only the flags whose scan saw it or whose sign-in it followed (the preview says until when); every other flag can close. A change to the key watch\'s district network or keys or the district prefix, the key watch off, the run ledger\'s mode down, an app added to the audit\'s ignore list or a list change Warden cannot read app by app (or more changes than it reads) refuses the bulk and backlog closes for 24 hours, greyed out, with "Available at" and the time. Removing an app or making it public has no wait.'
  },
  'page.forwarding': {
    section: 'pages', title: 'Forwarding & delegates', href: '/forwarding', runbook: 'forward',
    body: 'Auto-forwarding, forwarding addresses and delegates found on every mailbox by the scheduled forwarding watch. An outside destination is the signal, sorted by where it goes: personal email (high), a partner agency (medium) or any other outside address (critical) — and a staff mailbox forwarding into the student domain, or the reverse, is sorted as another district domain (high); only the mailbox\'s own domain is internal, filed benign. Measure exposure counts, read-only, how much mail could have gone out. A RESPONDER or ADMIN can Remove an item: Warden reads the mailbox back and closes it only when it is gone.'
  },
  'page.exports': {
    section: 'pages', title: 'Data exports', href: '/exports', runbook: 'export',
    body: 'Contacts exports and Google Takeout read from the audit logs. A taken-over account exports its contact list to phish everyone the victim knows. Most exports are routine; read the Decision and Why columns, and call the person about anything suspended or "would suspend".'
  },
  'page.admins': {
    section: 'pages', title: 'Admin rights', href: '/admins', runbook: 'admin',
    body: 'Who holds which Workspace admin role, with 2-Step, suspension and last sign-in, plus Google\'s tenant-admin alerts. Every change to who holds a role is emailed, because granting a role is how an attacker keeps access. Warden never changes a role; remove one in the Admin console. Before suspending an account, press Check dependencies on its row: a read-only report of what still uses it.'
  },
  'page.admin-activity': {
    section: 'pages', title: 'Admin activity', href: '/admin-activity', runbook: 'adminlog',
    body: 'Changes made in the Google Admin console, read every few minutes from its audit log: new admins, domain-wide delegation clients, single sign-on, mail routing, 2-Step policy, trusted apps; password, 2-Step, suspend and org-unit changes on admin and break-glass accounts; any sign-in or app use of a break-glass account; and bursts of user suspends or deletes. Newest first; work the critical ones first and ask the team who made each change. A red "NOT read" box is a stretch of the log missed after an outage. Warden changes nothing in Google here.'
  },
  'page.rules': {
    section: 'pages', title: 'Rules', href: '/rules',
    body: 'Mail-flow rules that stop a campaign at the gateway, proposed by the Assistant or written by you. Warden keeps the exact rule and whether it is applied; you apply it in the Admin console (Apps, Gmail, Compliance). Measure a rule against live mail before turning it on.'
  },
  'page.verify': {
    section: 'pages', title: 'Verify', href: '/verify', runbook: 'signin',
    body: 'Follow-up for risky sign-ins. Staff verification emails the person to ask whether it was them; a NO, or the email vanishing within minutes, is an alarm. Student VPN sign-ins wait here for a building administrator to send a notice or dismiss. Handle anything in the red "said NO" list first, then the amber list: verifications nobody could confirm, whose closing scan found something, or whose email could not be sent. Mark handled takes each off the Needs a human page.'
  },
  'page.quarantine': {
    section: 'pages', title: 'Quarantine', href: '/quarantine',
    body: 'Messages your content-compliance rules held before delivery, read from the Gmail delivery log; no scope can see them. Release or deny each one in the Admin console, then mark the row here. Rows that match a known indicator are listed first. The ADMIN email about new holds names only each rule and its count; the subjects, senders and matched words are here, because a rule that also scans internal mail would hold an email that repeated them. A Warden email listed here was held by your own rule: see the runbook, *Warden\'s own email held in quarantine*.'
  },
  'page.assistant': {
    section: 'pages', title: 'Assistant', href: '/assistant',
    body: 'Ask Claude about an incident, a report, a sign-in flag or a campaign. What it can read depends on the access level in Settings. It is always advisory: a sweep it drafts still goes through Scope and your typed confirmation.'
  },
  'page.scope': {
    section: 'pages', title: 'Scope', href: '/scope', runbook: 'phish',
    body: 'A read-only search of every mailbox in a domain, to see what a sweep would touch before anything is trashed. Search on distinctive lure text with in:anywhere, never on the sender alone. A scope that finds nothing is a reason to re-read the query, not proof the mail is gone.'
  },
  'page.jobs': {
    section: 'pages', title: 'Jobs', href: '/jobs', runbook: 'quiet',
    body: 'At the top, Scheduler health: whether the scheduled jobs are actually running. Below it, every scope, sweep, verify, account check, dependency check, exposure measurement and rule dry-run, newest first. One job runs at a time. Open a job for its result and, on a scope, the sweep controls. Anything not DONE in green is not a finished result.'
  },
  'page.accounts': {
    section: 'pages', title: 'Account check', href: '/accounts', runbook: 'takeover',
    body: 'A read-only check of one mailbox for filters, forwarding, delegates, app passwords and app grants: what an attacker leaves behind to survive a password reset. Enter the primary address and run it. The result page has the response actions for RESPONDER and ADMIN.'
  },
  'page.audit': {
    section: 'pages', title: 'Audit', href: '/audit', runbook: 'after',
    body: 'Who did what and when: every scope, sweep, account action, verdict, settings change and sign-in. It opens on the consequential actions; choose Everything to see triage clicks too. Copy rows out for a case file.'
  },
  'page.knowbe4': {
    section: 'pages', title: 'KnowBe4', href: '/knowbe4',
    body: 'A local copy of KnowBe4 training and phish-test results, so Warden can say whether a reporter or a victim is phish-prone. KnowBe4 is the system of record. If the sync is failing, the error is shown here.'
  },
  'page.users': {
    section: 'pages', title: 'Users', href: '/users',
    body: 'The people who can sign in to Warden, and their roles. Anyone here can reach a console that can trash mail across the district, so grant ANALYST by default and promote deliberately. Disable an account rather than deleting it, so the audit log keeps its name. Reset password (ADMIN) sets a new random password, signs the person out, emails them that it was reset (never the password) and shows it to you once; they must choose their own at next sign-in. It is readable on the page for a few seconds and only by you, so note it before reloading. If it says it cannot be displayed again, reset once more.'
  },
  'page.updates': {
    section: 'pages', title: 'Updates', href: '/updates',
    body: 'Whether a newer Warden has shipped, and what changed, so you can read it before upgrading. The check is opt-in (Settings, Updates). Warden never installs anything itself; upgrading is a command run on the host.'
  },
  'page.posture': {
    section: 'pages', title: 'Host posture', href: '/posture', runbook: 'posture',
    body: 'Read-only checks of how this host is set up, run as the warden user each time the page opens: plain HTTP, who can reach the console, the certificate, who can read the credentials, whether Warden\'s database account can rewrite its audit log, unencrypted secrets, host gates, the deploy key, what the key watch last recorded about Warden\'s own GAM key (from the database; no key file is opened), and whether every use of it is explained by a GAM run Warden recorded. Each says OK, WARN, CRITICAL or COULD NOT CHECK, with a fix. It changes nothing. ADMIN only.'
  },
  'page.settings': {
    section: 'pages', title: 'Settings', href: '/settings',
    body: 'Every setting Warden has, stored in the database and grouped into tabs. Sensitive values are encrypted and shown masked; leaving the mask keeps the stored value. Each field\'s "?" says what it does, its safe default and what goes wrong if it is set badly. ADMIN only.'
  },
  'page.trust': {
    section: 'pages', title: 'Trust this console\'s certificate', href: '/trust', runbook: 'trust',
    body: 'The certificate this console serves: its names, expiry and SHA-256 fingerprint, a download, and how to install it as trusted on Windows (one PC or Group Policy), macOS, managed Chromebooks and Firefox so the browser stops warning. Check the fingerprint against the host first, and push it only to the devices of people who use Warden: it warns when the certificate is also a CA, which any device trusting it would accept for every website. Repeat after a renewal. Grey when it cannot be read. Changes nothing. Every role.'
  },
  'page.gam-runs': {
    section: 'pages', title: 'GAM runs', href: '/gam-runs', runbook: 'ledger',
    body: 'Every GAM command Warden ran, newest first: when, from which job, page, scheduled job or by-hand script, who was behind it, whose mail it acted on, whether it changes Google, how it ended, and its arguments (click to open). Filter by role, caller, mailbox (a full address, or part of a domain), changes only, failed or abandoned. At the top, the reconcile of Warden\'s own key against these runs. Each run is recorded before GAM starts, so a command not here was not run by Warden. Read-only; ADMIN only, because arguments hold search queries and mailbox lists.'
  },
  'gamruns.reconcile': {
    section: 'pages', title: 'Warden\'s own key against its runs (GAM runs)', href: '/gam-runs', runbook: 'ledger',
    body: 'The key watch matches every use of Warden\'s own service-account key from the district network to a run that acted on that mailbox then (two minutes either side); each run explains at most 2 uses per mailbox per hour it ran, so a long walk cannot hide extra uses. Per day: explained, not explained, before the ledger, and whether the day was read in full — a day not read is never "nothing unexplained". Switching to alarm is safe once the ledger is 7 full days old and the last 7 full days were read, had uses, and none unexplained. Each unexplained use links to that mailbox\'s runs.'
  },
  'gamledger.jobruns': {
    section: 'pages', title: 'GAM runs for this job', href: '/jobs', runbook: 'ledger',
    body: 'Every GAM command this job started, and every account action taken from its page, from the GAM run ledger: when it started, how long it took, who started it, whose mail it acted on, whether it changes mail or accounts, and how it ended (exit code, timed out, output over its cap, could not start, abandoned). An ADMIN also sees each command. A run that could not be recorded never started GAM. A job from before 0.1.37 has none. The newest 500 are shown, and the list says when there are more; every run is also on the GAM runs page (ADMIN).'
  },
  'page.help': {
    section: 'pages', title: 'Help guide', href: '/help',
    body: 'This page. Every "?" in the console opens one of these entries. Search filters all of them at once; each entry has a link you can share.'
  },
  'page.job': {
    section: 'pages', title: 'A job\'s result', href: '/jobs',
    body: 'The outcome of one scope, sweep, verify, account check, dependency check, exposure measurement or rule dry-run. The status pill is the first thing to read: only DONE is a complete result. A scope that completed with findings offers the sweep; an account check offers the response actions; a dependency check shows its verdict and the manual checks to record; an exposure measurement shows its counts. A job that did not finish, a verify that found survivors, or a dependency check with checks open says Needs a person until someone records what was done (Mark handled).'
  },
  'page.report': {
    section: 'pages', title: 'A single report', href: '/reports', runbook: 'phish',
    body: 'One reported message: who reported it, the original sender and subject, the links Warden extracted (redirect wrappers decoded) and Claude\'s triage if it ran. Set its state, then scope the campaign from the suggested query.'
  },
  'page.alert': {
    section: 'pages', title: 'A single alert', href: '/alerts',
    body: 'One Google Alert Center alert with Google\'s detail and who owns the network it came from. Set its state so the next person knows it was handled. For a mail alert, the message id scopes the whole domain in one step.'
  },

  'page.queue': {
    section: 'pages', title: 'Needs a human', href: '/queue', runbook: 'openwork',
    body: 'Everything a detector has handed to a person and nobody has closed, from every page: risk flags, OAuth grants, external forwards, admin activity and findings, data exports, verifications, incomplete jobs, dependency checks, unread admin-log stretches and indicator hits. By person (the default) puts each account\'s items together, most urgent first; One list is the flat table, overdue first and then oldest. Open an item on its own page to decide it; Take it shows the team you are on it. A kind that could not be read is shown in red, never as nothing.',
  },
  'queue.where': {
    section: 'pages', title: 'Where (IP location)', href: '/queue', runbook: 'where',
    body: 'Google\'s location for the network the sign-in came out of (region, ASN, owner), not where the person was. "VPN/hosting/proxy" means the location is the exit node. "no location" (amber) means Google gave none; real takeovers have looked like that. A verification shows its sign-in flag\'s ASN too. A grant shows "IP only — not located"; a kind with no sign-in shows "—". "(looked up later)" is an owner read from the network cache for a flag raised before 0.1.32; "collapsed N" stands for N sign-ins. The muted "home" tag comes from Settings, Home regions: a label, never evidence.'
  },
  'queue.region-filter': {
    section: 'pages', title: 'Region chips (Needs a human)', href: '/queue', runbook: 'where',
    body: 'Narrows the sign-in risk flags and verifications to one region, home, away or no location. The counts come from every open item, not the rows shown, and the 300-row limit applies inside the region. Everything with no location (grants, forwards, admin events, jobs, exports, hunt hits) is counted under Not located — still open, so a filtered list never looks finished. Past 300, "more not shown" links to the rest on Sign-in risk, oldest first. The default is All, never remembered. Nothing on this page acts on a region.'
  },
  'queue.not-located': {
    section: 'pages', title: 'Not located — still open', href: '/queue', runbook: 'where',
    body: 'While a region filter is on, the open work it cannot show: every other kind with its full count and a link, and the sign-ins Google could not locate (not repeated when "no location" is itself the filter: those are the list). A count that could not be read says so in red, never 0. Decide each item on its own page as usual.'
  },
  'queue.group-by-person': {
    section: 'pages', title: 'By person / One list', href: '/queue', runbook: 'openwork',
    body: 'By person (the default) puts each account\'s open items in one group, ordered by its most urgent item (overdue first, then oldest). The summary gives the count and kinds, the highest score, how many Google called suspicious, the regions, the oldest age and who holds them; a group of 3 or fewer opens by itself. Jobs, admin-log gaps and an indicator in several mailboxes sit under Not tied to a person. "Every sign-in risk flag on this account" opens that account on Sign-in risk (Open tab, grouped), with its review card. Take, Release and Reviewed still act per item. One list is the flat table.'
  },
  'openwork.overdue': {
    section: 'findings', group: G_OPENWORK, title: 'Amber and red badges', href: '/queue', runbook: 'openwork',
    body: 'A navigation badge turns amber when something behind that page has waited longer than its kind\'s time limit (Settings, Open work) and red past twice that. The number is still the count of open items. The Needs a human badge takes the worst colour of all, and is red when a kind could not be read.'
  },
  'openwork.verify': {
    section: 'findings', group: G_OPENWORK, title: 'Queue: sign-in verification', href: '/verify', runbook: 'takeover',
    body: 'A verification where the person said NO, the email was hidden, the closing scan found persistence, nobody could confirm it, or the email could not be sent. Clear: Mark handled on the Verify page, after you have phoned the person and contained the account if needed.'
  },
  'openwork.adminevent': {
    section: 'findings', group: G_OPENWORK, title: 'Queue: admin activity', href: '/admin-activity', runbook: 'adminlog',
    body: 'An Admin console event (critical, high or unknown) nobody has marked reviewed. Critical ones have the shortest time limit. Clear: ask the team who made the change, then Reviewed on the Admin activity page.'
  },
  'openwork.risk': {
    section: 'findings', group: G_OPENWORK, title: 'Queue: sign-in risk', href: '/risk', runbook: 'signin',
    body: 'A NEW flag, or an INVESTIGATING one. One the flag auto-scan, the verify job or Investigate all moved shows "nobody (moved by system:…)": no person is working it. A bulk-closed flag that a later finding reopened comes back here with no owner. Clear: a verdict on the Sign-in risk page.'
  },
  'openwork.forward': {
    section: 'findings', group: G_OPENWORK, title: 'Queue: external forwarding', href: '/forwarding', runbook: 'forward',
    body: 'An active forward, forwarding address or delegate to outside the district that is still NEW, or one back after Warden removed it (aged from the removal). The title says where it goes and how loud that is. A forward to a partner agency waits on its own, longer limit (Settings, Open work). Clear: a verdict, or Remove, on the Forwarding page.'
  },
  'openwork.grant': {
    section: 'findings', group: G_OPENWORK, title: 'Queue: OAuth grants', href: '/grants', runbook: 'takeover',
    body: 'A NEW flagged grant to an app whose client ID is not allow-listed: one that can read or change mail or has admin or cloud access, or carries a class added under Settings, OAuth grants, Flag these classes — including one whose app name only matches Allowed app names (marked so), and a key-watch alarm (a district Google key used from outside the district network, whatever its scopes, or — in alarm mode — Warden\'s own key used with no GAM run to explain it). Recorded-only grants and District apps traces are never here. Clear: a verdict on the OAuth grants page, or allow-list the app by client ID if it is yours.'
  },
  'openwork.adminloggap': {
    section: 'findings', group: G_OPENWORK, title: 'Queue: admin log not read', href: '/admin-activity', runbook: 'adminlog',
    body: 'A stretch of the Admin console log the activity watch could not read after an outage. Clear: read it with the dry-run shown on the Admin activity page, then an ADMIN acknowledges it there. It has no owner.'
  },
  'openwork.job': {
    section: 'findings', group: G_OPENWORK, title: 'Queue: incomplete sweeps and jobs', href: '/jobs', runbook: 'stuck',
    body: 'A sweep, verify, scope, account check or exposure measurement that ended INCOMPLETE or ERROR, or a verify that found copies still present. A partial sweep can leave the phish in mailboxes; an incomplete exposure measurement has a count that is UNKNOWN. Clear: re-run what did not finish, then Mark handled on the job page.'
  },
  'openwork.export': {
    section: 'findings', group: G_OPENWORK, title: 'Queue: data exports', href: '/exports', runbook: 'export',
    body: 'A contacts export or Takeout the export watch recorded that nobody has marked reviewed. Most are routine. Clear: Reviewed on the Data exports page.'
  },
  'openwork.adminfinding': {
    section: 'findings', group: G_OPENWORK, title: 'Queue: admin-rights findings', href: '/admins', runbook: 'admin',
    body: 'An open admin-rights finding nobody has marked reviewed: a role change, an admin without 2-Step, a dormant admin. Clear: Reviewed on the Admin rights page (a standing one also clears when the condition does).'
  },
  'openwork.dependency': {
    section: 'findings', group: G_OPENWORK, title: 'Queue: dependency checks', href: '/admins', runbook: 'decommission',
    body: 'The newest dependency check on an account that still has manual checks not recorded. Clear: record each manual check on the job page, or Mark handled there if the account is no longer being retired.'
  },
  'openwork.hunt': {
    section: 'findings', group: G_OPENWORK, title: 'Queue: indicator hunt hits', href: '/queue?source=hunt', runbook: 'phish',
    body: 'Messages, reports or sign-ins a stored indicator matched, grouped by indicator. Nothing was deleted. The groups are made from the oldest 3,000 unreviewed hits; past that the page says so, and an indicator whose hits are all newer appears once older ones are reviewed. Clear: look at the matches (scope a distinctive lure phrase to see the mail), then Reviewed on the Needs a human page.'
  },

  'health.card': {
    section: 'pages', title: 'Scheduler health (Jobs page)', href: '/jobs#health', runbook: 'quiet',
    body: 'Whether Warden\'s scheduled jobs are running: the scheduler\'s heartbeat, the outside heartbeat\'s last ping, the watchdog, the last day\'s longest job, pass and ping gap, and per job its interval, last run, last success, failures in a row and state. A red job here is also in the banner and was emailed by the watchdog (unless its email is off). A page fed by a job that is not running is not current, however calm it looks.'
  },

  // ─── findings: sign-in risk reasons ─────────────────────────────────────────
  'reason.google-suspicious': {
    section: 'findings', group: G_RISK, title: 'Google flagged this sign-in as suspicious', href: '/risk', runbook: 'signin',
    match: /^Google flagged this sign-in as suspicious$/,
    body: 'Google\'s own verdict on the sign-in, worth 40 points. It is never closed automatically. Clear looks like the person confirming it was them, from a network they normally use.'
  },
  'reason.foreign': {
    section: 'findings', group: G_RISK, title: 'Sign-in located outside the home countries', href: '/risk', runbook: 'signin',
    match: /^Sign-in located OUTSIDE /,
    body: 'The sign-in was placed outside the countries in Settings, Sign-in risk, which flags on its own. A VPN exiting abroad says so in the reason. Call the person; clear is a trip or a VPN they can name.'
  },
  'reason.district-network': {
    section: 'findings', group: G_RISK, title: 'Sign-in from the district network', href: '/risk',
    match: /^Sign-in from the district network/,
    body: 'The sign-in came from your own public address range, so someone was in a building. This lowers the score by 25. It is not a free pass: Google\'s verdict and a filter created still count in full.'
  },
  'reason.new-network': {
    section: 'findings', group: G_RISK, title: 'New network for this user', href: '/risk',
    match: /^New network for this user \(/,
    body: 'A network this person has not used at least twice before. On its own it is a new home router, a hotel or a phone. Clear is the person recognising where they were.'
  },
  'reason.new-network-vpn': {
    section: 'findings', group: G_RISK, title: 'New network — a VPN exit node', href: '/risk',
    match: /^New network \(.+\) — expected, this is a VPN exit node$/,
    body: 'A new network, but the owner is a consumer VPN or privacy relay, whose exit nodes change all the time. It scores lightly. Look at the other reasons on the flag instead.'
  },
  'reason.new-asn': {
    section: 'findings', group: G_RISK, title: 'New ASN for this user', href: '/risk',
    match: /^New ASN for this user/,
    body: 'An internet provider (autonomous system) this person has not used before. Ordinary after a move or a new phone plan. Clear is a provider the person recognises.'
  },
  'reason.new-region': {
    section: 'findings', group: G_RISK, title: 'New region for this user', href: '/risk',
    match: /^New region for this user/,
    body: 'A state or region this person has not signed in from before. Phone carriers and home providers often place people in the nearest big city, sometimes in the next state. Clear is travel or a location the person can explain.'
  },
  'reason.vpn-not-tripled': {
    section: 'findings', group: G_RISK, title: 'New ASN and region not scored separately', href: '/risk',
    match: /^New ASN and region not scored separately/,
    body: 'A note, not a finding. A VPN changes network, provider and region at once by design, so Warden counts that as one fact rather than three.'
  },
  'reason.no-baseline': {
    section: 'findings', group: G_RISK, title: 'No baseline yet for this mailbox', href: '/risk',
    match: /^No baseline yet for this mailbox/,
    body: 'Warden has too little history for this person to know what normal looks like, so the score is damped and advisory. It settles after a few days of scans.'
  },
  'reason.relayable-mfa': {
    section: 'findings', group: G_RISK, title: 'Relayable MFA challenge passed from an unfamiliar network', href: '/risk', runbook: 'signin',
    match: /^Relayable MFA challenge/,
    body: 'A code or prompt that a phishing proxy can pass along was completed from a network this person has never used. That is what confirmed takeovers looked like. Call the person now; clear is them confirming the sign-in and the place.'
  },
  'reason.vpn-anonymizer': {
    section: 'findings', group: G_RISK, title: 'Consumer VPN or privacy relay', href: '/risk',
    match: /^Consumer VPN or privacy relay/,
    body: 'The network belongs to a consumer VPN or a relay such as iCloud Private Relay or Cloudflare WARP, common on personal devices. It adds a little to the score but cannot flag on its own. Look at what else is on the flag.'
  },
  'reason.consumer-isp-netblock': {
    section: 'findings', group: G_RISK, title: 'Shared provider, but a consumer netblock', href: '/risk',
    match: /^AS\S+ is shared infrastructure, but this netblock is registered to a consumer ISP/,
    body: 'The provider also runs hosting, but this exact address block is registered to a home internet service, so it is not scored as hosting. A note that lowers concern.'
  },
  'reason.hosting': {
    section: 'findings', group: G_RISK, title: 'Sign-in from hosting or VPN infrastructure', href: '/risk', runbook: 'signin',
    match: /^Sign-in from hosting\/VPN infrastructure/,
    body: 'The sign-in came from a data centre, not a home or phone network. Attackers sign in from rented servers. Clear is a cloud desktop or VPN service the person actually uses.'
  },
  'reason.sensitive-gmail': {
    section: 'findings', group: G_RISK, title: 'Sensitive Gmail action at sign-in', href: '/risk', runbook: 'takeover',
    match: /^Sensitive Gmail action at sign-in:/,
    body: 'Google recorded a sensitive change, usually a mail filter created, right after the sign-in. A filter that hides warnings is the classic takeover move. Run the account check and read every filter.'
  },
  'reason.app-mail': {
    section: 'findings', group: G_RISK, title: 'App granted mail or admin access at sign-in', href: '/risk', runbook: 'takeover',
    match: /^App granted (?:mail|admin or cloud) access at this sign-in:/,
    body: 'An app that can read every email, send or change mail, or reach admin or cloud APIs was authorised during this sign-in (+45, like a filter created). A mail client such as Outlook is normal; an unfamiliar name is a token takeover. Clear is the person recognising the app.'
  },
  'reason.app-identity': {
    section: 'findings', group: G_RISK, title: 'App granted sign-in access only', href: '/risk',
    match: /^App granted access at this sign-in: .* — sign-in\/identity only/,
    body: 'An app was allowed to use the person\'s Google sign-in ("Sign in with Google") and nothing else. Routine, and not scored. Since 0.1.31 the reason lists the scopes, and a flag can be closed automatically only when every one is a known sign-in scope; an older flag with "no mail access" instead was judged by a check that missed read-only mail and Drive, so it waits for a person.'
  },
  'reason.app-unscored': {
    section: 'findings', group: G_RISK, title: 'App granted Drive, contacts or other access at sign-in', href: '/risk', runbook: 'takeover',
    match: /^App granted access at this sign-in: .*; not scored/,
    body: 'An app was authorised with access beyond sign-in that Warden does not score yet: every Drive file, contacts or the directory, scopes it does not classify, or scopes it could not read. It adds nothing to the score and the flag is never closed automatically. Clear is the person recognising the app; an unknown app with Drive access is a data-theft risk.'
  },
  'reason.app-unresolved': {
    section: 'findings', group: G_RISK, title: 'App granted access — app not identified', href: '/risk',
    match: /^An app was granted access at this sign-in — could not resolve/,
    body: 'Google recorded an app consent at this sign-in, but the token log did not say which app. Run the account check to see the connected apps.'
  },
  'reason.travel': {
    section: 'findings', group: G_RISK, title: 'Region changed within minutes', href: '/risk',
    match: /^Region changed .+ in \d+ min/,
    body: 'Two sign-ins minutes apart were placed in different regions. Phone carriers often cause this, so treat it as a question for the person, not proof of travel or attack.'
  },
  'reason.passkey': {
    section: 'findings', group: G_RISK, title: 'Signed in with a passkey or security key', href: '/risk',
    match: /^Authenticated with a passkey\/security key/,
    body: 'A passkey or security key cannot be relayed by a phishing site, so this lowers the score by 60. A note that lowers concern.'
  },
  'reason.collapsed': {
    section: 'findings', group: G_RISK, title: 'Several sign-ins collapsed to one flag', href: '/risk',
    match: /^\d+ sign-ins from this network in this scan — collapsed to one flag$/,
    body: 'The same person signed in several times from the same network in one scan, so Warden shows one flag for all of them. A note, not a finding.'
  },
  'reason.blast': {
    section: 'findings', group: G_RISK, title: 'Mass mail from a flagged account', href: '/risk', runbook: 'takeover',
    match: /^Sent \d+ messages? to \d+ recipients?/,
    body: 'The mass-mail watch counted this flagged account\'s sent mail and it crossed the limits in Settings, Mass-mail watch. A flagged account now sending in bulk is an active incident. Contain the account, then scope and sweep what it sent.'
  },
  'reason.blast-flagged': {
    section: 'findings', group: G_RISK, title: 'Already flagged before the blast', href: '/risk',
    match: /^This mailbox was already flagged: /,
    body: 'Why the mass-mail watch was looking at this account: it already had an open sign-in, grant or forwarding flag. Treat it as an incident, not a maybe.'
  },
  'reason.blast-external': {
    section: 'findings', group: G_RISK, title: 'External recipients of the blast', href: '/risk',
    match: /^External recipients include: /,
    body: 'A sample of the addresses outside the district that the blast reached. Partner districts and parents on this list may need a warning.'
  },
  'reason.imported': {
    section: 'findings', group: G_RISK, title: 'Imported from incident history', href: '/risk',
    match: /^Imported from incident history$/,
    body: 'A confirmed compromise loaded from an earlier incident record, so the history sits beside live detections. Nothing new happened.'
  },

  // ─── findings: flag auto-scan ───────────────────────────────────────────────
  'scan.CLEAN': {
    section: 'findings', group: G_SCAN, title: 'Auto-scan clean', href: '/risk', runbook: 'signin',
    body: 'The auto-scan read forwarding, forwarding addresses, delegates, app grants and filters and found nothing, and lists what it read; since 0.1.32 also the account\'s 2-Step, recovery and password changes and the apps authorized since the oldest open sign-in. That clears persistence, not the sign-in: a takeover that has not set anything up yet scans clean. A version-3 clean says why (Clean because: none, service or prior). Auto-close needs every reason low-severity, the score under the limit and basis none, service or prior (since 0.1.38; prior once the read behind it is a day old).'
  },
  'scan.HELD': {
    section: 'findings', group: G_SCAN, title: 'Auto-scan complete — app to confirm', href: '/risk', runbook: 'signin',
    body: 'The scan completed and found nothing, but an app on the client-ID allow-list holds mail or admin access, or was authorized near the sign-in. Neither a district service app nor a district service-account key used from the district network holds one. A public app does (anyone can add a stolen account to one) until Google\'s token log shows no authorization of it from 30 days before the sign-in to a read at least a day after it, and that the domain logs the app, or (0.1.38) only from a known network for the user: then clean, basis prior. A flag first read within a day of its sign-in queues that re-check itself.'
  },
  'scan.FOUND': {
    section: 'findings', group: G_SCAN, title: 'Auto-scan found persistence', href: '/risk', runbook: 'takeover',
    body: 'The scan found what an attacker uses to keep access: forwarding, a delegate, an unlisted app with mail or admin access, a hiding or forwarding filter, a district key used from outside the district network, or a 2-Step, recovery or password change or such an app authorized since the sign-in. Since 0.1.38 an app authorized before the sign-in or only from a known network, and IT\'s or the user\'s own remediation, are receipts. Allow-listing the app queues a re-check, never a close. A New flag moved to Investigating, the team was emailed and bulk-closed flags reopen.'
  },
  'scan.app-lines': {
    section: 'findings', group: G_SCAN, title: 'The apps the scan named, against today\'s list', href: '/risk', runbook: 'signin',
    body: 'Under a flag\'s auto-scan line: each app its scan named, against today\'s client-ID allow-list. A version-3 scan shows them from its record: class, a token now or when it was authorized relative to the sign-in, and its standing: service never holds; prior has the timing proof or (0.1.38) a receipt, not a finding for this sign-in; or why it holds. NOT on the list is still a finding, and a name on Allowed app names never allows an app. District service-account keys used from the district network are a count, set aside. Display only: it changes and closes nothing.'
  },
  'scan.clean-basis': {
    section: 'findings', group: G_SCAN, title: 'Why a clean scan is clean: none, service or prior', href: '/risk', runbook: 'signin',
    body: 'A version-3 clean result records why. None: no app on the client-ID allow-list holds mail or admin access, now or earlier on the flag. Service: only district service apps do; they never hold a flag. Prior: every app that would hold or be a finding was authorized before the sign-in (none from 30 days before it to a read 24+ hours after) or only from a known network, each with its receipt. Since 0.1.38 prior closes like service (auto-close, the scanned-flag close and the backlog close) once the read is a day old; auto-close also needs the grant monitor on and nothing authorized since that the scan did not judge.'
  },
  'scan.recheck': {
    section: 'findings', group: G_SCAN, title: 'Re-check queued / re-checking', href: '/risk', runbook: 'recheck',
    body: 'A fresh account scan was asked for this flag (an allow-list click, a class change, Re-check all, or a first read within a day of the sign-in). Queued: it waits until 24 hours after the sign-in, because Google logs app authorizations late. Re-checking: the auto-scan reads the account after new flags. A finding is FOUND again; an incomplete read changes nothing (3 tries, then dropped with a note); otherwise the flag is judged again for its own sign-in with the current rules. Queuing closes nothing, but a New flag then judged clean on basis none, service or prior may be auto-closed.'
  },
  'scan.receipts': {
    section: 'findings', group: G_SCAN, title: 'Not a finding for this sign-in (receipt)', href: '/risk', runbook: 'signin',
    body: 'Since 0.1.38 an app the scan would report is not a finding for a flag when Google\'s token log shows it was authorized before the sign-in (PROVEN-PRIOR: no authorization from a day before it on; older than the log and logged in the domain, or last authorized earlier) or re-authorized after it only from a known network for the user (REAUTH-KNOWN: the district network, or a block they signed in from successfully at least twice in the 30 days before, never a flagged block or the new ASN). A sign-in older than about 150 days cannot be judged. The receipt says which; OAuth grants is unchanged.'
  },
  'scan.remediation': {
    section: 'findings', group: G_SCAN, title: 'Account change judged remediation', href: '/risk', runbook: 'signin',
    body: 'Since 0.1.38 each 2-Step, recovery or password change since the sign-in is attributed. IT remediation: the admin log shows an admin other than the user made the matching change within 15 minutes (turning 2-Step off only from the district network). User remediation: the user changed their password or added 2-Step from a known network, or a recovery setting from the district network. Each is a receipt; a change that is neither stays a finding. An admin log that could not be read keeps every change a finding.'
  },
  'scan.RETRY': {
    section: 'findings', group: G_SCAN, title: 'Auto-scan incomplete — will retry', href: '/risk',
    body: 'A GAM read failed (the account itself or, since 0.1.32, its change and app-authorization history), so nothing is known yet. It is not clean. Later runs retry it, up to three attempts in all.'
  },
  'scan.UNCHECKED': {
    section: 'findings', group: G_SCAN, title: 'Auto-scan could not check — needs a person', href: '/risk', runbook: 'signin',
    body: 'Three attempts failed, so Warden knows nothing about this account and emailed the team. Press Investigate to run the full account check. If that fails too, test GAM from the setup wizard.'
  },
  'scan.legacy-found': {
    section: 'findings', group: G_SCAN, title: 'Earlier auto-scan entry: found, or superseded', href: '/risk', runbook: 'backlog',
    body: 'A finding an earlier auto-scan wrote. It still counts unless a complete newer scan re-judged it (0.1.38): the old app count, apps the token log clears for this sign-in, or account changes all found remediation. Then the line shows that scan\'s receipt and the entry no longer holds the flag; the note text is kept. Listing an app never re-judges an entry, and forwarding, filters, delegates, a district key or a could-not-check never are. No automatic or evidence-gated close takes a flag with an entry standing; a person who has read it closes it on its own buttons, the review card or Close selected as benign.'
  },
  'scanfinding.account-changed': {
    section: 'findings', group: G_SCAN, title: 'ACCOUNT SECURITY CHANGED SINCE …', href: '/risk', runbook: 'takeover',
    match: /ACCOUNT SECURITY CHANGED SINCE/,
    body: 'Since the sign-in, the account\'s 2-Step Verification, recovery email, phone or question, password or Advanced Protection changed. Since 0.1.38 a change paired with another admin\'s real reset in the admin log (never one the report says the user made or from the flagged network; recovery changes and 2-Step off only by an admin on the district network), or the user\'s own password or 2-Step change from a known network (recovery: district network only), is a receipt. Still a finding: 2-Step off by the user, any change with no IP, a flagged or new network. Clear is the person confirming each change was theirs.'
  },
  'scanfinding.app-authorized': {
    section: 'findings', group: G_SCAN, title: 'APP AUTHORIZED SINCE …', href: '/risk', runbook: 'grants',
    match: /APP AUTHORIZED SINCE/,
    body: 'Since the sign-in, an app whose client ID is not on the allow-list was given mail or admin access (or a class Settings flags). The token survives a password reset. Since 0.1.38 it is not a finding for a flag when every authorization after the sign-in came from a known network for the user (the district network, or one they signed in from before): a receipt instead. Clear is the person naming the app as their own; otherwise revoke it from the account check.'
  },
  'scanfinding.district-key': {
    section: 'findings', group: G_SCAN, title: 'DISTRICT KEY USED FROM OUTSIDE THE DISTRICT NETWORK …', href: '/risk', runbook: 'keywatch',
    match: /DISTRICT KEY USED FROM OUTSIDE THE DISTRICT NETWORK/,
    body: 'Since 0.1.36 the history read checks every use of a district key (Warden\'s own GAM keys, and Settings, Key watch\'s) on this account against the district network, before the allow-list and the apps to ignore: a use from outside it, or with no IP address in the token log, is this finding, whatever the key\'s class. A stolen key acts with no sign-in. Clear is the address shown being the district\'s own (then add it under Key watch); otherwise rotate or delete the key and check domain-wide delegation. A service account\'s uses from the district network are set aside; an OAuth client\'s are judged like any app.'
  },
  'scanfinding.forwarding': {
    section: 'findings', group: G_SCAN, title: 'FORWARDING ON', href: '/risk', runbook: 'takeover',
    match: /FORWARDING ON/,
    body: 'Automatic forwarding is switched on, so a copy of new mail goes elsewhere. Clear is a forward the person set up to an address they own inside the district.'
  },
  'scanfinding.forward-addresses': {
    section: 'findings', group: G_SCAN, title: 'FORWARD ADDRESSES', href: '/risk', runbook: 'takeover',
    match: /FORWARD ADDRESSES/,
    body: 'An address is registered as a forwarding destination, ready to be used by forwarding or a filter. Clear is an address the person recognises.'
  },
  'scanfinding.delegates': {
    section: 'findings', group: G_SCAN, title: 'DELEGATES', href: '/risk', runbook: 'takeover',
    match: /DELEGATES/,
    body: 'Someone else can read and send as this mailbox. Ordinary for an assistant or a shared role; an outside address or a stranger is not.'
  },
  'scanfinding.app-passwords': {
    section: 'findings', group: G_SCAN, title: 'APP PASSWORDS', href: '/risk', runbook: 'takeover',
    match: /APP PASSWORDS/,
    body: 'The account has app passwords, which keep working after a password reset. Revoke them during a takeover with "Revoke app passwords & OAuth tokens".'
  },
  'scanfinding.has-filters': {
    section: 'findings', group: G_SCAN, title: 'HAS FILTERS', href: '/accounts', runbook: 'takeover',
    match: /HAS FILTERS/,
    body: 'The mailbox has at least one mail filter, as counted by the account check. Most filters are ordinary sorting rules. Read them on the check and look for one that hides security mail or forwards outside the district.'
  },
  'scanfinding.oauth-mail': {
    section: 'findings', group: G_SCAN, title: 'OAUTH MAIL SCOPES', href: '/risk', runbook: 'takeover',
    match: /OAUTH MAIL SCOPES/,
    body: 'An app that can read every email or send and change mail, whose client ID is not on Settings, OAuth grants, Allowed OAuth client IDs. Read-only mail access counts too (since 0.1.31), and a matching app name does not clear it. Clear is the person\'s own mail app; then add its client ID to the allow-list.'
  },
  'scanfinding.oauth-data': {
    section: 'findings', group: G_SCAN, title: 'OAUTH ADMIN OR DATA SCOPES', href: '/risk', runbook: 'takeover',
    match: /OAUTH ADMIN OR DATA SCOPES/,
    body: 'An app with admin or cloud access (or, if Settings flags them, every Drive file or contacts) whose client ID is not on the allow-list. Admin access from an ordinary account is rare. Clear is a tool the person uses for their job and can name; otherwise revoke it from the account check.'
  },
  'scanfinding.filter-hides': {
    section: 'findings', group: G_SCAN, title: 'FILTER HIDES SECURITY MAIL', href: '/risk', runbook: 'takeover',
    match: /FILTER HIDES SECURITY MAIL/,
    body: 'A filter trashes, archives, marks read or labels mail about passwords, sign-ins or security, or mail from Google\'s account service. That is how attackers hide the warnings. Clear is a filter the person made and can explain.'
  },
  'scanfinding.filter-forwards': {
    section: 'findings', group: G_SCAN, title: 'FILTER FORWARDS OUTSIDE THE DISTRICT', href: '/risk', runbook: 'takeover',
    match: /FILTER FORWARDS OUTSIDE THE DISTRICT/,
    body: 'A filter copies matching mail to an address outside your staff and student domains. Clear is a forward the person set up to their own address and can explain.'
  },

  // ─── findings: account check ────────────────────────────────────────────────
  'account.clean': {
    section: 'findings', group: G_ACCT, title: 'Account check: clean', href: '/accounts', runbook: 'takeover',
    body: 'Every read completed and found nothing that survives a password reset. The list of connected apps is shown so you can see what was checked.'
  },
  'account.review': {
    section: 'findings', group: G_ACCT, title: 'Account check: review', href: '/accounts', runbook: 'takeover',
    body: 'Something worth a look: filters, forwarding, delegates, app passwords or an app that can read or change mail or has admin access whose client ID is not allow-listed (a matching name is not enough). Most are legitimate (a phone\'s mail app, an assistant). Review means look, not alarm; remove only what the person does not recognise.'
  },
  'account.inconclusive': {
    section: 'findings', group: G_ACCT, title: 'Account check: inconclusive', href: '/accounts',
    body: 'At least one read did not complete, so this is not a clean result. Re-run the check; if it keeps failing, test GAM from the setup wizard.'
  },

  // ─── findings: forwarding & delegates ───────────────────────────────────────
  'persist.forward': {
    section: 'findings', group: G_FWD, title: 'Auto-forward', href: '/forwarding', runbook: 'takeover',
    body: 'New mail is copied automatically to another address. To an outside address, this is how mail leaves the district during a takeover. Clear is a forward the person set up and can explain.'
  },
  'persist.forwardingaddress': {
    section: 'findings', group: G_FWD, title: 'Forwarding address', href: '/forwarding', runbook: 'takeover',
    body: 'An address registered as a place mail can be forwarded to. It does nothing on its own but is the first step an attacker takes. Clear is an address the person owns.'
  },
  'persist.delegate': {
    section: 'findings', group: G_FWD, title: 'Delegate', href: '/forwarding', runbook: 'takeover',
    body: 'Another account can read, send and delete as this mailbox. Ordinary for an assistant; an outside or unknown account is persistence that survives a password reset.'
  },
  'forward.external': {
    section: 'findings', group: G_FWD, title: 'External destination', href: '/forwarding', runbook: 'takeover',
    body: 'The forward or delegate points outside the mailbox\'s own domain: outside the district, so mail can leave it, or into the district\'s other domain (a staff mailbox forwarding to the student domain, or the reverse). This is the one to review: confirm with the person, and Remove it here (or from the account check) if they did not set it up.'
  },
  'forward.internal': {
    section: 'findings', group: G_FWD, title: 'Internal destination', href: '/forwarding',
    body: 'The destination is in the mailbox\'s own district domain, which is ordinary for a shared role or an assistant. It is recorded and filed benign, not alarmed.'
  },
  'forward.classes': {
    section: 'findings', group: G_FWD, title: 'Destination tabs: personal, partner, other, another district domain, internal', href: '/forwarding', runbook: 'forward',
    body: 'Each forward or delegate is sorted by where it points, at every forwarding-watch run: Personal (a personal-mail provider), Partner (a domain on your partner agency list), Other outside (anything else outside the district, or an address Warden cannot read), Other district domain (a staff mailbox into the student domain, or the reverse) and Internal (the mailbox\'s own domain). The tabs narrow the view above them; the counts are of that view. Both lists are in Settings, Forwarding watch. A row filed internal by an older version that now sorts outside is moved from Benign to New and emailed once.'
  },
  'forward.class.personal': {
    section: 'findings', group: G_FWD, title: 'Personal email (high)', href: '/forwarding?cls=personal', runbook: 'forward',
    body: 'The destination is on the personal-mail provider list (for example a gmail.com address). District mail, which can include student records, goes to an account the district does not control. Usually the person set it up for convenience; sometimes an attacker did. Clear: the person confirms it is theirs and policy allows it, or it is removed.'
  },
  'forward.class.partner': {
    section: 'findings', group: G_FWD, title: 'Partner agency (medium)', href: '/forwarding?cls=partner', runbook: 'forward',
    body: 'The destination is a domain on your partner agency list, such as a special-education cooperative. Usually a working arrangement, so it is raised as medium with a longer time limit. A compromised partner account is still a real risk. Clear: someone confirms the arrangement is current and covered by an agreement.'
  },
  'forward.class.other': {
    section: 'findings', group: G_FWD, title: 'Other outside address (critical)', href: '/forwarding?cls=other', runbook: 'forward',
    body: 'The destination is outside the district and is neither a known partner nor a personal-mail provider — or Warden could not read the address at all. This is the mail-exfiltration shape and is raised as critical. Clear: the person names the destination and why; otherwise treat the account as taken over and Remove it.'
  },
  'forward.class.crossDomain': {
    section: 'findings', group: G_FWD, title: 'Another district domain (high)', href: '/forwarding?cls=crossDomain', runbook: 'forward',
    body: 'The destination is one of the district\'s own domains, but not the mailbox\'s: a staff mailbox forwarding into the student domain, or a student mailbox into the staff domain. Neither a shared role nor an assistant, and a phished student account is the easiest place for an attacker to collect a teacher\'s mail, so it is raised as high and stays on Needs a human. Clear: the person names the account and why (a teacher\'s own test student account, say), and policy allows it; otherwise Remove it and treat both accounts as taken over.'
  },
  'forward.class.internal': {
    section: 'findings', group: G_FWD, title: 'Inside the district', href: '/forwarding?cls=internal',
    body: 'The destination is in the mailbox\'s own district domain (or a subdomain of it): staff to staff, or student to student. Ordinary for a shared role mailbox or an assistant; recorded and filed benign. A staff forward into the student domain is not internal: it is sorted as another district domain.'
  },
  'forward.class.unclassified': {
    section: 'findings', group: G_FWD, title: 'Not sorted yet', href: '/forwarding?cls=unclassified', runbook: 'forward',
    body: 'A row recorded before 0.1.31, which the forwarding watch has not sorted since the upgrade. It is raised as before: outside the district is critical. The next forwarding-watch run sorts it; nothing needs doing by hand.'
  },
  'forward.exposure': {
    section: 'findings', group: G_FWD, title: 'Exposure: how much mail could have gone', href: '/forwarding', runbook: 'forward',
    body: 'An upper bound: every message the mailbox received in the window (Trash included, not Spam, Sent, Drafts or Chats), whether or not it was forwarded, and how many of those mention each sensitive term as Gmail search finds it. Mail deleted for good is not counted; for a forwarding address with forwarding off, mail left only through a filter. UNKNOWN means a count could not be read, never zero: run it again before quoting a figure.'
  },
  'forward.remediated': {
    section: 'findings', group: G_FWD, title: 'Removed by Warden', href: '/forwarding?view=removed', runbook: 'takeover',
    body: 'An operator removed this item with Remove, and a read-back of the mailbox confirmed it gone (or a live read showed it was already gone). It is closed, and the audit log has the reason. If it comes back, the forwarding watch marks it "Back after removal" and sets it New (a Confirmed item stays Confirmed), and, when the watch\'s email is on, emails the team; an email that fails is sent again every run and the watch shows as failed until it goes.'
  },
  'forward.readded': {
    section: 'findings', group: G_FWD, title: 'Back after removal', href: '/forwarding', runbook: 'takeover',
    body: 'This item was removed with Warden and has come back: someone put it back. Until the person explains it, treat it as the attacker still holding the account. Check sign-ins and app grants, contain the account, then remove it again.'
  },

  // ─── findings: OAuth grants ─────────────────────────────────────────────────
  'grant.mail-access': {
    section: 'findings', group: G_GRANT, title: 'App granted access to mail, Drive or admin data', href: '/grants', runbook: 'grants',
    match: /^".*" was granted access that /,
    body: 'An app received permission to read every email, send or change mail, read every Drive file, read contacts or the directory, or reach admin or cloud APIs. That access keeps working after a password reset. Clear is an app the person installed on purpose.'
  },
  'grant.scopes': {
    section: 'findings', group: G_GRANT, title: 'Scopes', href: '/grants',
    match: /^Scopes: /,
    body: 'The permissions behind the access, exactly as Google logged them. https://mail.google.com/ is full access to the mailbox; gmail.readonly reads every email; drive reads every Drive file (drive.file, only the files the app made, is not listed).'
  },
  'grant.classes': {
    section: 'findings', group: G_GRANT, title: 'What an app can do', href: '/grants', runbook: 'grants',
    body: 'Each app\'s scopes, in plain words: can read every email, can send and change mail, can read every Drive file, can read contacts or the directory, has admin or cloud access. Mail and admin are always flagged; Settings, OAuth grants can add Drive and contacts (recorded only by default) and decides which flagged classes are emailed. Apps Script\'s send-mail scope and the Gmail add-on scopes count as mail. "Not classified" is a flag from before 0.1.31, which did not classify scopes.'
  },
  'grant.recorded': {
    section: 'findings', group: G_GRANT, title: 'Recorded only', href: '/grants?view=recorded', runbook: 'grants',
    match: /^Recorded only — /,
    body: 'A grant whose access is only in classes Settings does not flag yet (by default every Drive file, or contacts). It is kept and shown here so you can measure how common these are, but it is not on Needs a human and nobody is emailed. Flagging its class later applies to grants recorded from then on; this one stays recorded. Clear is an app you recognise; a single-mailbox one nobody knows is still worth a look — mark it Investigating or Confirmed here and it moves to the flags.'
  },
  'grant.listed': {
    section: 'findings', group: G_GRANT, title: 'Listed app (watched, not flagged)', href: '/grants?view=listed', runbook: 'grants',
    match: /^Listed app — /,
    body: 'An authorization by an app whose client ID is on the allow-list as a public app (iPhone or Mac Mail, Outlook…). Anyone can add an account to such an app, an intruder with a stolen session included, so since 0.1.34 each one is kept with its address: never on Needs a human, never emailed, never an open grant flag, and not changed from the page. It counts as an app granted since the sign-in for the bulk close and reopens the account\'s bulk-closed flags. Clear is the person confirming they added it. A district service app\'s uses are on the District apps tab instead.'
  },
  'grant.trace': {
    section: 'pages', title: 'District apps (OAuth grants)', href: '/grants?view=apps', runbook: 'keywatch',
    body: 'A record of use, never flags: one row per app, mailbox and day for the district\'s own Google keys used from the district network (Warden\'s own GAM keys, read from its key file, and Settings, Key watch\'s other district keys) and for district service apps. Each app shows its last use, mailboxes over 1, 7 and 30 days, uses (at least), its networks and whether its uses were checked against the district network; click one for its mailboxes, or search a mailbox. No buttons. A district key used from outside the district network is a key-watch alarm instead (unchecked here during an egress mismatch).'
  },
  'grant.key-off-network': {
    section: 'findings', group: G_KEYWATCH, title: 'District key used from outside the district network (key-watch alarm)', href: '/grants?state=NEW', runbook: 'keywatch',
    match: /^District key used from outside the district network — /,
    body: 'A Google key the district holds — Warden\'s own GAM key (read from its key file) or one under Settings, Key watch — authorized on this mailbox from an address outside the district network. It has domain-wide delegation: whoever holds a copy reads and changes mail with no sign-in. An open grant flag, emailed at once as an ALARM; it holds the bulk close and the backlog close, and allow-listing never clears it. Routine: a new district internet line (confirm, then add its prefix under Key watch). Real: any other address — rotate or delete the key, check the Warden box.'
  },
  'grant.key-no-ip': {
    section: 'findings', group: G_KEYWATCH, title: 'District key used with no IP address (key-watch alarm)', href: '/grants?state=NEW', runbook: 'keywatch',
    match: /^District key used with no IP address in the token log — /,
    body: 'A district key authorized on this mailbox and Google\'s token log gives no address for it, so Warden cannot show it came from the district network. Treated like a use from outside: an open grant flag, emailed as an ALARM, holding the bulk close and the backlog close. Google normally logs an address for a key\'s authorizations, so one with none is worth a look whatever the key. Clear is the team knowing what used the key then; otherwise rotate or delete the key and follow the runbook.'
  },
  'grant.key-unledgered': {
    section: 'findings', group: G_KEYWATCH, title: 'Warden\'s own key used with no GAM run to explain it (key-watch alarm)', href: '/grants?state=NEW', runbook: 'ledger',
    match: /^Warden's own key used on the district network with no GAM run to explain it — /,
    body: 'Alarm mode only (Settings, Key watch, Unledgered use): Warden\'s own service-account key authorized on this mailbox from the district network at a time no GAM run in Warden\'s ledger acted on it. Someone on the network may hold a copy of the key, or someone ran GAM on the box by hand without npm run gam. An open grant flag, emailed at once as an ALARM; it holds the bulk close and the backlog close on that mailbox, even once closed. Clear: the team knows who ran GAM then; otherwise rotate the key (runbook).'
  },
  'grant.key-unledgered-detail': {
    section: 'findings', group: G_KEYWATCH, title: 'Unledgered-use alarm: what to do', href: '/gam-runs', runbook: 'ledger',
    match: /^What to do: open GAM runs for that time/,
    body: 'Open GAM runs at the alarm\'s time and mailbox: a run a few minutes off points at a clock problem; none at all means GAM was not started by Warden. Ask the team whether anyone ran GAM on the box by hand without npm run gam (the box\'s sudo log says who used the warden account). If nobody did, a copy of Warden\'s key is in use on another machine of the district network: rotate the key, then look for that machine (runbook).'
  },
  'grant.trace-unledgered': {
    section: 'pages', title: 'No GAM run to explain (District apps)', href: '/grants?view=apps', runbook: 'ledger',
    body: 'For Warden\'s own service-account key only: how many of its uses from the district network in the last 30 days no GAM run in Warden\'s ledger explains, and on how many mailbox-days ("at least", like uses). In measure mode it is the count to watch before switching to alarm; in alarm mode each is also an alarm on the flags tabs. Not checked while Unledgered use is off. Other keys are never reconciled: the machines they run on have no Warden ledger.'
  },
  'grant.key-unledgered-lines': {
    section: 'findings', group: G_KEYWATCH, title: 'Unledgered-use alarm: when, from where, how widely', href: '/gam-runs', runbook: 'ledger',
    match: /^(?:Authorized on this mailbox .* and no GAM run in Warden's ledger|The same key was used with no Warden GAM run)/,
    body: 'The lines under an unledgered-use alarm: when Warden\'s own key was used on this mailbox, from which district addresses, and on how many mailboxes the same happened in the run\'s window. The address being the district\'s proves nothing here — that is what makes it this alarm, not an off-network one. Do NOT add a prefix or close it as "our own address": open GAM runs at that time, ask who ran GAM by hand on the box, and if nobody did, rotate the key (runbook).'
  },
  'grant.key-detail': {
    section: 'findings', group: G_KEYWATCH, title: 'Key-watch alarm: when, from where, how widely, what to do', href: '/grants?state=NEW', runbook: 'keywatch',
    match: /^(?:Authorized on this mailbox (?:at |\d+ times, )|The same key was used |On this mailbox only in this window$|What to do: confirm the address)/,
    body: 'The lines under a key-watch alarm: when the key was used on this mailbox (once, or how many times between two times), from which addresses, and what the district network is; on how many mailboxes the same key was used that way in the run\'s window (many at once is the key itself, not this person); and the first steps. The scopes are the key\'s own: Warden\'s GAM key always holds full mail access, so they say nothing about misuse.'
  },
  'grant.merged': {
    section: 'findings', group: G_GRANT, title: 'Authorized several times in one window', href: '/grants', runbook: 'grants',
    match: /^Authorized \d+ times in this window/,
    body: 'The same app was authorized on this mailbox more than once in one run\'s window, for example a mail grant and then a request for Drive. A token keeps everything it was given, so the flag shows all of it together and is flagged if any part is. Clear: as for any grant, the person recognises the app.'
  },
  'grant.name-match': {
    section: 'findings', group: G_GRANT, title: 'Name matches the allow-list, client ID does not', href: '/grants', runbook: 'grants',
    match: /^App name matches the allow-list entry /,
    body: 'The app calls itself something on Allowed app names, but its client ID is not allow-listed. Any app can pick its own name, so this is still flagged and on Needs a human; it is only not emailed on its own. Clear is the real app: an ADMIN allow-lists its client ID. An unfamiliar app copying a mail client\'s name is a takeover.'
  },
  'grant.single-mailbox': {
    section: 'findings', group: G_GRANT, title: 'Authorised on one mailbox', href: '/grants', runbook: 'takeover',
    match: /^Authorized on this mailbox only/,
    body: 'Only one person granted this app, which is the shape of a targeted token takeover. Ask them whether they recognise it. If not, revoke tokens from the account check and treat it as a takeover.'
  },
  'grant.many-mailboxes': {
    section: 'findings', group: G_GRANT, title: 'Authorised on many mailboxes', href: '/grants',
    match: /^Same app authori[sz]ed on \d+ mailboxes/,
    body: 'Many people granted the same app in the same window, which is usually a rollout of a mail client or an ed-tech tool. If you recognise it, an ADMIN can allow-list it by client ID and its new flags clear.'
  },

  // ─── findings: data-export decisions ────────────────────────────────────────
  'export.ignore': {
    section: 'findings', group: G_EXPORT, title: 'Ignored', href: '/exports', runbook: 'export',
    body: 'Routine: a Takeout of only the routine products, or an account outside your domains. Recorded, not emailed, and nothing to review.'
  },
  'export.alert': {
    section: 'findings', group: G_EXPORT, title: 'Alert', href: '/exports', runbook: 'export',
    body: 'An export worth a person\'s look, emailed to the team; nothing was done to the account. Call the person if it is large or unexpected. Clear is them confirming they exported their own data.'
  },
  'export.would_suspend': {
    section: 'findings', group: G_EXPORT, title: 'Would suspend', href: '/exports', runbook: 'export',
    body: 'The export qualified for suspension, but alert mode, the host gate or a cap stopped it, and nothing was done. The Why column says which. Check the account by hand now if it looks like a takeover.'
  },
  'export.suspend': {
    section: 'findings', group: G_EXPORT, title: 'Suspend — outcome unknown', href: '/exports', runbook: 'export',
    body: 'Warden decided to suspend but no outcome was recorded, for example because the run was stopped part-way. Check in the Admin console whether the account is suspended.'
  },
  'export.suspended': {
    section: 'findings', group: G_EXPORT, title: 'Suspended', href: '/exports', runbook: 'export',
    body: 'Warden signed the account out and suspended it, and Google confirmed the suspension. An account check was queued. Review it, call the person, then an ADMIN un-suspends from the check\'s job page.'
  },
  'export.failed': {
    section: 'findings', group: G_EXPORT, title: 'Suspend failed', href: '/exports', runbook: 'export',
    body: 'Warden tried to suspend the account but could not confirm it, or could not write the audit row first. Check the account by hand in the Admin console now.'
  },
  'export.refused': {
    section: 'findings', group: G_EXPORT, title: 'Refused', href: '/exports', runbook: 'export',
    body: 'The export qualified, but the account is one Warden never suspends automatically: a Workspace admin, a student, a Warden user, an exempt or unrecognised account. It was emailed instead; act by hand if needed.'
  },

  // ─── findings: admin-rights audit ───────────────────────────────────────────
  'admin.super-count': {
    section: 'findings', group: G_ADMIN, title: 'Too many super admins', href: '/admins', runbook: 'admin',
    body: 'More super admins than the limit in Settings. Every one is a key to the whole tenant. Move people who do not need everything to a narrower role.'
  },
  'admin.not-dedicated': {
    section: 'findings', group: G_ADMIN, title: 'Admin rights on a daily-use account', href: '/admins', runbook: 'admin',
    body: 'An admin role sits on an account that also reads mail every day, so one phish takes the admin role too. Give the person a separate admin-only account. Stays off until the dedicated-account list is filled in.'
  },
  'admin.no-2sv': {
    section: 'findings', group: G_ADMIN, title: 'Admin without 2-Step', href: '/admins', runbook: 'admin',
    body: 'An admin account is not enrolled in 2-Step Verification. Enrol it now and enforce 2-Step for the admins\' org unit. Clear is enrolment shown on the next run.'
  },
  'admin.dormant': {
    section: 'findings', group: G_ADMIN, title: 'Dormant admin', href: '/admins', runbook: 'admin',
    body: 'No sign-in for the configured number of days. A role nobody uses is only risk. Remove the role, or suspend the account if nothing needs it. Before suspending, press Check dependencies on its row: a read-only report of what still uses it, by default over 180 days.'
  },
  'admin.dormant-used': {
    section: 'findings', group: G_ADMIN, title: 'Dormant admin used by an app', href: '/admins', runbook: 'admin',
    body: 'Nobody signs in to this admin, but the token log shows an app acting as it, often through domain-wide delegation. Find the app\'s owner before removing anything, then give the integration its own narrow role. Check dependencies on its row lists every app over a longer window (180 days by default).'
  },
  'admin.suspended-role': {
    section: 'findings', group: G_ADMIN, title: 'Suspended user still holds a role', href: '/admins', runbook: 'admin',
    body: 'A suspended account still has an admin role, which comes back the moment anyone un-suspends it. Remove the role.'
  },
  'admin.nonhuman': {
    section: 'findings', group: G_ADMIN, title: 'Role held by a service account or unknown id', href: '/admins', runbook: 'admin',
    body: 'A role is held by something that is not a person. Confirm what uses that credential and narrow the role to what it needs.'
  },
  'admin.expiring': {
    section: 'findings', group: G_ADMIN, title: 'Assignment set to expire', href: '/admins', runbook: 'admin',
    body: 'A role assignment has an end date. Usually housekeeping; check the date is the one intended.'
  },
  'admin.role-unreadable': {
    section: 'findings', group: G_ADMIN, title: 'Role privileges unreadable', href: '/admins', runbook: 'admin',
    body: 'Warden could not read what this role allows, so it cannot place it in a tier. Look at the role in the Admin console.'
  },
  'admin.facts-missing': {
    section: 'findings', group: G_ADMIN, title: 'Admin not found in the Directory', href: '/admins', runbook: 'admin',
    body: 'A role holder could not be found as a user, so its 2-Step and sign-in are unknown. Read the detail; often a deleted user whose role assignment was left behind.'
  },
  'admin.new-super': {
    section: 'findings', group: G_ADMIN, title: 'NEW super admin', href: '/admins', runbook: 'admin',
    body: 'Someone became a super admin since the last run. If nobody on the team did it, treat it as a takeover of the account that made the change: remove the role in the Admin console, then contain that account.'
  },
  'admin.assignment-added': {
    section: 'findings', group: G_ADMIN, title: 'Role assigned', href: '/admins', runbook: 'admin',
    body: 'A user was given an admin role. Ask the team who made the change; if nobody did, remove it and treat the acting account as taken over.'
  },
  'admin.assignment-removed': {
    section: 'findings', group: G_ADMIN, title: 'Role removed', href: '/admins', runbook: 'admin',
    body: 'An admin role assignment went away. Usually routine; confirm someone on the team meant to do it.'
  },
  'admin.role-changed': {
    section: 'findings', group: G_ADMIN, title: 'Role privileges changed', href: '/admins', runbook: 'admin',
    body: 'What a role allows was changed, so everyone holding it gained or lost rights at once. Confirm who changed it and why.'
  },
  'admin.tier-up': {
    section: 'findings', group: G_ADMIN, title: 'Moved to a higher tier', href: '/admins', runbook: 'admin',
    body: 'A role holder can now do more than before. Confirm the change was intended.'
  },
  'admin.principal-added': {
    section: 'findings', group: G_ADMIN, title: 'New role holder through a group', href: '/admins', runbook: 'admin',
    body: 'Someone joined a group that holds an admin role, which gives them that role without any role change. Confirm the group membership was intended.'
  },
  'admin.tier.1': {
    section: 'findings', group: G_TIER, title: 'Tier 1: super admin', href: '/admins', runbook: 'admin',
    body: 'Can do everything, including making more admins. Keep this list short and every account on it on 2-Step.'
  },
  'admin.tier.2': {
    section: 'findings', group: G_TIER, title: 'Tier 2: whole-organisation settings', href: '/admins', runbook: 'admin',
    body: 'Can change billing, domains, sign-in and security settings, services or directory sync for everyone. Almost as dangerous as a super admin.'
  },
  'admin.tier.3': {
    section: 'findings', group: G_TIER, title: 'Tier 3: whole-organisation users and data', href: '/admins', runbook: 'admin',
    body: 'Can delete or suspend users, reset passwords, delete mail or Drive data, wipe devices or change security rules across the organisation.'
  },
  'admin.tier.4': {
    section: 'findings', group: G_TIER, title: 'Tier 4: scoped or read-only', href: '/admins', runbook: 'admin',
    body: 'Limited to part of the organisation, or read-only. Still listed so every change is seen.'
  },

  // ─── findings: admin activity watch ────────────────────────────────────────
  'adminlog.critical': {
    section: 'findings', group: G_ADMINLOG, title: 'Critical admin activity', href: '/admin-activity', runbook: 'adminlog',
    body: 'A change that can hand over the tenant or its mail: a new admin or role, a delegation client that can read mail or Drive, single sign-on, a domain, mail routing or compliance (including a mail-routing destination added to one mailbox, or any routing, forwarding or relay event), 2-Step or session policy, a trusted app, an investigation export, the user list downloaded, or a break-glass account signing in, acting or being used by an app. Warden\'s own service account on a break-glass account is routine only from the district network (0.1.36). Always emailed. Clear means someone on the team made it and can say why.'
  },
  'adminlog.high': {
    section: 'findings', group: G_ADMINLOG, title: 'High admin activity', href: '/admin-activity', runbook: 'adminlog',
    body: 'Worth a look but not tenant-changing on its own: a role removed, a rule or Gmail setting edited, another delegation grant; a password, recovery, 2-Step, suspend, delete, archive, un-suspend, rename, alias, org-unit move or token change on an admin or break-glass account; or one account suspending, deleting or archiving users at or over the burst threshold in about ten minutes. Emailed unless "Email high and unknown events too" is off. Clear means the team made it.'
  },
  'adminlog.unknown': {
    section: 'findings', group: G_ADMINLOG, title: 'Unknown admin activity', href: '/admin-activity', runbook: 'adminlog',
    body: 'An Admin console event Warden has no entry for, in a security-relevant category (domain, security, email, roles, application settings), or a user change Warden has no entry for on an admin or break-glass account. Kept rather than dropped, because "not in the list" is not "harmless". Read its parameters; clear means you recognise the change.'
  },
  'adminlog.info': {
    section: 'findings', group: G_ADMINLOG, title: 'Routine admin activity (not kept)', href: '/admin-activity', runbook: 'adminlog',
    body: 'Licences, devices, org-unit moves, creating users, suspending, deleting or archiving them below the burst threshold, group membership, Alert Center views, quarantine releases, and password, 2-Step or org-unit changes on ordinary accounts. Hundreds a day on a district tenant, so they are counted in the job\'s run line and never stored or emailed. The same change on an admin or break-glass account is high.'
  },

  // ─── findings: scheduler health (watchdog) ─────────────────────────────────
  'health.tick-stale': {
    section: 'findings', group: G_HEALTH, title: 'Scheduler stopped (stale heartbeat)', href: '/jobs#health', runbook: 'quiet',
    body: 'No scheduler pass has started for longer than the stale limit (Settings, Health; default 15 minutes) though the timer fires every two. Nothing is scanned, ingested or emailed: the timer is stopped, the host or database is down, or the scheduler fails before it starts. Emailed once, critical. Clear means a pass has started again.'
  },
  'health.tick-hung': {
    section: 'findings', group: G_HEALTH, title: 'Scheduler pass not finishing (hung)', href: '/jobs#health', runbook: 'quiet',
    body: 'A pass started and has not finished for longer than "Assume a run is stuck after" (default 90 minutes). Jobs run one after another, so nothing else runs meanwhile. Usually one job is waiting on GAM; the job table shows which is RUNNING. Emailed once, critical. Clear means the pass finished or a new one started.'
  },
  'health.stuck': {
    section: 'findings', group: G_HEALTH, title: 'Job stuck', href: '/jobs#health', runbook: 'quiet',
    body: 'A job has held its lock longer than "Assume a run is stuck after". Either it is hung (the scheduler is still waiting on it) or the pass running it was killed and left the lock. The next pass breaks a lock that old. Emailed once, critical. Clear means the lock was released or broken.'
  },
  'health.overdue': {
    section: 'findings', group: G_HEALTH, title: 'Job overdue', href: '/jobs#health', runbook: 'quiet',
    body: 'An enabled job has not run for more than twice its interval (never under its interval plus the stale limit), allowing for how long the scheduler\'s passes are taking, while the scheduler itself is running. Its page is not current. A job switched off, or set to 0, is never overdue. Emailed once. Clear means it ran.'
  },
  'health.failing': {
    section: 'findings', group: G_HEALTH, title: 'Job failing run after run', href: '/jobs#health', runbook: 'quiet',
    body: 'A job\'s last runs all failed, at least the number set in Settings, Health (default 3). One failure is often a blip; a streak is usually an expired GAM authorisation, a revoked scope or a full disk. Emailed once, with the last error. It stays FAILING after a run succeeds until it has gone "A failing job is clear again after" (default 60 minutes) without a failure, so a job that fails on and off is one problem, emailed once, not an email pair per streak. Clear means that quiet time passed.'
  },
  'health.states': {
    section: 'findings', group: G_HEALTH, title: 'Job states on the health card', href: '/jobs#health', runbook: 'quiet',
    body: 'OK: ran on time and succeeded. RUNNING: running now. LAST RUN FAILED: one failure, shown in the red banner. LATE: past twice its interval but within what the scheduler\'s passes explain. NOT RUN YET: switched on, first run due. OFF: switched off or set to 0, never watched. STUCK, OVERDUE and FAILING are watchdog problems and were emailed (unless the watchdog\'s email is off); FAILING can show beside a last run that succeeded, until the job has gone the clear-again time without a failure.'
  },
  'health.ping': {
    section: 'findings', group: G_HEALTH, title: 'Outside heartbeat', href: '/jobs#health', runbook: 'quiet',
    body: 'A URL the scheduler fetches after each job (at most once a minute) and after every pass, on a service outside your Google tenant that alerts when pings stop. Every ping says /fail while a job is FAILING or STUCK, the console\'s watchdog has not checked for 5 minutes (the console is down), a queued job has waited past the stuck limit with nothing running, or a pass crashed; the reason shows here. One failed run does not. A ping that did not go never fails a pass, but fix it: the result names the HTTP status or the error; redirects are not followed. Not set up: nobody outside hears if Warden stops.'
  },
  'health.watchdog': {
    section: 'findings', group: G_HEALTH, title: 'Watchdog', href: '/jobs#health', runbook: 'quiet',
    body: 'Runs in the console once a minute and emails the team once when a scheduler problem starts and once when it clears; critical ones also go to the webhook if one is set — even with its email switched off. Its line shows its last check. FAILED there usually means the email could not be sent (the relay refusing it, nobody to send to); it retries every minute. NOT RUNNING means it has not checked for 5 minutes: nothing is emailed or posted, and the outside heartbeat says /fail until it checks again.'
  },
  'health.grace': {
    section: 'findings', group: G_HEALTH, title: 'Longest job, pass and ping gap', href: '/jobs#health', runbook: 'quiet',
    body: 'The longest single job, the longest scheduler pass and the longest gap between two outside pings in the last 24 hours, measured by the scheduler. Jobs run one after another and the ping goes between them, so one long job (a report ingest) is the longest silence the outside monitor sees. Set the outside check\'s grace above the suggested figure (and under the stuck limit), or a normal long job will page you. "Not measured yet" until the scheduler has run on this version.'
  },

  // ─── host posture (0.1.31) ──────────────────────────────────────────────────
  'keywatch.egress-suggestion': {
    section: 'pages', group: G_KEYWATCH, title: 'Networks Warden\'s own key was seen from (Settings, Key watch)', href: '/settings?tab=Key+watch', runbook: 'keywatch',
    body: 'From the key watch\'s record of the last 24 hours: each network Warden\'s own GAM keys were used from, with the prefix Settings would accept and how many mailbox-days. Only networks already inside the district network — or every network when none is set, or during an egress mismatch. A use from outside a district network that is set is an alarm and is never listed: a missed way out (a second line, the box\'s IPv6) shows as alarms, or in scan-keys.ts --dry-run. A suggestion only: confirm each with your network team; a wrong one lets a stolen key pass.'
  },
  'keynotice.own-key-changed': {
    section: 'findings', group: G_KEYWATCH, title: 'Warden\'s GAM key file belongs to a different project or service account', href: '/audit', runbook: 'keywatch',
    body: 'The key watch read a different service-account client ID, address or GAM OAuth client from Warden\'s key file than last time. Critical, audited (key_watch_notice) and emailed. Routine only when someone set GAM up again on purpose. Otherwise treat it as a compromise of the Warden box: someone replaced the credentials Warden acts with. Check domain-wide delegation in the Admin console and the box (runbook). The key watch checks the new ids from then on.'
  },
  'keynotice.own-key-rotated': {
    section: 'findings', group: G_KEYWATCH, title: 'Warden\'s GAM key was replaced (rotated)', href: '/audit', runbook: 'keywatch',
    body: 'The private key in Warden\'s GAM key file changed: the same service account, a different key. High, audited (key_watch_notice) and emailed. Routine right after you rotated it; then delete the old key once nothing uses it (the key inventory lists every key). If nobody rotated it, find out who replaced the key file on the Warden box.'
  },
  'keynotice.inventory-new-key': {
    section: 'findings', group: G_KEYWATCH, title: 'A key was added to Warden\'s service account that Warden is not using', href: '/posture#gamkey', runbook: 'keywatch',
    body: 'The daily key inventory (gam show sakeys, read-only) lists a user-managed key on Warden\'s service account that was not there before and that Warden is not using. Whoever created it holds a private key with the account\'s domain-wide delegation. Critical, audited and emailed; Host posture stays critical until the key is deleted or becomes the one in use. Routine only during a rotation you are doing. Otherwise delete that key now (GAM\'s delete sakeys) and follow the runbook.'
  },
  'keynotice.inventory-rotated': {
    section: 'findings', group: G_KEYWATCH, title: 'The key Warden uses changed (inventory)', href: '/posture#gamkey', runbook: 'keywatch',
    body: 'The key Warden authenticates with is not the one the last inventory marked as in use. High, audited and emailed. Routine after a rotation; delete the old key once nothing uses it. If nobody rotated it, find out who replaced the key file on the Warden box.'
  },
  'keynotice.key-file-mismatch': {
    section: 'findings', group: G_KEYWATCH, title: 'GAM uses a different key than the key file the key watch read', href: '/posture#gamkey', runbook: 'keywatch',
    body: 'The daily key inventory says GAM authenticated with one key of Warden\'s service account, but the key file the key watch read holds another (both shown as id hashes). High, audited and emailed; Host posture warns. The key watch may be checking another file than the one GAM uses: an old oauth2service.json left in one GAM directory while GAMCFGDIR points at another. Routine for a few minutes after a rotation. Otherwise find which file GAM uses, remove the other and run the key watch again.'
  },
  'keynotice.egress-mismatch': {
    section: 'findings', group: G_KEYWATCH, title: 'None of Warden\'s own uses came from the district network (egress mismatch)', href: '/settings?tab=Key+watch', runbook: 'keywatch',
    body: 'Settings, Key watch lists no district network, so the key watch used Sign-in risk\'s district egress prefix, and not one of Warden\'s own uses came from it. Critical, emailed, and the job fails until fixed. Instead of an alarm per mailbox, those uses are kept unchecked. Routine: the Warden box leaves by another network (a cloud or Docker host, another line): confirm the networks named, then list them under Key watch. Real: they are not the district\'s — treat it as a stolen key in use (runbook).'
  },
  'keynotice.unledgered-systemic': {
    section: 'findings', group: G_KEYWATCH, title: 'Many unexplained uses of Warden\'s key at once (GAM run ledger)', href: '/gam-runs', runbook: 'ledger',
    body: 'Alarm mode: one read found uses of Warden\'s own key with no GAM run to explain them that look systemic — most just outside a run\'s time (the box clock is off), or on many mailboxes at once. Critical, emailed once a day while it lasts, and the job fails; no alarm per mailbox: the uses are kept on GAM runs and District apps, and bulk and backlog closes hold those mailboxes\' flags. Extra uses inside a run\'s time are never a clock problem. Clock: check timedatectl and NTP. Many mailboxes: find who ran GAM over many mailboxes on the box without npm run gam; if nobody did, treat it as a stolen key (runbook).'
  },
  'keynotice.catch-up-gap': {
    section: 'findings', group: G_KEYWATCH, title: 'Part of the token log was not checked (key watch catch-up gap)', href: '/audit', runbook: 'keywatch',
    body: 'The key watch had not read a key for more than 7 days (off, failing, or that key\'s reads failing), so it read only the last 7 days: the older stretch of Google\'s token log was not checked for its uses. High, audited and emailed. Read that stretch by hand with the command in the runbook (Google keeps the token log for about 180 days) before you treat it as clear.'
  },
  'posture.transport': {
    section: 'findings', group: G_POSTURE, title: 'Console transport (HTTPS)', href: '/posture#transport', runbook: 'posture',
    body: 'Whether people reach the console over HTTPS, from what the proxy reports for this request and Settings, General, Console URL. Plain HTTP is critical: passwords, session cookies and every page cross the network readable, and the session cookie cannot be Secure. A proxy that does not report the protocol (no X-Forwarded-Proto) is could not check, whatever Console URL says, because then the session cookie cannot be marked Secure either. Clear: the proxy reports HTTPS for this page and Console URL starts with https.'
  },
  'posture.allowlist': {
    section: 'findings', group: G_POSTURE, title: 'Who can reach the console (allow list)', href: '/posture#allowlist', runbook: 'posture',
    body: 'Reads the allow and deny rules in the nginx site the installer writes. A warning means an entry is wider than a private network (allow all, a range covering the whole internet, a public range) or the list does not end with deny all. Clear: only your private networks are allowed and everything else is denied. On Docker the list lives on the Docker host, so it shows could not check.'
  },
  'posture.certificate': {
    section: 'findings', group: G_POSTURE, title: 'TLS certificate expiry', href: '/posture#certificate', runbook: 'posture',
    body: 'Reads the certificate nginx serves. Under 14 days to expiry is a warning; expired is critical, because browsers then warn on every visit and people learn to click through. On plain HTTP there is no certificate, so it shows could not check. Clear: more than 14 days left. To stop the warning on a self-signed certificate, see Trust certificate: a download and install directions for every admin.'
  },
  'posture.filemodes': {
    section: 'findings', group: G_POSTURE, title: 'Credential file permissions', href: '/posture#filemodes', runbook: 'posture',
    body: 'Looks at the permissions (never the contents) of the app\'s .env and GAM\'s credential files. Readable by every account is critical; readable by the warden group is a warning, because the deploy agent is in that group. Clear: .env and GAM\'s files 0600, GAM\'s folder 0700, as the installers set them.'
  },
  'posture.auditlog': {
    section: 'findings', group: G_POSTURE, title: 'Audit log protection', href: '/posture#auditlog', runbook: 'posture',
    body: 'Asks the database whether Warden\'s own account can UPDATE, DELETE or TRUNCATE the audit table. Warden only ever adds audit rows, so if it can, anything running as the warden user can rewrite who did what. A warning on a standard install, where the app owns its tables. Clear: the table is owned by another role and the app keeps only SELECT and INSERT.'
  },
  'posture.secrets': {
    section: 'findings', group: G_POSTURE, title: 'Secrets encrypted at rest', href: '/posture#secrets', runbook: 'posture',
    body: 'Looks for secret settings (passwords, tokens, the GAM path) stored in the database without encryption. Critical when any is, and it names the setting, never the value. Clear: every set secret is in enc:v1 form. Pressing Save on any Settings tab encrypts them; then change the credential, since it was readable.'
  },
  'posture.hostgates': {
    section: 'findings', group: G_POSTURE, title: 'Host gates (root-owned only)', href: '/posture#hostgates', runbook: 'posture',
    body: 'The same check as the red gate banner: a sweep limit, the mail-deletion gate or the auto-suspend gate set in a file the warden user can write, or held by the server without a root-owned drop-in setting it. Critical, because it may be an attempt to open a gate without root. Clear: gates come only from the root-owned drop-ins.'
  },
  'posture.deploy': {
    section: 'findings', group: G_POSTURE, title: 'Deploy key', href: '/posture#deploy', runbook: 'posture',
    body: 'Reads the root-owned deploy script, if one is installed. One from before 0.1.31 is a warning: with the sudoers entry installed beside it, whoever holds the deploy key could install unit files or run scripts as root and open any host gate. Clear: no deploy script, or the 0.1.31 kind, written by running grant-deploy.sh again as root — from a copy of the release root got independently of the deploy agent, never from /opt/warden, with --check first to compare the files\' hashes and read the unit changes.'
  },
  'posture.gamkey': {
    section: 'findings', group: G_POSTURE, title: 'Warden\'s own GAM key', href: '/posture#gamkey', runbook: 'posture',
    body: 'What the key watch last recorded about the GAM key Warden acts with, from the database only (never a key file). Critical: an open alarm about a use from outside the district network or with no IP (one from inside with no GAM run is under GAM run ledger), or a user-managed key on its service account that Warden does not use. Warning: more than one user-managed key, the key too old, no district network, the watch off or failing for three intervals, its own keys not read, or GAM using another key than the file read. Could not check: never ran, or a record unreadable. Clear: one recent key, every use from inside.'
  },
  'posture.gamledger': {
    section: 'findings', group: G_POSTURE, title: 'GAM run ledger', href: '/posture#gamledger', runbook: 'posture',
    body: 'Whether every use of Warden\'s own key from the district network is explained by a GAM run Warden recorded — from the database only. Critical: an open unledgered-use alarm. Warning: measure mode (with the last days\' counts and whether switching to alarm is safe), off, the key watch off, a GAM run in the last 24 hours with no context (unattributed) or abandoned, or the GAM admin account unknown. Could not check: no run recorded yet, no reconcile yet, or a record unreadable. Clear: alarm mode, nothing open.'
  },
  'posture.state.ok': {
    section: 'findings', group: G_POSTURE, title: 'Posture: OK', href: '/posture', runbook: 'posture',
    body: 'The check looked and found nothing wrong. It says only what it could see from inside the console as the warden user.'
  },
  'posture.state.warn': {
    section: 'findings', group: G_POSTURE, title: 'Posture: WARN', href: '/posture', runbook: 'posture',
    body: 'Set up more loosely than the installer sets it, in a way that widens what a stolen account or the deploy key could do. Fix it when you can; the fix is shown under the check.'
  },
  'posture.state.critical': {
    section: 'findings', group: G_POSTURE, title: 'Posture: CRITICAL', href: '/posture', runbook: 'posture',
    body: 'Exposes credentials or the console now: plain HTTP, a credential every local account can read, an unencrypted secret, an expired certificate, a host gate from a writable file, an open key-watch alarm or a key added to Warden\'s service account, or Warden\'s own key used with no GAM run to explain it. Fix it first; the fix is shown under the check.'
  },
  'posture.state.unknown': {
    section: 'findings', group: G_POSTURE, title: 'Posture: COULD NOT CHECK', href: '/posture', runbook: 'posture',
    body: 'The check could not look: a file it cannot read, a query that failed, a check that ran too long, or something kept outside this container. It is not a pass. The reason says what stopped it; check that by hand.'
  },

  // ─── findings: dependency check (safe to suspend?) ─────────────────────────
  'admin.dependency.CLEAR': {
    section: 'findings', group: G_DEP, title: 'Dependency check: CLEAR', href: '/admins', runbook: 'decommission',
    body: 'Every read completed; no app or API used the account, it took no Admin console actions and had no sign-ins in the window; it holds no OAuth grants, owns no groups and Warden does not use it; and every manual check is recorded as not used there. Suspend it in the Admin console (never delete first) and keep it suspended a few weeks. "No activity in N days" is not "unused": a yearly job can be quieter than that.'
  },
  'admin.dependency.DEPENDENCIES': {
    section: 'findings', group: G_DEP, title: 'Dependency check: DEPENDENCIES', href: '/admins', runbook: 'decommission',
    body: 'Something still uses the account: an app acting as it (named by client id, and by Known integrations), Admin console actions it took, sign-ins, an OAuth grant it holds, a group it owns, a Warden setting, or a manual check recorded as used. Suspending it now breaks what is listed. Move each one to its own account or retire it, then run the check again.'
  },
  'admin.dependency.UNKNOWN': {
    section: 'findings', group: G_DEP, title: 'Dependency check: UNKNOWN', href: '/admins', runbook: 'decommission',
    body: 'Not an answer yet: a read did not complete (it says why), the stored result could not be read, or a manual check is not recorded. The Admin console read also fails when it holds an action the account did not take (one done TO it, such as its suspension or a licence change, means GAM did not apply "userisactor"), and a check from before Warden added userisactor is read back as failed. Nothing can be assumed about what is missing. Re-run the check, or record the open manual checks. A failed read is never shown as "no activity".'
  },
  'admin.dependency.stale': {
    section: 'findings', group: G_DEP, title: 'Dependency check: STALE — run again', href: '/admins', runbook: 'decommission',
    body: 'This check ran before Warden added "userisactor" to its Admin console read, so that read listed changes made TO the account (its suspension, a licence change) instead of the actions it took: a busy sync account could read as zero, and a suspended one failed with advice about a rename. Its status (DONE or INCOMPLETE) and summary are kept as they were recorded, but they are not an answer: the verdict is UNKNOWN. Open the check and run it again (Run this dependency check again, or Try again). It is read-only; nothing in Google changes.'
  },
  'admin.dependency.manual.saml': {
    section: 'findings', group: G_DEP, title: 'Manual check: SAML sign-in and auto-provisioning', href: '/admins', runbook: 'decommission',
    body: 'Third-party apps that sign staff in through Google (SAML) or create accounts automatically were often connected by one named admin. Check each such app for the account that authorised it or owns provisioning. Not used there means you looked and it is not this account.'
  },
  'admin.dependency.manual.alert-rules': {
    section: 'findings', group: G_DEP, title: 'Manual check: Alert Center and rule recipients', href: '/admins', runbook: 'decommission',
    body: 'Alert rules, reporting rules and content-compliance or routing rules can send mail to a named address. Check Security, Rules and the Gmail compliance and routing settings for this address. A suspended recipient silently stops getting those alerts.'
  },
  'admin.dependency.manual.sync-tools': {
    section: 'findings', group: G_DEP, title: 'Manual check: on-premises sync tools', href: '/admins', runbook: 'decommission',
    body: 'Directory sync and password sync run on a district server and sign in to Google as one account. Check the account each tool is configured with. A sync tool running as this account stops when it is suspended, and accounts stop being created or updated.'
  },
  'admin.dependency.manual.api-user': {
    section: 'findings', group: G_DEP, title: 'Manual check: a third-party app\'s API user', href: '/admins', runbook: 'decommission',
    body: 'Roster, SIS, backup, device-management, filtering and help-desk products often connect to Google as a named admin. Check each vendor\'s console for the Google account it uses. The token log shows only what ran inside the window, so a yearly or termly job can be missing from it.'
  },
  'admin.dependency.manual.smtp-relay': {
    section: 'findings', group: G_DEP, title: 'Manual check: mail sent as this account', href: '/admins', runbook: 'decommission',
    body: 'Copiers, scanners, scripts and building systems that send mail as this address through the SMTP relay, or with its password. Check the SMTP relay settings and the devices themselves. Such a device stops sending when the account is suspended.'
  },

  // ─── findings: Google Alert Center ──────────────────────────────────────────
  'alert.tenant-admin': {
    section: 'findings', group: G_ALERT, title: 'Tenant-admin alerts', href: '/admins', runbook: 'admin',
    body: 'Google alerts about changes to the tenant itself: a new admin, a super admin password reset, an SSO change, a domain-wide export. They are always emailed, whatever severity Google gives them. If nobody on the team made the change, treat the acting account as taken over.'
  },
  'alert.severity': {
    section: 'findings', group: G_ALERT, title: 'Alert severity', href: '/alerts',
    body: 'Google\'s own rating: HIGH, MEDIUM or LOW. Only the severities in Settings, Schedule, "Email only these alert severities" are emailed, and only while "Email on new alerts" is on. The types in Settings, Alerts, "Always email these alert types" are emailed whatever their severity. Google rates some serious tenant changes LOW.'
  },
  'alert.ipclass.anonymizer': {
    section: 'findings', group: G_ALERT, title: 'VPN / hosting network', href: '/alerts',
    body: 'The address belongs to a VPN, relay or data centre, so it says nothing about where the person was. Never filed benign automatically. Ask the person.'
  },
  'alert.ipclass.residential': {
    section: 'findings', group: G_ALERT, title: 'Residential network', href: '/alerts',
    body: 'The address belongs to a home or mobile provider listed in Settings, Alerts. A suspicious-login alert from one is usually someone at home and may be filed benign automatically.'
  },
  'alert.ipclass.unclassified': {
    section: 'findings', group: G_ALERT, title: 'Unclassified network', href: '/alerts',
    body: 'The owner is on neither list in Settings, Alerts. Read the owner name and decide; add it to a list if it comes up often.'
  },
  'alert.outside': {
    section: 'findings', group: G_ALERT, title: 'Outside the home countries', href: '/alerts', runbook: 'signin',
    body: 'The address is registered outside the countries in Settings, Sign-in risk. Call the person before filing it benign.'
  },

  // ─── findings: sign-in verification ─────────────────────────────────────────
  'verify.SENT': {
    section: 'findings', group: G_VERIFY, title: 'Sent — waiting', href: '/verify', runbook: 'signin',
    body: 'Warden emailed the person to ask whether the sign-in was them and is checking whether the email stays put. Nothing to do yet.'
  },
  'verify.CONFIRMED_YES': {
    section: 'findings', group: G_VERIFY, title: 'Said yes', href: '/verify', runbook: 'signin',
    body: 'The person replied that it was them. That lowers suspicion but does not prove it: an attacker reading the mailbox can reply yes too. The verdict is all-clear, but the flag is closed automatically only when the closing account scan ran, completed and found nothing.'
  },
  'verify.DENIED': {
    section: 'findings', group: G_VERIFY, title: 'Said NO', href: '/verify', runbook: 'takeover',
    body: 'The person says the sign-in was not them: likely account takeover. Contain the account now (sign out, revoke, reset or suspend), then record what you did with Mark handled.'
  },
  'verify.HIDDEN': {
    section: 'findings', group: G_VERIFY, title: 'Email hidden', href: '/verify', runbook: 'takeover',
    body: 'The verification email was deleted, trashed or filtered away within minutes, which is what an attacker\'s hide-the-warnings rule does. Treat it as a takeover and check the account\'s filters.'
  },
  'verify.EXPIRED': {
    section: 'findings', group: G_VERIFY, title: 'Expired — no reply', href: '/verify', runbook: 'signin',
    body: 'No reply came and the email stayed where it was. Nothing proves a takeover, but nothing clears it either. Call the person.'
  },
  'verify.ERROR': {
    section: 'findings', group: G_VERIFY, title: 'Error', href: '/verify', runbook: 'stuck',
    body: 'Warden could not send the verification email, so the person has not been asked. It is sent again, with the same code, on the next runs while its check window is open, and the verify job shows as failed meanwhile; after that it waits on the Needs a human page for a phone call. Check Settings, Verify and Notifications.'
  },
  'verify-outcome.ALARM': {
    section: 'findings', group: G_VERIFY, title: 'Verification result: alarm', href: '/verify', runbook: 'takeover',
    body: 'A NO reply, a hidden email, a filter that hides security mail or a finding in the closing account scan. Emailed as "account takeover likely". Act as for a confirmed takeover.'
  },
  'verify-outcome.REVIEW': {
    section: 'findings', group: G_VERIFY, title: 'Verification result: needs review', href: '/verify', runbook: 'signin',
    body: 'Nobody confirmed and at least one check could not be read, so all-clear cannot be claimed. Call the person and run an account check.'
  },
  'verify-outcome.CLEAR': {
    section: 'findings', group: G_VERIFY, title: 'Verification result: all clear', href: '/verify', runbook: 'signin',
    body: 'The person replied yes, or every check completed and found nothing and the email was not hidden. The flag is closed automatically only when the closing account scan ran, completed and found nothing, no public app on the client-ID allow-list holds mail or admin access (a district service app does not stop it), the flag\'s own auto-scan is not found, held or could not check (now, or ever unless a complete newer scan superseded it), a clean one rests on basis none, service or prior, and every reason on the flag is low-severity. Otherwise the audit log says why it was left open.'
  },

  // ─── findings: student VPN notices ──────────────────────────────────────────
  'student.QUEUED': {
    section: 'findings', group: G_STUDENT, title: 'Waiting for review', href: '/verify?tab=students',
    body: 'A student signed in through a VPN or relay. Nothing has been sent. The building administrator decides whether it breaks the handbook; an iPhone\'s Private Relay usually does not.'
  },
  'student.SENT': {
    section: 'findings', group: G_STUDENT, title: 'Notice sent', href: '/verify?tab=students',
    body: 'An administrator approved it and the handbook notice was emailed to the student.'
  },
  'student.DISMISSED': {
    section: 'findings', group: G_STUDENT, title: 'Dismissed', href: '/verify?tab=students',
    body: 'An administrator decided it was not a violation. Nothing was sent.'
  },

  // ─── findings: triage states ────────────────────────────────────────────────
  'states.flags': {
    section: 'findings', group: G_STATE, title: 'Flag states', href: '/risk',
    body: 'New: nobody has looked. Investigating: someone is on it. Confirmed: a real compromise, and only an ADMIN with a note can change it. Benign: looked at and fine. Open shows New and Investigating together. A bulk action never touches confirmed rows.'
  },
  'states.reports': {
    section: 'findings', group: G_STATE, title: 'Report states', href: '/reports', runbook: 'phish',
    body: 'New: not triaged. Triaged: looked at, no verdict yet. Confirmed phish: an attack; scope and sweep it. Spam: junk worth blocking. Benign: legitimate mail reported by mistake. Known good: matches the suppression list. Duplicate: the same message reported again.'
  },
  'states.alerts': {
    section: 'findings', group: G_STATE, title: 'Alert states', href: '/alerts',
    body: 'Mail alerts end as confirmed phish, spam or benign; sign-in and account alerts as investigating, confirmed compromise or benign. Known good and duplicate cover suppressed and repeated alerts. Only an ADMIN with a note can change a confirmed verdict.'
  },
  'verdict.NEW': {
    section: 'findings', group: G_STATE, title: 'New',
    body: 'Nobody has looked at it yet. Counted in the navigation.'
  },
  'verdict.TRIAGED': {
    section: 'findings', group: G_STATE, title: 'Triaged',
    body: 'Someone has looked at it but not given a final verdict.'
  },
  'verdict.INVESTIGATING': {
    section: 'findings', group: G_STATE, title: 'Investigating',
    body: 'Someone is working on it. Investigate on a flag also queues a read-only account check.'
  },
  'verdict.CONFIRMED_COMPROMISE': {
    section: 'findings', group: G_STATE, title: 'Confirmed compromise', runbook: 'takeover',
    body: 'A real account takeover. It is an incident record: only an ADMIN can change it, with a note kept in the audit log, and bulk actions skip it.'
  },
  'verdict.CONFIRMED_PHISH': {
    section: 'findings', group: G_STATE, title: 'Confirmed phish', runbook: 'phish',
    body: 'A real phishing message. Scope and sweep the campaign. Only an ADMIN can change this verdict, with a note.'
  },
  'verdict.BENIGN': {
    section: 'findings', group: G_STATE, title: 'Benign',
    body: 'Looked at and not a threat: by a person, by auto-close, or (sign-in flags) in a recorded batch. Reversible: move it back from the Benign tab if new facts arrive, or use Reopen batch for a batch. For sign-in flags, retention counts from the close, not the sign-in, and a flag closed in a batch is kept at least 180 days after the close. A later finding on the account (auto-scan found, a grant, a forward, a verification alarm, mass mail) reopens its batch-closed flags from the last 90 days by itself. A flag reopened or re-decided by a person leaves its batch for good.'
  },
  'verdict.SUPPRESSED': {
    section: 'findings', group: G_STATE, title: 'Suppressed',
    body: 'Kept out of the queue without a person\'s verdict. Current versions of Warden do not set it; it can appear on older rows.'
  },
  'verdict.SPAM': {
    section: 'findings', group: G_STATE, title: 'Spam',
    body: 'Unwanted bulk mail that got through, but not a targeted attack. Worth blocking the sender or pattern.'
  },
  'verdict.KNOWN_GOOD': {
    section: 'findings', group: G_STATE, title: 'Known good',
    body: 'Matches the suppression list of confirmed-legitimate mail staff keep reporting, so no incident is raised.'
  },
  'verdict.DUPLICATE': {
    section: 'findings', group: G_STATE, title: 'Duplicate',
    body: 'The same event already recorded elsewhere, for example an alert that is also a report. Triage the original.'
  },

  // ─── findings: jobs ─────────────────────────────────────────────────────────
  'job.QUEUED': {
    section: 'findings', group: G_JOB, title: 'Queued', href: '/jobs',
    body: 'Waiting for the job ahead of it; one job runs at a time. A RESPONDER or ADMIN can still cancel it.'
  },
  'job.RUNNING': {
    section: 'findings', group: G_JOB, title: 'Running', href: '/jobs',
    body: 'GAM is working through the mailboxes. A full-domain scan can take several minutes. It cannot be cancelled once started.'
  },
  'job.DONE': {
    section: 'findings', group: G_JOB, title: 'Done', href: '/jobs',
    body: 'GAM finished and exited cleanly, so the result is complete. Only DONE is a finished result. A dependency check also marked STALE ran before a fix to its Admin console read: its result is not an answer, so run it again.'
  },
  'job.INCOMPLETE': {
    section: 'findings', group: G_JOB, title: 'Incomplete', href: '/jobs', runbook: 'stuck',
    body: 'GAM did not finish: it exited with an error or hit the scan timeout. Any count is a floor, not a total, and the sweep stays closed. Re-run it.'
  },
  'job.ERROR': {
    section: 'findings', group: G_JOB, title: 'Error', href: '/jobs', runbook: 'stuck',
    body: 'The job failed. The summary says why. For a sweep, run a Verify to learn what is actually left before doing anything else.'
  },
  'job.REFUSED': {
    section: 'findings', group: G_JOB, title: 'Refused', href: '/jobs',
    body: 'A safety rule stopped it before GAM ran, so nothing was touched. The summary names the rule, such as a sender-only sweep or a closed host gate.'
  },
  'job.CANCELLED': {
    section: 'findings', group: G_JOB, title: 'Cancelled', href: '/jobs',
    body: 'Withdrawn before it started. Nothing reached GAM.'
  },
  'jobkind.SCOPE': {
    section: 'findings', group: G_JOBKIND, title: 'Scope', href: '/scope', runbook: 'phish',
    body: 'A read-only search of every mailbox in a domain. It shows what a sweep would touch.'
  },
  'jobkind.SWEEP': {
    section: 'findings', group: G_JOBKIND, title: 'Sweep', href: '/jobs', runbook: 'phish',
    body: 'Moves the mail a scope found to Trash and labels it. Always followed by an automatic Verify.'
  },
  'jobkind.VERIFY': {
    section: 'findings', group: G_JOBKIND, title: 'Verify', href: '/jobs', runbook: 'phish',
    body: 'Re-runs the sweep\'s search to confirm nothing survived outside Trash. "Verified clean" needs a complete run; an incomplete verify is not clean.'
  },
  'jobkind.ACCOUNT_CHECK': {
    section: 'findings', group: G_JOBKIND, title: 'Account check', href: '/accounts', runbook: 'takeover',
    body: 'A read-only check of one mailbox for filters, forwarding, delegates, app passwords and app grants. Its page has the response actions.'
  },
  'jobkind.ADMIN_DEPENDENCY': {
    section: 'findings', group: G_JOBKIND, title: 'Dependency check', href: '/admins', runbook: 'decommission',
    body: 'A read-only "safe to suspend?" report for one admin or service account, from Check dependencies on the Admin rights page. It reads the token log, Admin console actions and sign-ins over the dependency window, the OAuth grants it holds and the groups it owns, and Warden\'s own settings. DONE means every read completed; INCOMPLETE means one did not, and the verdict is UNKNOWN. One marked STALE ran before the "userisactor" fix: whatever its status says, its verdict is UNKNOWN until it is run again.'
  },
  'jobkind.FORWARD_EXPOSURE': {
    section: 'findings', group: G_JOBKIND, title: 'Exposure measurement', href: '/forwarding', runbook: 'forward',
    body: 'A read-only count for one outside forward, from Measure exposure on the Forwarding page: mail the mailbox received in the window, and one count per sensitive term. Counts only; nothing in the mailbox is read or changed. DONE means every count was read; INCOMPLETE means at least one is UNKNOWN (never zero). REFUSED means the operator, the item or its domain no longer allowed it.'
  },
  'jobkind.RULE_DRYRUN': {
    section: 'findings', group: G_JOBKIND, title: 'Rule dry-run', href: '/rules',
    body: 'Counts how much live mail a proposed content rule would catch, so it can be measured before it is turned on.'
  },

  // ─── findings: indicators ───────────────────────────────────────────────────
  'ioc.PAYLOAD_HOST': {
    section: 'findings', group: G_IOC, title: 'Payload host', href: '/scope',
    body: 'A website a phish links to. Matched against links extracted from reports; Gmail search cannot reliably find a domain inside a link.'
  },
  'ioc.SENDER': {
    section: 'findings', group: G_IOC, title: 'Sender', href: '/scope',
    body: 'An address that sent a phish. Hunted only within a few days of when it was first seen, because a compromised partner account is a real colleague the rest of the time.'
  },
  'ioc.LURE_STRING': {
    section: 'findings', group: G_IOC, title: 'Lure string', href: '/scope',
    body: 'Distinctive text from the phish. The safest thing to scope and sweep on.'
  },
  'ioc.IP': {
    section: 'findings', group: G_IOC, title: 'IP address', href: '/scope',
    body: 'An address an attacker used. Recorded for the incident; matched against sign-ins.'
  },
  'ioc.KNOWN_GOOD': {
    section: 'findings', group: G_IOC, title: 'Known good', href: '/reports',
    body: 'Legitimate mail that staff keep reporting, such as a vendor notice. New reports that match it are filed known good without an incident.'
  },
  'edr.containment': {
    section: 'findings', group: 'Endpoints', title: 'Containment', href: '/edr',
    body: 'Whether Falcon has cut the device off the network, read live from Falcon. NOT contained on a device that needs action means nothing has stopped it yet. Contain it in the Falcon console; Warden cannot.'
  },

  // ─── actions that change Google ─────────────────────────────────────────────
  'action.sweep': {
    section: 'actions', group: G_GOOGLE, title: 'Trash matching mail (sweep)', href: '/scope', runbook: 'phish', changesGoogle: true,
    body: 'Moves every message the scope found to Trash in the mailboxes it found them in, and labels them. Your own warnings, responder copies and internal senders are always spared. A Verify is queued automatically.',
    who: 'RESPONDER or ADMIN, typing SWEEP, within the scope-age window. Needs WARDEN_ALLOW_DESTRUCTIVE=1 set by root on the host.',
    undo: 'Messages stay in each mailbox\'s Trash for 30 days, labelled. The owner can move them back, or an admin can restore them with GAM.'
  },
  'action.trash-selected': {
    section: 'actions', group: G_GOOGLE, title: 'Label & Trash selected', href: '/scope', runbook: 'phish', changesGoogle: true,
    body: 'Labels and moves only the messages you ticked to Trash, by their exact message id. No query runs and no other mailbox is reached. Each one is read back from Trash to confirm.',
    who: 'RESPONDER or ADMIN, with a reason and SWEEP typed. Needs the same host gate as a sweep.',
    undo: 'Same as a sweep: in Trash for 30 days, labelled, and can be moved back.'
  },
  'action.signout': {
    section: 'actions', group: G_GOOGLE, title: 'Force sign-out', href: '/accounts', runbook: 'takeover', changesGoogle: true,
    body: 'Ends every active session on the account, so an attacker who is signed in is thrown out. Do it before a password reset.',
    who: 'RESPONDER or ADMIN, typing the mailbox. A delegated Workspace admin: ADMIN only. Never a super admin.',
    undo: 'Nothing to undo: the person signs in again.'
  },
  'action.deprovision': {
    section: 'actions', group: G_GOOGLE, title: 'Revoke app passwords & OAuth tokens', href: '/accounts', runbook: 'takeover', changesGoogle: true,
    body: 'Removes app passwords, connected apps and backup codes: the access that survives a password reset.',
    who: 'RESPONDER or ADMIN, typing the mailbox. A delegated Workspace admin: ADMIN only. Never a super admin.',
    undo: 'Cannot be restored. The person re-connects their own apps, such as mail on their phone, and creates new backup codes.'
  },
  'action.reset': {
    section: 'actions', group: G_GOOGLE, title: 'Reset password', href: '/accounts', runbook: 'takeover', changesGoogle: true,
    body: 'Sets a new random password, shown once on the page, and forces a change at next sign-in. Hand it to the real person over a trusted channel.',
    who: 'ADMIN only, typing the mailbox. Never a Workspace admin of any kind; do those in the Admin console.',
    undo: 'The old password cannot be restored. Reset again to issue another.'
  },
  'action.suspend': {
    section: 'actions', group: G_GOOGLE, title: 'Suspend account', href: '/accounts', runbook: 'takeover', changesGoogle: true,
    body: 'Locks the account completely: no sign-in, no mail access. The strongest and most disruptive option, for containing a takeover at night or during a review.',
    who: 'RESPONDER or ADMIN, typing the mailbox. A delegated Workspace admin: ADMIN only. Never a super admin.',
    undo: 'An ADMIN un-suspends from the same job page.'
  },
  'action.unsuspend': {
    section: 'actions', group: G_GOOGLE, title: 'Un-suspend account', href: '/accounts', runbook: 'export', changesGoogle: true,
    body: 'Restores a suspended account. If the attacker still knows the password they get straight back in, so reset it first.',
    who: 'ADMIN only, typing the mailbox. Never a Workspace admin; use the Admin console.',
    undo: 'Suspend it again.'
  },
  'action.remove-filter': {
    section: 'actions', group: G_GOOGLE, title: 'Remove filter', href: '/accounts', runbook: 'takeover', changesGoogle: true,
    body: 'Deletes one named mail filter from the mailbox. Use it on a filter that hides security mail or forwards outside.',
    who: 'RESPONDER or ADMIN, typing the mailbox and a reason. A delegated Workspace admin: ADMIN only. Never a super admin; handle that in the Google Admin console.',
    undo: 'The person or an admin re-creates the filter in Gmail settings. Note what it did first.'
  },
  'action.remove-forwardingaddress': {
    section: 'actions', group: G_GOOGLE, title: 'Remove forwarding address', href: '/accounts', runbook: 'takeover', changesGoogle: true,
    body: 'Deletes one registered forwarding address from the mailbox.',
    who: 'RESPONDER or ADMIN, typing the mailbox and a reason. A delegated Workspace admin: ADMIN only. Never a super admin; handle that in the Google Admin console.',
    undo: 'The person adds the address again in Gmail settings and confirms it.'
  },
  'action.remove-delegate': {
    section: 'actions', group: G_GOOGLE, title: 'Remove delegate', href: '/accounts', runbook: 'takeover', changesGoogle: true,
    body: 'Takes one delegate\'s access to the mailbox away.',
    who: 'RESPONDER or ADMIN, typing the mailbox and a reason. A delegated Workspace admin: ADMIN only. Never a super admin; handle that in the Google Admin console.',
    undo: 'The mailbox owner adds the delegate again in Gmail settings.'
  },
  'action.remove-forward_off': {
    section: 'actions', group: G_GOOGLE, title: 'Turn off forwarding', href: '/accounts', runbook: 'takeover', changesGoogle: true,
    body: 'Switches automatic forwarding off for the mailbox. Registered addresses stay; remove those separately.',
    who: 'RESPONDER or ADMIN, typing the mailbox and a reason. A delegated Workspace admin: ADMIN only. Never a super admin; handle that in the Google Admin console.',
    undo: 'The person turns forwarding back on in Gmail settings.'
  },
  'action.forward-remove-forward': {
    section: 'actions', group: G_GOOGLE, title: 'Remove auto-forward (Forwarding page)', href: '/forwarding', runbook: 'takeover', changesGoogle: true,
    body: 'Turns auto-forwarding off and, unless you untick the box, deletes the saved forwarding address too, so it cannot be switched back on in one click. Warden reads the mailbox before and after, and closes the item only when forwarding is off or points elsewhere. Otherwise it shows INCOMPLETE in red and the item stays.',
    who: 'RESPONDER or ADMIN, typing the mailbox and a reason. A delegated Workspace admin: ADMIN only. Never a super admin; handle that in the Google Admin console.',
    undo: 'The person turns forwarding back on in Gmail settings. A deleted forwarding address comes back only when the person adds it again and confirms it from that address.'
  },
  'action.forward-remove-forwardingaddress': {
    section: 'actions', group: G_GOOGLE, title: 'Remove forwarding address (Forwarding page)', href: '/forwarding', runbook: 'takeover', changesGoogle: true,
    body: 'Deletes the registered forwarding address. If auto-forwarding points at it, forwarding is turned off first; forwarding to a different address is left alone. Warden reads the mailbox back and closes the item only when the address is gone; otherwise it shows INCOMPLETE in red.',
    who: 'RESPONDER or ADMIN, typing the mailbox and a reason. A delegated Workspace admin: ADMIN only. Never a super admin; handle that in the Google Admin console.',
    undo: 'Only the person can restore it: they add the address again in Gmail settings and confirm it from that address.'
  },
  'action.forward-remove-delegate': {
    section: 'actions', group: G_GOOGLE, title: 'Remove delegate (Forwarding page)', href: '/forwarding', runbook: 'takeover', changesGoogle: true,
    body: 'Takes the delegate\'s access to the mailbox away. Warden reads the delegates back and closes the item only when the delegate is gone; otherwise it shows INCOMPLETE in red and the item stays.',
    who: 'RESPONDER or ADMIN, typing the mailbox and a reason. A delegated Workspace admin: ADMIN only. Never a super admin; handle that in the Google Admin console.',
    undo: 'An admin can add the delegate back with GAM, or the mailbox owner adds them again in Gmail settings.'
  },
  'action.auto-suspend': {
    section: 'actions', group: G_GOOGLE, title: 'Automatic suspension (data-export watch)', href: '/exports', runbook: 'export', changesGoogle: true,
    body: 'In suspend mode the scheduler can sign out and suspend a staff account after a large contacts export, or an export from an account that is already flagged. It reads the suspension back and queues an account check. Never an admin, a student or a Warden user.',
    who: 'Nobody presses it. It needs suspend mode (ADMIN, in Settings) and WARDEN_ALLOW_AUTOCONTAIN=1 set by root, within hourly and daily caps.',
    undo: 'An ADMIN un-suspends from the queued account check\'s job page after calling the person.'
  },
  'action.verify-email': {
    section: 'actions', group: G_GOOGLE, title: 'Sign-in verification email', href: '/verify', runbook: 'signin', changesGoogle: true,
    body: 'When staff verification is on, Warden emails the person about a risky sign-in and asks them to reply YES or NO. It then watches whether the email stays in the mailbox. It never suspends or resets anything.',
    who: 'Automatic, when an ADMIN turns it on in Settings, Verify.',
    undo: 'An email cannot be unsent. Turn verification off in Settings to stop new ones.'
  },
  'action.student-notice': {
    section: 'actions', group: G_GOOGLE, title: 'Send handbook notice', href: '/verify?tab=students', changesGoogle: true,
    body: 'Emails the student the handbook notice about VPN use. It only informs; discipline is the administrator\'s call.',
    who: 'RESPONDER or ADMIN. Needs email notifications on.',
    undo: 'An email cannot be unsent.'
  },

  // ─── actions that change Warden only ────────────────────────────────────────
  'action.run-scope': {
    section: 'actions', group: G_WARDEN, title: 'Run scope', href: '/scope', runbook: 'phish',
    body: 'Queues a read-only search of every mailbox in the chosen domain. Nothing is changed in Google.',
    who: 'Any role.',
    undo: 'Nothing to undo. A queued scope can be cancelled before it starts.'
  },
  'action.run-check': {
    section: 'actions', group: G_WARDEN, title: 'Run account check', href: '/accounts', runbook: 'takeover',
    body: 'Queues a read-only check of one mailbox. Nothing is changed in Google.',
    who: 'Any role.',
    undo: 'Nothing to undo.'
  },
  'action.investigate': {
    section: 'actions', group: G_WARDEN, title: 'Investigate / Investigate all', href: '/risk', runbook: 'signin',
    body: 'Investigate marks one flag Investigating, makes it yours on Needs a human and queues a read-only account check of the mailbox. Investigate all queues one check per account in the view (up to 50, riskiest first) and marks their New flags Investigating, but since 0.1.32 it does not make you their owner: they show as unowned (system:bulk-investigate) until someone takes one. Nothing changes in Google.',
    who: 'Any role.',
    undo: 'Move a flag back with its state buttons; Release on Needs a human gives back one you took. Flags an older Investigate all made yours: the Release button on Sign-in risk.'
  },
  'action.acknowledge-all': {
    section: 'actions', group: G_WARDEN, title: 'Acknowledge the flags shown as benign', href: '/risk', runbook: 'backlog',
    body: 'Marks Benign only the flags listed on this page (at most 200), each only if still in the state shown. Never a confirmed compromise, a flag someone else owns, or one whose auto-scan found something or could not check (now or ever), is held or retrying, or is clean on a basis that no longer holds; nor one on an account with a confirmed compromise or later activity (a later Google-suspicious sign-in, or a later open flag with a strong reason or a scan finding). The card counts the rows with a relay-MFA or Google-suspicious reason: read those first. Not on a region view. Recorded as a batch with every flag id.',
    who: 'RESPONDER or ADMIN.',
    undo: 'Reopen batch on the Benign tab (back to Investigating, owned by you). The audit log keeps every id and who did it.'
  },
  'action.dismiss-students': {
    section: 'actions', group: G_WARDEN, title: 'Clear the student flags shown', href: '/risk?who=students', runbook: 'backlog',
    body: 'On the Students view: marks Benign only the student flags listed on this page, each only if still in the state shown, with the same exclusions as Acknowledge: never a confirmed compromise, a flag someone else owns, or one whose auto-scan found something or could not check (now or ever), is held or retrying, or is clean on a basis that no longer holds, nor one on an account with a confirmed compromise or later activity. Never a staff flag, and not offered while a region filter is on. Read the relay-MFA and Google-suspicious ones first and set them to Investigating. Recorded as a batch with every id.',
    who: 'RESPONDER or ADMIN.',
    undo: 'Reopen batch on the Benign tab (back to Investigating, owned by you).'
  },
  'action.person-review': {
    section: 'actions', group: G_WARDEN, title: 'Review this person: close their open flags as Benign', href: '/risk?state=OPEN&group=account', runbook: 'backlog',
    body: 'Under each account in Group by account (New, Investigating or Open tab): its open flags\' receipts in one place (scan age first, how many carry relay-MFA or Google-suspicious reasons, later activity) and one close, with your note, of every open flag on the account. Offered only when the page shows all of them. Refused while a scan is retrying, with a confirmed compromise on the account, another person\'s flag, or a region filter. A flag with no usable scan from the last 30 days needs the tick "I checked this account myself". If anything changed, nothing closes. Nothing changes in Google.',
    who: 'RESPONDER or ADMIN.',
    undo: 'Reopen batch on the Benign tab (back to Investigating, owned by you). The flags are kept at least 180 days, and a later finding, grant, forward, verification alarm or mass-mail flag on the account reopens them by itself.'
  },
  'action.person-dismiss': {
    section: 'actions', group: G_WARDEN, title: 'Close selected as benign (person dismiss)', href: '/risk?state=OPEN', runbook: 'dismiss',
    body: 'For flags you have read and judged benign. Tick them (Select all on this page, or Select old and clean: 14+ days old, nothing earlier standing, clean or held, or found only for listed apps), then Review: how many, whose, what each still carries (tick: you read them), every refusal. Refused even for an ADMIN: a confirmed compromise ever, a key-watch alarm, a denied or hidden verification (or failed, alarm or review), another person\'s flag. At most 250, a note of at least 10 characters, never on a region view; a changed flag is skipped. Not held by the cool-off: recorded and emailed. Nothing changes in Google.',
    who: 'ADMIN only; only the person who previewed confirms, within 15 minutes.',
    undo: 'Reopen batch on the Benign tab (back to Investigating, owned by you), or one flag with its own buttons. The flags are kept at least 180 days, and a later finding, grant, forward, verification alarm or mass-mail flag on the account reopens them by itself.'
  },
  'action.bulk-close-preview': {
    section: 'actions', group: G_WARDEN, title: 'Close scanned flags: preview', href: '/risk', runbook: 'backlog',
    body: 'Checks every flag in the view against the bulk-close rule and opens a preview: the flags it would close, by account with their scan receipts, and how many are held for a person and why. A flag qualifies only if every reason is a new network, ASN or region, it is not Google-suspicious or on a VPN or hosting network, scores under 70 and the auto-close limit, is 7+ days old, scanned clean recently (basis none, service or prior, still true today), the account showed a second factor before, and nothing else is open on it. Region only narrows, like every filter of the view; the button names them. Closes nothing.',
    who: 'Any role may preview, when an ADMIN has turned on Settings, Sign-in risk, bulk close — and not for at least 24 hours after a key watch or network setting changes (its district network or district keys, the district network prefix, or the watch switched off; the greyed-out button says when it is available). An app added to the client-ID allow-list or made a service app holds only the flags whose scan saw it, for the same 24 hours (Settings, Sign-in risk can lengthen the wait). Only RESPONDER or ADMIN can confirm.',
    undo: 'Nothing to undo: a preview changes no flag and expires after 15 minutes.'
  },
  'action.bulk-close-confirm': {
    section: 'actions', group: G_WARDEN, title: 'Close N flags as Benign (bulk close)', href: '/risk', runbook: 'backlog',
    body: 'Closes the previewed flags as Benign with your reason on the batch, every flag and the audit log. Inside one transaction it re-reads each flag and its account and closes it only if it is still exactly as previewed; any that changed stay open and are counted. Over the per-batch limit it refuses, never trims, and it never touches a confirmed compromise. Nothing changes in Google. The server then picks a sample for a second look by someone else; the next batch waits for it.',
    who: 'RESPONDER or ADMIN, only the person who made the preview, within 15 minutes, with the count typed back — and not during the 24-hour wait (or the longer one Settings, Sign-in risk sets) after a key watch or network setting changes. A flag whose scan saw an app added to the client-ID allow-list or made a service app in that wait stays open.',
    undo: 'Reopen batch on the Benign tab (back to Investigating, owned by you). Bulk-closed flags are kept at least 180 days, and a later finding on the account reopens them by itself.'
  },
  'action.reopen-batch': {
    section: 'actions', group: G_WARDEN, title: 'Reopen batch', href: '/risk?state=BENIGN&bulk=1', runbook: 'backlog',
    body: 'Moves every flag of a batch that is still Benign back to Investigating, owned by you, with your reason in the audit log; never to New, so auto-close and the verification email do not pick them up again. Warden also reopens an account\'s batch-closed flags from the last 90 days by itself (no owner) when the auto-scan finds something or cannot check, a grant or external forward appears, an allow-listed public app is authorized (a listed row on OAuth grants), a verification says no, is hidden or alarms, or a mass-mail flag is raised, and emails the team. A reopened flag leaves its batch (its note says which).',
    who: 'RESPONDER for their own batches; ADMIN for any.',
    undo: 'Close the flags again, one by one or in a new batch.'
  },
  'action.bulk-spotcheck': {
    section: 'actions', group: G_WARDEN, title: 'Second look (bulk close)', href: '/risk?state=BENIGN&bulk=1', runbook: 'backlog',
    body: 'After a scanned-flag close (not Acknowledge or the students card, where a person saw each flag) the server draws a sample of the closed flags (5%, at least 2), not shown to the closer. Someone else opens each one, reads it as if it were not closed, reopens any that look wrong, and records what they found. Until then nobody can preview or confirm another bulk close. An ADMIN may record an audited waiver only when nobody but the closer holds RESPONDER or ADMIN.',
    who: 'A RESPONDER or ADMIN other than the person who closed the batch. The waiver: ADMIN only.',
    undo: 'Cannot be un-recorded; the note and who wrote it stay on the batch and in the audit log. Reopen any flag that looks wrong.'
  },
  'action.backlog-close-preview': {
    section: 'actions', group: G_WARDEN, title: 'Close the old backlog: preview (one-time, admin-accepted)', href: '/risk', runbook: 'backlog',
    body: 'Checks every open flag, whatever the view, and opens a preview: each flag it would close with its reasons, Google-suspicious yes/no, latest scan and apps against today\'s lists, and why every other flag stays open. It nominates only sign-ins 14+ days old with a complete scan: version 2 clean or held, or a version-3 record whose findings and apps all pass (service apps; public ones with the timing proof; 0.1.38: any app with a prior receipt); every app found allow-listed now; nothing added since, no later Google-suspicious sign-in, no confirmed compromise. The sign-in itself is not judged. Closes nothing.',
    who: 'ADMIN only — and not for at least 24 hours after a key watch or network setting changes (its district network or district keys, the district network prefix, or the watch switched off; the greyed-out button says when it is available). An app added to the client-ID allow-list or made a service app holds only the flags whose scan saw it, for the same 24 hours (Settings, Sign-in risk can lengthen the wait).',
    undo: 'Nothing to undo: a preview changes no flag and expires after 15 minutes.'
  },
  'action.backlog-close-confirm': {
    section: 'actions', group: G_WARDEN, title: 'Close N flags as Benign (backlog close, not individually reviewed)', href: '/risk', runbook: 'backlog',
    body: 'Closes the previewed flags as Benign in one batch, each marked "[backlog close <code>] one-time, admin-accepted — not individually reviewed" with your reason, which the batch and the audit log keep with every id. Inside one transaction it re-reads each flag and its account, checks every rule again and closes a flag only if it is still exactly as previewed; any that changed stay open and are counted. Never a confirmed compromise. You accept that a stolen session that only read mail leaves nothing a scan can see. Nothing changes in Google.',
    who: 'ADMIN only, the person who made the preview, within 15 minutes, with the count typed back and a reason of at least 20 characters — and not during the 24-hour wait (or the longer one Settings, Sign-in risk sets) after a key watch or network setting changes. A flag whose scan saw an app added to the client-ID allow-list or made a service app in that wait stays open.',
    undo: 'Reopen batch on the Benign tab (back to Investigating, owned by you). The flags are kept at least 180 days, and a later finding, grant, forward, verification alarm or mass-mail flag on the account reopens them by itself.'
  },
  'action.release-bulk-owned': {
    section: 'actions', group: G_WARDEN, title: 'Release flags held only because of Investigate all', href: '/risk', runbook: 'backlog',
    body: 'Before 0.1.32, Investigate all made whoever pressed it the owner of every flag it moved, so unscanned flags looked as if someone was working them. This gives back exactly those: still Investigating, still yours, unchanged since that click — never flags you took back with Reopen batch, which carry the same stamp. They show as unowned on Needs a human. Nothing is closed and nothing changes in Google. A released flag waits 24 hours before a bulk close may take it.',
    who: 'Shown only to the person who holds such flags.',
    undo: 'Take the ones you are really working on Needs a human.'
  },
  'action.recheck-all': {
    section: 'actions', group: G_WARDEN, title: 'Re-check all open FOUND/HELD flags', href: '/risk', runbook: 'recheck',
    body: 'Queues a fresh account scan of every open found or held flag not yet queued, and (0.1.38) every open clean flag on basis prior, on the accounts the auto-scan reaches (staff unless student scanning is on). The button only stamps a request: no state, owner or result changes. The auto-scan re-checks each 24+ hours after its sign-in with the current rules; an unread scan changes nothing (3 tries); earlier entries it can re-judge are superseded. With auto-close on, a New flag turned clean (none, service or prior) is then auto-closed.',
    who: 'ADMIN only.',
    undo: 'Benign tab: move an auto-closed flag back to Investigating; the flag_recheck and flag_autoclose_clean audit rows name every flag. A flag it re-judged keeps its earlier entries in its notes; a person can still mark it as they decide.'
  },
  'action.allowlist-app': {
    section: 'actions', group: G_WARDEN, title: 'Allow-list this app', href: '/grants', runbook: 'grants',
    body: 'Adds the app\'s client ID to Settings, OAuth grants, Allowed OAuth client IDs, as a public app. Its NEW grant flags clear (the banner says how many; never a key-watch alarm); its later authorizations are kept on the Listed apps tab, watched, never flagged or emailed. It closes no sign-in flag: it queues a fresh check of the open found or held flags that named this client ID, and of every held flag. A matching app name never does this. For at least 24 hours the bulk and backlog closes then hold the flags whose scan saw it (Settings, Sign-in risk can lengthen it). Add only apps you recognise.',
    who: 'ADMIN only.',
    undo: 'Remove the client ID from Settings, OAuth grants (from Service client IDs too, in the same save, if it is there).'
  },
  'action.client-class': {
    section: 'actions', group: G_WARDEN, title: 'Make service / Make public (client-ID allow-list)', href: '/grants', runbook: 'grants',
    body: 'Switches one allow-listed client ID between public and district app (service) (Settings, OAuth grants, Service client IDs). Refused for public vendor apps and apps Google reports as installed on a device. A service app never holds a sign-in flag (flags it held may turn clean and be auto-closed); the switch queues a fresh check of the open found or held flags that named it and of every held flag, and closes none. Audited and emailed. Making an app service holds the flags whose scan saw it from the bulk and backlog closes for at least 24 hours; making it public has no wait. It changes nothing in Google.',
    who: 'ADMIN only.',
    undo: 'Switch it back with the same button: to public at once; back to service starts another wait. Flags already clean on basis service are not re-checked, but auto-close, a verification, Acknowledge all and the scanned-flag close re-read today\'s class and skip them; reopen an auto-closed one from the Benign tab (audit flag_autoclose_clean).'
  },
  'action.trust-download': {
    section: 'actions', group: G_WARDEN, title: 'Download the certificate', href: '/trust', runbook: 'trust',
    body: 'Downloads the certificate this console serves, as a .crt file named after it, to install as trusted when it is self-signed. When a CA issued it, the file is for checking the fingerprint only: devices need that CA\'s root instead. Only certificates: a file that also holds a private key is refused and nothing is served. It is public (every connection already sends it), so it works before signing in. It changes nothing in Warden or Google.',
    who: 'Anyone who can reach the console, signed in or not.',
    undo: 'Nothing to undo. To stop trusting it, delete it from the store you installed it into.'
  },
  'action.cancel-job': {
    section: 'actions', group: G_WARDEN, title: 'Cancel this job', href: '/jobs',
    body: 'Withdraws a queued job before it starts. A running job cannot be cancelled: a sweep stopped part-way would leave an unknown number of messages trashed.',
    who: 'RESPONDER or ADMIN.',
    undo: 'Queue the job again.'
  },
  'action.verify-handled': {
    section: 'actions', group: G_WARDEN, title: 'Mark handled', href: '/verify', runbook: 'takeover',
    body: 'Records what you did about a verification that needs a person: a NO reply or a hidden email (which also clears the red banner on every page), a closing scan that found persistence, one nobody could confirm (REVIEW), or one whose email could not be sent. It takes it off the Needs a human page. It changes nothing in Google; contain the account first.',
    who: 'RESPONDER or ADMIN.',
    undo: 'The note stays in the audit log. Open a new incident if more is needed.'
  },
  'action.queue-take': {
    section: 'actions', group: G_WARDEN, title: 'Take it (Needs a human)', href: '/queue', runbook: 'openwork',
    body: 'Puts your name on an item on the Needs a human page so the team can see someone is on it. It changes nothing in Google and does not close the item: decide it on its own page. If a colleague took it first, nothing changes and the page says so. An item a job moved (system:flagscan, system:verify, system:bulk-investigate) counts as nobody\'s, and one that comes back (a forward re-added after removal, an admin finding that cleared and returned) starts with no owner. An ADMIN can take over an item a colleague holds.',
    who: 'Any role, for the kinds it can see (sign-in verification needs RESPONDER or ADMIN).',
    undo: 'Release puts it back with no owner. Both are in the audit log. Releasing a sign-in risk flag counts as an owner change: a bulk close waits 24 hours on it.'
  },
  'action.hunt-reviewed': {
    section: 'actions', group: G_WARDEN, title: 'Reviewed (indicator hunt hits)', href: '/queue?source=hunt', runbook: 'openwork',
    body: 'Marks the hits one indicator matched as looked at, which takes them off the Needs a human page, and they are never mailed to the team as new after that. Only the hits the page showed: one the hunt recorded after the page loaded stays. If the database write fails the page says so and nothing changed. It changes nothing in Google and deletes nothing; to remove the mail, scope a distinctive lure phrase and sweep from the scope.',
    who: 'Any role.',
    undo: 'Not from the console; the hits stay stored with who reviewed them and when, and the audit log has the row.'
  },
  'action.job-handled': {
    section: 'actions', group: G_WARDEN, title: 'Mark handled (a job)', href: '/jobs', runbook: 'openwork',
    body: 'Records what you did about a job that needs a person: a sweep or verify that did not finish, a verify that found copies still there, a failed account check, an exposure measurement with a count it could not read, or a dependency check with manual items not recorded. It takes the job off the Needs a human page. Only such a job can be marked: one still queued or running, or one that finished cleanly, is refused and the page says so. It changes nothing in Google; re-run the verify or the check first.',
    who: 'RESPONDER or ADMIN.',
    undo: 'Not from the console; the note stays on the job and in the audit log. Run the job again if more is needed.'
  },
  'action.grant-recorded-verdict': {
    section: 'actions', group: G_WARDEN, title: 'Investigating / Confirmed / Benign on a recorded grant', href: '/grants?view=recorded', runbook: 'grants',
    body: 'On the Recorded only tab: sets every recorded grant of that app to the state. Investigating or Confirmed moves them to the flags, where the mass-mail and data-export watches count them as an open grant flag; Benign keeps them recorded. It changes nothing in Google: to remove the app\'s access, use the account check\'s Revoke, or the Admin console.',
    who: 'RESPONDER or ADMIN.',
    undo: 'Move them on with the state buttons on the flags tabs; a moved grant does not go back to Recorded only. The audit log records the count and who did it.'
  },
  'action.forward-exposure': {
    section: 'actions', group: G_WARDEN, title: 'Measure exposure (Forwarding page)', href: '/forwarding', runbook: 'forward',
    body: 'Queues a read-only job that counts, in this mailbox, the mail received over the last N days (Settings, Forwarding watch; ending at the removal if Warden removed it) and how much mentions each sensitive term. Never cut short at "first seen", which is only when the watch noticed the forward. It changes nothing in Google and reads no message: GAM returns numbers. A few seconds per count, one count per term; the result shows on the row and the job page.',
    who: 'RESPONDER or ADMIN, on an outside forward or forwarding address in your own domains. Not for a delegate, which can open the whole mailbox. Audited.',
    undo: 'Nothing to undo: it only reads counts. A queued measurement can be cancelled on its job page before it starts.'
  },
  'action.admin-dependency-check': {
    section: 'actions', group: G_WARDEN, title: 'Check dependencies', href: '/admins', runbook: 'decommission',
    body: 'Queues a read-only dependency check of one role holder: what still uses the account, with the evidence, before you suspend it. Nothing is changed in Google, and Warden never suspends the account itself. A check already queued or running for the same account is opened instead of a second one.',
    who: 'Any role. Only for a user account in the latest admin-rights inventory.',
    undo: 'Nothing to undo. A queued check can be cancelled before it starts.'
  },
  'action.admin-dependency-manual': {
    section: 'actions', group: G_WARDEN, title: 'Record a manual dependency check', href: '/admins', runbook: 'decommission',
    body: 'Records what you found for one item no API can answer: checked and not used there, or used there. It changes nothing in Google; the verdict is worked out again from it, and CLEAR needs every item recorded as not used there. Who recorded it and when is shown and audited.',
    who: 'RESPONDER or ADMIN.',
    undo: 'Press Undo on the item to set it back to not checked. The audit log keeps every change, with who and when.'
  },
  'action.adminlog-reviewed': {
    section: 'actions', group: G_WARDEN, title: 'Mark reviewed (admin activity)', href: '/admin-activity', runbook: 'adminlog',
    body: 'Records that someone checked an Admin console change and knows who made it. It changes nothing in Google and stops an email that has not gone yet. Undo a real intrusion in the Admin console first.',
    who: 'RESPONDER or ADMIN.',
    undo: 'Cannot be un-marked; the audit log records who reviewed it and when.'
  },
  'action.adminlog-gap-ack': {
    section: 'actions', group: G_WARDEN, title: 'Acknowledge an unread stretch (admin activity)', href: '/admin-activity', runbook: 'adminlog',
    body: 'After an outage longer than the catch-up limit, the watch skips the oldest part of the Admin console log and lists it here in red. Read each stretch on the host with the dry-run shown beside it (it prints what was kept, and emails nobody), then acknowledge. Acknowledging only clears the red box; it does not read the log and changes nothing in Google.',
    who: 'ADMIN only.',
    undo: 'Cannot be undone; the audit log keeps the stretches and who acknowledged them, and the dry-run still reads them while Google keeps them (180 days).'
  }
} as const satisfies Record<string, HelpEntry>;

export type HelpId = keyof typeof HELP;

const TABLE: Readonly<Record<string, HelpEntry>> = HELP;

/** The entry for an id, or null. Never throws, so a page cannot fail on missing help. */
export function helpEntry(id: string | null | undefined): HelpEntry | null {
  if (!id) return null;
  return Object.prototype.hasOwnProperty.call(TABLE, id) ? TABLE[id] : null;
}

/** `id` when the registry has it, else null — for ids built from data (a state, a kind). */
export function helpId(id: string | null | undefined): HelpId | null {
  return helpEntry(id) ? (id as HelpId) : null;
}

/** The registry id for a nav page, from its href ("/risk" → "page.risk"). */
export function pageHelpId(href: string): string {
  return `page.${href.replace(/^\//, '').split(/[/?#]/)[0]}`;
}

/** The guide's id for a settings field ("flagScan.autoCloseMaxScore" → "setting.flagScan.autoCloseMaxScore"). */
export function settingHelpId(key: string): string {
  return `setting.${key}`;
}

/** Every entry whose id starts with `prefix` and whose wording matches `text`, in registry order. */
export function matchingHelpIds(text: string, prefix: string): HelpId[] {
  const t = String(text ?? '').trim();
  if (!t) return [];
  return (Object.keys(TABLE) as HelpId[]).filter((id) => {
    if (!id.startsWith(prefix)) return false;
    const m = TABLE[id].match;
    return !!m && m.test(t);
  });
}

/** The help for one free-text reason line (a sign-in risk or grant reason), or null. */
export function reasonHelpId(reason: string, prefix = 'reason.'): HelpId | null {
  return matchingHelpIds(reason, prefix)[0] ?? null;
}
