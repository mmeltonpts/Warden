# Warden

A phishing incident-response console for school districts on Google Workspace.

Warden was built during a real multi-week phishing incident at a K-12 district. It turns the
GAM commands an IT team runs by hand during an incident into a console that a small team can
use under pressure, with the guard rails that incident showed were needed.

- **Reports.** Collects everything staff report to your phish-report mailbox and Gmail's own
  "Report phishing" button (via Google Alert Center). Extracts payload links, unwraps
  redirect wrappers and groups reports by campaign.
- **Scope, sweep, verify.** *Scope* finds a campaign across every mailbox (read-only).
  *Sweep* moves it to Trash and labels it "⚠ PHISHING — DO NOT OPEN". *Verify* then checks
  that nothing survived. Sweeps refuse unsafe queries, such as sender-only searches, and
  never touch your own warnings or responders' copies.
- **Sign-in risk.** Scores each sign-in against that person's own learned normal. It knows
  that a consumer VPN, a passkey, or a sign-in from inside your buildings is not an intrusion.
  It flags sign-ins from outside your home countries. Optionally it auto-scans each flagged
  account, read-only, for forwarding, delegates, OAuth grants that can read or change mail or reach
  admin APIs, and mail filters that hide security mail or forward outside the district, and can close a flag only when that scan is
  clean, no public mail app can read the mailbox, and every reason on it is low-severity (a new network
  or a consumer VPN, say). The auto-scan also works through the backlog of open flags nobody ever
  scanned, and reads what changed on the account since the sign-in (2-Step, recovery and password
  changes, apps authorized). Older flags that are *only* a new network, ASN or region, whose account
  scanned clean and has nothing else open, can be closed in one previewed, recorded batch that a
  responder confirms, a second person spot-checks and one click reopens — off by default, and never
  chosen by location. For the old backlog an ADMIN can, once, accept the risk on the record: a previewed,
  undoable batch of sign-ins at least 14 days old whose latest account scan is clean or held only by approved
  apps, with no app or forward added to the account since, no later suspicious sign-in and no confirmed
  compromise on it, each marked *not individually reviewed*. Every scan writes a structured, uncut record of what it read, and
  found and held flags are re-checked — after an allow-list or class change, or once with *Re-check all* — and judged per flag:
  a district service app never holds a flag, and since 0.1.38 an app is not a finding for a flag when Google's token log shows it
  was authorized before the sign-in, or re-authorized after it only from a known network for the user (the district network, or one
  they signed in from before — never the flagged sign-in's own network): the flag is clean, *basis prior*, with that receipt, and
  closes like any clean flag. An account-security change that IT made (the admin log shows the reset) or the user made from a known
  network is a receipt too, not a finding, and a complete newer scan re-judges the findings older scans wrote — so a flag a later scan
  can account for no longer stays found forever. What is left a person decides, account by account: a review card shows one person's
  open flags with their receipts (scan age first) and closes them in one recorded, undoable step with a note. Since 0.1.38 an ADMIN
  can also tick many flags they have read, across accounts (*Select old and clean* to start), and close them as benign in one step:
  a confirm view lists every selected flag that still carries something, an account with a confirmed compromise, a key-watch alarm
  or a denied, hidden, failed or alarming verification and another person's flag are refused, at most 250 at a time with a note — recorded, emailed to the team
  and undone with one click.
- **Forwarding & delegate watch.** Reads every mailbox's auto-forwarding, forwarding addresses and
  delegates on a schedule; one that sends mail or access outside the district is emailed, sorted by
  where it goes: personal email (high), a partner agency you list (medium), or any other outside
  address (critical). A responder can remove one from the Forwarding page: Warden reads the mailbox
  before and after, and closes the item only when a read-back shows it gone. One that is put back is
  emailed again. **Measure exposure** counts, read-only, how much mail a forward could have sent out
  (and how much mentions terms such as IEP) — an upper bound, never a guess presented as zero.
- **OAuth grant watch.** Reads the Admin token log every hour for apps people authorise and says,
  in plain words, what each can do: read every email, send and change mail, read every Drive file,
  read contacts or the directory, or reach admin and cloud APIs. Mail and admin grants to apps not
  on your client-ID allow-list are flagged and emailed; Drive and contacts grants are recorded until
  you have measured them (`scripts/scan-oauth-grants.ts --dry-run`). A matching app *name* never
  clears a grant. Every allow-listed app is *public* (anyone can add an account to it — iPhone Mail,
  Outlook) or a *district service app* IT installed for the domain; a public app's new authorizations
  are still kept and watched (never flagged or emailed), because an intruder adds a stolen account to
  the same app. Public vendor clients and apps installed on devices can never be marked service, both
  lists are watched settings, and adding an app holds, for a day, the bulk close of the sign-in flags whose scan saw it. Allow-listing an app or
  changing its class queues a fresh check of the sign-in flags that named it; it never closes one. A
  district service app's uses are kept as a read-only trace (*District apps*: last use, mailboxes, networks).
- **Key watch.** Warden's own GAM key — and any other key the district runs, such as an admin
  workstation's GAM — has domain-wide delegation: a stolen copy reads every mailbox with no sign-in. On by
  default, every 15 minutes, Warden reads Google's token log for each of these keys and checks every
  authorization's address against the district's network (matched as address ranges, IPv6 included): a use
  from anywhere else, or with no address, is an ALARM — a flag on that mailbox, emailed at once, that holds
  every bulk close and that allow-listing never clears. Once a day it lists the keys of Warden's service account
  and alarms on a new one it is not using (one already there at the first inventory is a Host posture warning);
  it notices when its key file changes, or is not the key GAM uses. It learns its own key ids from the key file
  (never the private key). Keys you name can be set to email on every use. The flag auto-scan and the admin
  activity watch make the same check. Measure first: `scripts/scan-keys.ts --dry-run` prints where each key was
  used in the last day and writes nothing. Read-only: Warden never changes a key or a delegation.
- **GAM run ledger.** Every GAM command Warden runs goes through one launcher that records it *before* GAM starts —
  when, from which job, page, scheduled job or by-hand script, who was behind it, whose mail it acts on — and how it
  ended; a run that cannot be recorded is not started. GAM gets a minimal environment (never the database URL or the
  master key) and a kill timer. The key watch then matches every use of Warden's own key **from inside** the district
  network to a recorded run, so a copy of the key on another district machine, or GAM typed by hand on the box, shows
  as a use no run explains — counted first (*measure*), an ALARM once you switch it on. The ADMIN page **GAM runs**
  (`/gam-runs`) lists every run with its arguments; by hand on the box, run GAM with `npm run gam -- <arguments>`.
- **Hunt.** Searches for indicators you learn about later (senders, lure text, payload hosts)
  across mail you already received. This is read-only.
- **Verify sign-ins.** After a risky VPN or foreign staff sign-in, optionally email the person to ask whether it was them. A reply of NO — or the email being deleted or filtered within minutes, the fingerprint of an attacker hiding warnings — raises an alarm. The verification never suspends anyone; it puts a human in the loop.
- **Data-export watch.** Reads the contacts and Google Takeout audit logs. A taken-over staff
  account exports its contact list to phish everyone the victim knows, and Google's own
  "Contacts exported" rule can only alert. Alert mode records and emails every export (Data
  exports page). Suspend mode can also sign out and suspend a staff account, with GAM, when a
  large export (contacts summed over a window) or an export by an account already flagged
  happens. It never acts on Workspace admins, students, Warden users or stale events, and only
  acts when root on the host turns it on, within hourly and daily caps. Off by default. See
  [Automatic suspension](#automatic-suspension-data-export-watch).
- **Admin-rights audit.** A daily, read-only inventory of who holds which Workspace admin role —
  directly, through a group, as a service account or as an unknown id — with each admin's 2-Step,
  suspension and last sign-in (Admin rights page). Every change to who holds admin rights is
  emailed, because granting yourself a role is how an attacker keeps access after a password
  reset; risky standing conditions (too many super admins, an admin without 2-Step, a dormant
  admin — and a dormant admin an app is quietly using, from the token log) are emailed once. It
  never changes a role. Off by default. Before you suspend an admin or service account, **Check
  dependencies** on its row reads up to 180 days of its token log, Admin console actions and
  sign-ins, its current OAuth grants and the groups it owns, checks Warden's own settings, and
  lists the places no API can show (SAML, alert recipients, on-prem sync, a vendor's API user, SMTP
  relay) for you to record. It says CLEAR, DEPENDENCIES (with the evidence) or UNKNOWN — "no
  activity in N days", never "unused" — and changes nothing in Google.
- **Admin activity watch.** Reads the Google Admin console audit log every 10 minutes, so the moves
  that hand over the tenant — a new admin, a domain-wide delegation client that can read mail, a
  single sign-on change, a mail route to an outside host or a mailbox's routing destination, 2-Step
  policy weakened, a trusted app, a break-glass account signing in or used by an app — are emailed
  within minutes instead of a day later (Admin activity page). Password, 2-Step, suspend and
  org-unit changes count only on admin accounts; a burst of user suspends or deletes by one account
  counts on anyone; routine activity is counted, not kept; one email per admin per ten minutes. A
  stretch of the log missed after a long outage stays in red until an ADMIN acknowledges it.
  Read-only. Off by default; measure with `--dry-run` first.
- **Google's own alerts.** Pulls Google Workspace Alert Center every few minutes (leaked
  passwords, suspicious sign-ins, user-reported phishing). Google's tenant-admin alerts — a user
  granted admin privilege, a super admin password reset, an SSO profile change, a domain-wide
  export — are always emailed, whatever severity Google gives them, and are listed on the Admin
  rights page. An Alert Center read that fails shows as a failed scan, never as "0 new alerts".
- **Warden watches itself.** A watchdog in the console emails the team once when the scheduler
  stops, a pass hangs, or a job is stuck, overdue or failing run after run — and once when it clears
  — and the same shows as a banner and on the Jobs page's Scheduler health card. An optional outside
  heartbeat (a healthchecks.io-style URL the scheduler fetches between jobs and after every pass, with
  `/fail` while a job is failing or stuck or the console itself has stopped) tells a service outside
  your Google tenant when Warden goes quiet, and an optional webhook gets the critical problems. A job
  that did not run never looks like an all-clear.
- **Host posture.** An ADMIN page (`/posture`) checks, read-only, how the host itself is set up: the
  console on plain HTTP, an nginx allow list wider than your private networks, a certificate near
  expiry, a GAM key or `.env` readable beyond the `warden` user, a database account that can rewrite
  its own audit log, a secret stored unencrypted, a host gate set where the app can write it, and a
  deploy key that can still make itself root, and what the key watch last recorded about Warden's own GAM key
  (an open alarm, an extra or old key, no district network) — each OK, WARN, CRITICAL or *could not check* (never
  green when it could not look), with the fix command for your install.
- **Trust the console's certificate.** A page every role can open (`/trust`) shows the certificate
  the console serves — its names, expiry and SHA-256 fingerprint — with a download and step-by-step
  directions for installing it as trusted on Windows (one PC, or many by Group Policy), macOS,
  Chromebooks managed in Google Admin and Firefox, so a self-signed certificate stops making browsers
  warn and a warning means something again. The sign-in page links a short version, because people
  meet the warning before they can sign in. Only the certificate is ever served: a file that also
  holds a private key is refused. It warns when the certificate is also a certificate authority (the
  installer's is), which a device that trusts it would accept for any website, so it goes only on
  the devices of people who use Warden.
- **Needs a human.** One page (`/queue`) lists everything a detector has handed to a person and
  nobody has closed — risk flags, OAuth grants, external forwards, admin activity and findings, data
  exports, verifications, incomplete sweeps and jobs, dependency checks, unread admin-log stretches,
  indicator hits — grouped by person (or one flat list), overdue first, with how long each has waited
  and who has taken it (*Take it*). A **Where** column shows where each sign-in came from — the exit
  network's region, ASN and owner, labelled as such and never treated as evidence — and region chips
  (with optional *home* regions, a label only) narrow the list without hiding the work they cannot
  locate. Each
  kind has a time limit in Settings; past it the page's navigation badge turns amber, past twice it
  red. An optional daily email lists everything overdue. Every detector's team email is now retried
  until it goes, and a job whose email did not go shows as failed — an SMTP outage delays an alert,
  it no longer loses it.
- **Student VPN notices.** Queue student VPN sign-ins for the right building administrator to review, then send a handbook notice or dismiss. Never auto-sent.
- **Quarantine.** Tracks messages held by your Gmail content-compliance rules. Visible to
  admins only. The email about new holds names each rule and its count, never what the held mail said.
- **Help built in.** A searchable **Help** page and a small "?" beside every page heading,
  finding, triage state, account action and setting say what each one means, what "clear" looks
  like, and — for a button that changes Google — who may press it and how to undo it.
- **Optional integrations:**
  - **CrowdStrike Falcon:** endpoint detections, who was signed in when an alert fired, and
    an inventory of remote-access tools.
  - **KnowBe4:** phish-prone context and real-event push-back.
  - **Public threat feeds:** URLhaus, ThreatFox and OpenPhish.
  - **Claude triage & assistant:** uses the Claude Code CLI with your Claude subscription (no API
    key stored). Triages reported mail, and an advisory **Assistant** page can draft a cleanup
    sweep that still runs through the gated Scope → confirm flow. Always advisory; a human acts.

Everything an operator might want to change is a setting in the console. Secrets are
encrypted in the database. Mail deletion is switched off until someone with root on the host
turns it on.

---

## Requirements

Warden runs as **one console per district** on a **dedicated host** that only your intranet
can reach. Setup creates a GAM service-account key on that host. The key can read and trash
mail in **every mailbox in your domain**, so it must never live anywhere else.

### Host

| | VM or LXC (`deploy/install.sh`) | Docker (`docker compose`) |
|---|---|---|
| OS | **Ubuntu 24.04 LTS** (tested). Ubuntu 26.04 and other Ubuntu or Debian releases install with a warning; any other distribution is refused. Needs root, apt and systemd. | Any Linux host with Docker Engine and the compose plugin. `docker/init.sh` also needs `openssl` on the host. |
| CPU | x86_64 or arm64. GAM setup refuses anything else. | The published image (`ghcr.io/mmeltonpts/warden`) is linux/amd64 only. On arm64, build the image from the Dockerfile yourself; it fetches the arm64 GAM. |
| Proxmox VE | `deploy/proxmox-install.sh` creates an unprivileged Ubuntu 24.04 LXC with nesting on and runs the installer inside it, without ufw. Defaults: 4 cores, 8 GB RAM, 512 MB swap, 60 GB disk. | — |

### Size

| | Minimum | Recommended | Reference install (measured) |
|---|---|---|---|
| vCPU | 2 | 4 | 8 provisioned. Google's API is the limit on scan speed, not the CPU. |
| RAM | 4 GB | 8 GB | 64 GB provisioned, about 1.3 GB in use (the console about 320 MB). Swap unused. |
| Disk | 30 GB | 60 GB | 19 GB used on the whole OS disk. |

The reference install serves one district with about 1,360 staff and 6,300 student mailboxes.

- **Builds.** On a VM, every install and upgrade runs `npm run build`, which needs about 2 GB
  of RAM on its own. On a 4 GB host, upgrade outside an incident. The Docker image comes
  prebuilt.
- **App on disk.** `node_modules` (about 660 MB) and the built console in `.next` (about 80 MB since Next 16, half of
  it Turbopack's build cache; 454 MB before) take about 750 MB together.
- **Database growth.** The reference database is 211 MB after about 2.5 months; sign-in
  history is 148 MB of that. Retention is off by default, so everything is kept — except the
  district-app traces (0.1.36): one row per app, mailbox and day for Warden's own key (every staff
  mailbox, every day) and for district service apps — measured at about 6,000 rows a day on ~1,400 staff
  mailboxes with one mail add-on, so roughly 750,000 rows (a few hundred MB with their indexes) per 1,000
  staff mailboxes over the default 180 days; fewer with fewer service apps.
  They are deleted after **Settings → Data retention → Delete district-app traces older than** (180 days by
  default, never fewer than 30; 0 keeps them forever). To cap the rest, set a sign-in history period under
  **Settings → Data retention**, no shorter than the baseline learning window (45 days by default).
  Key-watch alarm rows (one per mailbox per run while a district network is wrong) are never pruned.
  The GAM run ledger (0.1.37) adds two small rows per GAM run — typically a few thousand runs a day, a few hundred
  bytes each (a sweep's mailbox list makes its row larger) — kept for **Settings → Data retention → Delete GAM run
  ledger rows older than** (90 days by default, 14 to 400).
- **Job logs.** GAM output in `/var/lib/warden/joblogs` is kept. Warden does not prune it.
- For more than about 20,000 mailboxes, start at 4 vCPU and 16 GB.

### Software

| Component | Version | How it is installed | Reference install |
|---|---|---|---|
| Node.js | 22 | The installer adds NodeSource 22 if Node is missing or older. The image uses `node:22-bookworm-slim`. | 22.23 |
| PostgreSQL | 16 | VM: the distro's `postgresql` package (16 on Ubuntu 24.04), not pinned. Docker: `postgres:16-alpine`. | 16.15 |
| GAM7 | 7.48.14 (pinned) | Downloaded from the GAM-team GitHub release (glibc 2.35 build) to `/opt/gam7`. Set `GAM_VERSION` to change the version, and `GAM_SHA256_x86_64` or `GAM_SHA256_arm64` to check the download. The GAM path setting must name a program called `gam` under `/opt`, `/usr/bin`, `/usr/local/bin` or `/usr/local/lib`. | 7.48.11, installed before the pin. Re-running `gam-setup.sh` offers the update (default No). |
| Reverse proxy | nginx / Caddy 2 | VM: nginx from apt. Docker: `caddy:2-alpine`. | nginx 1.24 |
| Claude Code CLI | optional, not pinned | `npm install -g @anthropic-ai/claude-code`. The installer asks first (default No); the Docker image includes it. Warden runs it with fixed flags, last checked against Claude Code 2.1.283. | installed |
| OpenAI Codex CLI | optional | Not installed by Warden and not in the Docker image. It must be `codex` on the service's PATH or in an allowed install directory. | — |

### Google Workspace

GAM setup (`deploy/gam-setup.sh`) creates the project and enables the APIs for you, but it
cannot override an organisation policy, so check these first:

- **A super admin account**, signed in from a browser on any computer during GAM setup. A super
  admin also sets up the SMTP relay rule.
- **Permission to create a Google Cloud project.** `gam create project` creates the project
  and the service account, and enables the APIs Warden uses: Admin SDK (Directory and
  Reports), Alert Center and Gmail. If your organisation blocks project creation, have a GCP
  org admin allow it or pre-create a project and point GAM at it.
- **Admin authorisation** (`gam oauth create`). Accept GAM's default scopes, and check that
  **Alert Center**, **Directory (users)** and **Reports** are selected. Warden uses them for
  the sign-in, token and Gmail-log reports, Alert Center alerts, user lookups, and account
  actions (sign out, revoke app passwords and OAuth tokens, password reset, suspend).
- **Domain-wide delegation must be permitted.** Warden has no scope list of its own: setup
  runs `gam user <mailbox> check serviceaccount` and passes only when nothing reports FAIL.
  When a scope is missing, GAM prints a link that pre-fills the client ID and GAM's full
  default service-account scope set, which is broader than what Warden uses. Warden uses
  delegation only for Gmail: searching and reading messages, moving them to Trash and
  labelling them, and reading filters, forwarding and delegates (and removing them when a
  responder acts on an account).
- **API controls.** If your tenant restricts third-party API access (Security → API
  controls), trust the service account's client ID for the scopes the delegation step lists.
- **Mailboxes.** A phish-report mailbox or group, for example `phishing@your-district.org`.
  Verify sign-ins, if you turn it on, also needs a mailbox for replies. GAM reads both, so no
  mailbox password is needed.
- **SMTP relay**, for email notifications. In the Admin console, go to Apps → Google Workspace
  → Gmail → Routing → **SMTP relay service** and set *Only addresses in my domains*, *Only
  accept mail from the specified IP addresses* (this host's public egress IP) and *Require TLS
  encryption*.
- **Edition.** Warden does not check your Workspace edition, and the setup test covers only
  GAM, admin access and delegation. Alerts (`gam print alerts`) and Quarantine (`gam report
  gmail`) depend on Google returning that data for your tenant, so check both pages after the
  first scheduled run.
- **The key watch** (0.1.36, on by default) reads the token log for Warden's own GAM keys with the
  Reports access above, and once a day lists the service account's own keys (`gam show sakeys`, run as
  that account). Try `gam show sakeys` once as the warden user after setup: if your project does not
  allow it, Host posture shows *Warden's own GAM key* as could-not-check (and after 48 hours the key watch
  fails, so the watchdog emails). It also needs the district's public egress prefix (*Settings → Key watch*,
  or *Sign-in risk → District egress IP prefix*) to tell the district's own uses of a key from a copy used
  elsewhere: with neither set, the key watch shows as failing. On a cloud or Docker host, or a box with IPv6,
  the address Google sees for Warden is often not the district's sign-in prefix — list it under Key watch.

### Network

The host must be reachable from your intranet only. It needs **no inbound access from the
internet** and must not have any.

**Inbound**

| Port | Install | Notes |
|---|---|---|
| 8443/tcp (the installer asks) | VM | nginx, on IPv4 and IPv6. Only the allowed networks get through. The default is `10.0.0.0/8 172.16.0.0/12 192.168.0.0/16`; narrow it to your staff and IT VLANs. |
| `WARDEN_PORT` (default 8443) | Docker | Caddy. The only published port, with the same allow list. |
| 22/tcp | VM | SSH from the networks you list, when the installer configures ufw. |
| 3006/tcp | both | The console process. **Never expose it.** On a VM it binds to 127.0.0.1 and ufw denies it. On Docker it is on the compose network only and not published. |
| 5432/tcp | both | PostgreSQL. Local or compose network only. |

**Outbound.** The installer's ufw rules allow all outgoing traffic. If you filter outbound
traffic, allow:

| Destination | Port | When |
|---|---|---|
| Ubuntu apt mirrors, `deb.nodesource.com`, `registry.npmjs.org`, `binaries.prisma.sh`, `github.com` (`git clone`, and the GAM download, which redirects to GitHub's download host) | 80/443 | VM install and upgrade. Docker needs `github.com` for the checkout and pulls images from `ghcr.io` and Docker Hub. The Proxmox one-liner fetches from `raw.githubusercontent.com` on the PVE host. |
| `*.googleapis.com`, `accounts.google.com` | 443 | Always (GAM). |
| `rdap.org`, `rdap.arin.net`, `rdap.db.ripe.net`, and whichever regional registry `rdap.org` redirects to | 443 | **Always.** The sign-in risk scan looks up who owns each new network, and so do sign-in verification and student notices when they are on. *Settings → Alerts → Look up who owns each sign-in IP* turns off only the lookups for Alert Center alerts. If RDAP is blocked, scoring falls back to a list of network numbers (ASNs), which cannot tell a consumer VPN from an attacker's proxy. |
| `smtp-relay.gmail.com` | 587 (STARTTLS) | When *Settings → Notifications → Email notifications* is on (off by default). |
| Optional integrations | 443 | See below. Each is off until you turn it on. |
| The host in *Settings → Health → Outside heartbeat URL* and *Webhook for critical watchdog alerts* (for example `hc-ping.com`) | 443 | Only when one is set (both blank by default). The scheduler fetches the heartbeat (GET) between jobs, at most once a minute, and at the end of every pass; the console posts the webhook when the scheduler stops, hangs or a job is stuck. Neither follows a redirect. |

### Optional integrations

| Integration | Turn on in Settings | Outbound hosts | Credential and permissions |
|---|---|---|---|
| Update check | Updates → *Check GitHub for new Warden releases* | `api.github.com` | None. The check is unauthenticated. |
| Threat feeds | Threat feeds → *Pull public threat feeds*, then each feed | `urlhaus-api.abuse.ch`, `threatfox-api.abuse.ch`, `openphish.com` | URLhaus and ThreatFox need a free abuse.ch Auth-Key from auth.abuse.ch, sent as a header. OpenPhish needs none. |
| CrowdStrike Falcon | CrowdStrike → *Pull Falcon detections* | Your Falcon cloud's API host only: `api.crowdstrike.com`, `api.us-2.crowdstrike.com`, `api.eu-1.crowdstrike.com`, `api.laggar.gcw.crowdstrike.com` or `api.us-gov-2.crowdstrike.mil` | An API client with **Alerts: Read** and **Hosts: Read**. **Assets: Read** (Falcon Discover) is optional and adds the remote-access tool inventory. **Never grant Real Time Response.** A key works only against its own cloud. |
| KnowBe4 | KnowBe4 → *KnowBe4 integration*, and optionally *Push user events to KnowBe4* | `<region>.api.knowbe4.com` (us, eu, ca, uk or de) and `api.events.knowbe4.com` | A Reporting API token, used read-only. Pushing events also needs a User Events API key, and the four `Warden: …` event types must exist in KSAT (the wizard's test lists any that are missing). |
| AI triage and Assistant | Claude → *AI triage & assistant enabled*, then the *AI engine* | The CLI's own vendor: Anthropic for `claude`, OpenAI for `codex` | Nothing is stored in Settings. **Claude:** sign in once with `sudo -u warden -H claude`, then `/login` (Docker: `docker compose run --rm warden claude`). **Codex:** `sudo -u warden -H codex login`, or set `OPENAI_API_KEY` in the service environment. |
| Outside heartbeat and webhook | Health → *Outside heartbeat URL*, *Webhook for critical watchdog alerts* | The host of each URL you paste (for example `hc-ping.com` for healthchecks.io) | None beyond the URL, which is the secret: https only, no user name or password in it, encrypted at rest and shown masked to its host. See the runbook, *Warden went quiet*. |

---

## Install

On the new VM:

```bash
sudo apt-get install -y git
git clone https://github.com/mmeltonpts/Warden.git
cd Warden
sudo ./deploy/install.sh
```

The installer asks a few questions about the **host**. Press Enter to accept the default for
each one.

| Question | Default | Notes |
|---|---|---|
| Console port | `8443` | Any free port except 3006. |
| Networks allowed to reach the console | `10.0.0.0/8 172.16.0.0/12 192.168.0.0/16` | Narrow this to your staff and IT VLANs. Never include your public range. |
| Networks allowed to SSH | Same as above | Only used if you let it configure the firewall. |
| Host name | This host's FQDN | Used for the TLS certificate. |
| HTTPS | Self-signed | Or point it at a certificate from your internal CA. |
| Configure the firewall (ufw)? | Yes | Resets ufw to allow only the networks above. |
| Install the Claude CLI? | No | Only for the optional AI triage. |

It then installs PostgreSQL, Node 22, the console, systemd services, nginx and the firewall.
After that it offers to set up GAM (about 10 minutes):

1. Installs GAM7 to `/opt/gam7`.
2. Creates a Google Cloud project and service account. GAM prints a link: open it on any
   computer, sign in as your super admin, and paste back what Google shows.
3. Authorises admin access (directory, reports, Alert Center).
4. Gives you a link that pre-fills the Admin console with exactly the domain-wide delegation
   scopes to authorise. Click **Authorise**, and the script re-tests until it works.

You can re-run that part on its own at any time with `sudo /opt/warden/deploy/gam-setup.sh`.

At the end, the installer prints the console address and a **one-time setup code**:

```
  Open the console:   https://warden.your-district.org:8443

  ┌──────────────────────────────────────────────┐
  │  One-time setup code:   aB3dE6gH9jK2         │
  └──────────────────────────────────────────────┘
```

### Or: install with Docker

If you would rather run containers, the same console ships as an image,
`ghcr.io/mmeltonpts/warden`. You need Docker with the compose plugin on a Linux host that is
reachable from your intranet only.

```bash
git clone https://github.com/mmeltonpts/Warden.git
cd Warden
./docker/init.sh                 # host name, IP, port, allowed networks, HTTPS; generates secrets
docker compose up -d
docker compose logs warden       # shows the one-time setup code
docker compose run --rm warden gam-setup    # guided GAM authorisation, same steps as above
```

This starts four containers:

| Container | What it does |
|---|---|
| `db` | PostgreSQL. |
| `warden` | The console. |
| `scheduler` | The background jobs. |
| `caddy` | HTTPS and the network allow list. Only its port is published. |

GAM's credentials, the Claude login and job logs live in the `warden-data` volume. They
survive upgrades and never leave that volume.

The setup wizard is the same. Two things differ from a VM install:
- **Enabling sweeps:** set `WARDEN_ALLOW_DESTRUCTIVE=1` in the `.env` next to
  `docker-compose.yml`, then run `docker compose up -d`. That file is on the Docker host,
  where nothing inside the container can write to it. The [sweep limits](#sweep-limits) go in
  the same file.
- **Upgrading:** run `git pull && docker compose pull && docker compose up -d`. The
  `git pull` matters: `docker-compose.yml` and `docker/Caddyfile` come from your checkout,
  not from the image. To stay on one release, set `WARDEN_TAG` in `.env` (for example
  `0.1.0`), and change it to upgrade.

Host-side helpers run through `docker compose run --rm warden <command>`, never `docker
compose exec`: `exec` skips the image's entrypoint, so it cannot find `setup-token`, and it
would run `claude` as root. The helpers are `gam-setup`, `setup-token`, `seed-admin
you@your-district.org` and `claude` (sign the AI CLI in: run it, then type `/login`).

Caddy enforces the allow list using the client's real IP, which Docker preserves on a
normal Linux host. Check it once you have signed in: the `login` rows on the **Audit** page
read `from <address>`. If they show a Docker bridge gateway (`172.x.x.1`) instead of your own
address, Docker is relaying connections: every client then shares one sign-in throttle and the
allow list cannot tell them apart. `docker/Caddyfile` explains the fixes. Leave
`172.16.0.0/12` out of the allowed networks unless your LAN uses it. The login throttle keys on
the same address, so only Caddy may reach the console's port 3006 — do not publish it.

### Or: create the VM for you on Proxmox VE

If you run Proxmox, one command on the **PVE host** builds a dedicated Ubuntu 24.04 LXC
container and installs the console inside it:

```bash
bash -c "$(wget -qLO - https://raw.githubusercontent.com/mmeltonpts/Warden/main/deploy/proxmox-install.sh)"
```

It asks a few questions (container ID, cores, RAM, disk, storage, network bridge, IP) with
sensible defaults, downloads the Ubuntu template if needed, creates an **unprivileged**
container with nesting enabled, runs the normal installer inside, and prints the console
address and the one-time setup code at the end. Defaults are 4 cores / 8 GB / 60 GB.

Drive it unattended by setting variables first — handy from a script:

```bash
CT_ID=120 CT_CORES=4 CT_RAM=8192 CT_DISK=60 CT_STORAGE=local-lvm \
CT_BRIDGE=vmbr0 CT_IP=dhcp WARDEN_YES=1 \
bash -c "$(wget -qLO - https://raw.githubusercontent.com/mmeltonpts/Warden/main/deploy/proxmox-install.sh)"
```

| Variable | Default | Notes |
|---|---|---|
| `CT_ID` | next free ID | Container ID. |
| `CT_CORES` / `CT_RAM` / `CT_DISK` | `4` / `8192` MB / `60` GB | Sizing. |
| `CT_STORAGE` | `local-lvm` | Where the root filesystem lives. |
| `CT_BRIDGE` / `CT_IP` | `vmbr0` / `dhcp` | Network. Use a static CIDR like `10.20.1.50/24,gw=10.20.1.1` if you prefer. |
| `WARDEN_YES` | unset | Set to `1` to accept all prompts (non-interactive). |

The container has no kernel of its own, so keep it on an intranet bridge and use the Proxmox
firewall; it must never be reachable from the internet. After it finishes, authorise GAM with
`pct exec <CTID> -- /opt/warden/deploy/gam-setup.sh`.

### Optional: let an agent deploy (VM only)

If you run Warden with Claude Code (see [docs/CLAUDE-CODE.md](docs/CLAUDE-CODE.md)), two root
scripts give an agent account, `warden-agent`, a key-only login and the right to deploy:
`deploy/agent-access.sh '<ssh-ed25519 public key>'` creates the account (service control, its
journal, and `npm`/`npx` as the `warden` user), and `deploy/grant-deploy.sh` installs a root-owned
deploy script, `/usr/local/sbin/warden-deploy`, and a sudoers entry for that one command. The agent
copies a tree to `/home/warden-agent/staging` and runs `sudo /usr/local/sbin/warden-deploy`, which
unpacks it as the `warden` user, installs dependencies, migrates, builds and restarts.

**What that grants:** code execution as the `warden` user (npm runs package scripts) — and so the
GAM credential the app exists to use. It is a reasonable trade only when the workstation holding
the key already holds equivalent access. **What it does not grant, since 0.1.31: root.** The deploy
script carries its own copies of the unit files, the nginx template and the renderer, copied in
when root runs `grant-deploy.sh`, and runs nothing from the agent's tree as root — it does not even
read the staging directory as root (the agent's own account archives it); changing those, or TLS,
takes a person with root. Run `grant-deploy.sh` as root from a copy of the release root got
**independently of the deploy agent** — your own checkout, or `deploy/` copied from the workstation
you build releases on with your own account; never `/opt/warden` or a copy of it, which whoever holds
the key wrote. Seven files matter, not one: `grant-deploy.sh` and the six it embeds
(`render-nginx.sh`, `conf.sh`, `nginx-warden.conf.template` and the three unit files), which root
installs and runs at every deploy. `--check` prints their sha256 and how each unit differs from the
installed one, and installs nothing:

```bash
sudo install -d -m 0700 /root/warden-deploy-src      # put that deploy/ folder in here
sudo bash /root/warden-deploy-src/deploy/grant-deploy.sh --check
# compare the seven sha256 lines with `sha256sum deploy/<file>` on your trusted copy,
# and read every unit difference it prints; then:
sudo bash /root/warden-deploy-src/deploy/grant-deploy.sh
sudo -l -U warden-agent | grep -E 'systemd/system|setup-tls|daemon-reload'   # must print nothing
```

Re-run it (with `--check` first) whenever a release's notes say a unit file or the nginx template
changed. A deploy that replaces an installed unit saves the old one in `/var/backups/warden-units/`
first and logs the path. **Host posture** (`/posture`) shows *Deploy key* OK once it has. Revoke at
any time: `sudo rm /etc/sudoers.d/warden-agent-deploy /usr/local/sbin/warden-deploy`.

## First-run setup (in the browser)

Open the console address. The first page asks for the setup code and creates your admin
account. The code proves you installed the host, so the first person on the network to load
a new console can't claim it. A **setup wizard** then walks through every setting in order.
Each step includes what to do in Google, KnowBe4 or CrowdStrike, and a test button where one
exists.

1. **General**: the console address and theme.
2. **Google Workspace**: your staff and student domains. *Save & test GAM* checks that GAM
   runs, that admin access works, and that domain-wide delegation covers a real mailbox.
3. **Notifications**: the SMTP relay and who gets alerted. *Save & send a test email*.
4. **Reports**: your phish-report mailbox.
5. **Alerts, Sign-in risk, Quarantine, Hunt**: the defaults are sensible. Add your public
   egress IP so sign-ins from inside your buildings score lower.
6. **Sounds**: an alarm and red banner in every open console when a critical alert arrives.
   Choose the severities, tone and volume, and use *Test sound*. Each browser can mute itself.
7. **Threat feeds, KnowBe4, CrowdStrike, Claude**: optional. Each has its own test, or you
   can skip it.
8. **Schedule**: how often each background job runs.
9. **Finish**: starts the scheduler. **Nothing runs until you press Finish**, so a
   half-configured console never scans with a blank domain.

You can change everything later under **Settings**, or re-run the wizard from Settings.

### Turning on sweeps

Out of the box, Warden **refuses to delete mail**. Scope, verify, hunt and every report
work, but sweeps are refused. Run a few scopes first and read the previews. Then, as root on
the host:

```bash
sudo sed -i 's/WARDEN_ALLOW_DESTRUCTIVE=0/WARDEN_ALLOW_DESTRUCTIVE=1/' \
  /etc/systemd/system/warden-web.service.d/10-destructive.conf
sudo systemctl daemon-reload && sudo systemctl restart warden-web
```

This is deliberately not a button in the console. A setting in the console could be flipped
by anyone who stole a session. This switch needs root on the host.

#### Sweep limits

Every query sweep is held to host limits, set the same way and for the same reason. Leave them
unset to get the defaults:

| Variable | Default | What it limits |
|---|---|---|
| `WARDEN_SWEEP_MAX_MAILBOXES` | `500` | Mailboxes one sweep may act in, at most 500 (since 0.1.37 the GAM launcher refuses a longer mailbox list, so a higher value is held to 500). Lower it, never raise it. A wider scope is refused, not truncated: narrow it or split it by date. |
| `WARDEN_SWEEP_MAX_PER_MAILBOX` | `50` | Messages trashed per mailbox. Settings → "Max messages to trash per mailbox" can be set up to this. |
| `WARDEN_SWEEP_MAX_SCOPE_AGE_MIN` | `60` | Minutes after its scope finishes that a sweep may be confirmed (it may then wait up to 30 more minutes in the queue). Older: re-run the scope. |
| `WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS` | unset | `1` lets an ADMIN turn off "Never sweep internal senders", to remove a lure sent from a compromised staff or student account, and change the staff domain once it is set (the protection keys on it). Unset, internal senders are never swept and the staff domain is locked. |
| `WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS` | unset | `1` lets an ADMIN remove a built-in protected subject (`[Phish Alert]`, `DO NOT OPEN`, `Phishing Alert`, `Heads Up`) from Settings, to sweep a lure whose subject contains one. Unset, Settings can only add subjects. |

A sweep acts only in the mailboxes its scope found (all of them except mailboxes whose only
matches are from internal senders). A copy that arrives elsewhere afterwards is reported by the
automatic verify; scope again to pick it up. On a VM, add the line to the drop-in
above (`Environment=WARDEN_SWEEP_MAX_MAILBOXES=300`), then run `sudo systemctl daemon-reload &&
sudo systemctl restart warden-web`; new installs include them, commented out. On Docker, put
them in the `.env` and run `docker compose up -d`.

**Never put a host gate in `/opt/warden/.env`** (or a `.env.local` / `.env.production(.local)`
beside it). The `warden` user can write those files, and systemd lets `EnvironmentFile=` override
the root-owned drop-in, so a gate there could have been set without root. Warden treats one found
there as tampering: `WARDEN_ALLOW_DESTRUCTIVE` or any `WARDEN_SWEEP_*` there refuses every sweep
(the value is never used), an auto-contain variable there turns automatic suspension off, and
the console shows a red banner until it is moved to the drop-in. `prisma/.env` and the
`NAME: value` form count too. On a VM Warden also compares its own environment with the
root-owned drop-ins, so a gate value the server loaded from such a file stays refused after the
line is deleted, until warden-web is restarted without it. Set gates with `Environment=` in a
drop-in, never `EnvironmentFile=`. The Docker image has no such file; its gates come from the
compose `.env` on the host, which the container cannot write.

### Automatic suspension (data-export watch)

**Settings → Data-export watch** has three modes:

- **off** (default): nothing runs.
- **alert**: every 15 minutes (Settings → Schedule), Warden reads `gam report contacts` and
  `gam report takeout`. It records each contacts export or print and each Takeout on the
  **Data exports** page and emails one digest per run. Nothing is suspended. What suspend mode
  would have done is recorded as *would suspend*.
- **suspend**: works like alert mode. In addition, Warden signs out and suspends a **staff**
  account whose export qualifies, checks the account reads back as suspended, and queues an
  account check. An ADMIN reviews the account there and uses **Un-suspend**.

Routine exports are common. On one district tenant over 180 days, every contacts export
(1–269 contacts each) was routine, and almost every staff Takeout was Chrome bookmarks. So an
export qualifies for suspension only in one of these cases:

- the contacts exported or printed within the window (default 60 minutes) add up to the
  threshold (default 300)
- the account exported while it had an open sign-in risk flag, OAuth-grant flag or
  external-forward flag from the last 24 hours (*corroborate*, on by default; a *Recorded only*
  grant, or one flagged only because its app's name matches *Allowed app names*, does not count)
- the account ran a Takeout of Gmail, Contacts, Drive, Calendar or all products, and *Suspend on
  Takeout* is on (off by default)

Warden only alerts, and never suspends, in these cases:

- the account is a student, or staff and students share one domain (no separate student domain
  is set), so a student could not be told apart
- the account is a Warden user or on the exempt list
- a person un-suspended the account in Warden within the last 24 hours, unless a new export
  after the un-suspend reaches the volume threshold on its own
- the account holds any Google Workspace admin role, super or delegated. Warden runs
  `gam info user … quick` first and refuses if that check fails.
- the newest triggering event is older than the age limit (default 180 minutes), counting only
  events no earlier run has already decided
- the event name is one Warden does not recognise

A Chrome-only Takeout is ignored. Warden never acts twice on the same events: an event at or
before an automatic suspension, and any later event of a Takeout already acted on, never
triggers another one.

Suspend mode also needs a **host gate**, set the same way as the sweep gate and for the same
reason. Set it on the **scheduler** unit, not `warden-web`:

```bash
sudo install -d -m 0755 /etc/systemd/system/warden-loginscan.service.d
printf '[Service]\nEnvironment=WARDEN_ALLOW_AUTOCONTAIN=1\n' | \
  sudo tee /etc/systemd/system/warden-loginscan.service.d/20-autocontain.conf
sudo systemctl daemon-reload
```

Without the gate, suspend mode records *would suspend* and alerts. If a gate variable is in
`/opt/warden/.env`, the gate stays closed: the `warden` user can write that file. On Docker, set
`WARDEN_ALLOW_AUTOCONTAIN=1` in the compose `.env` and run `docker compose up -d`.

| Variable | Default | What it limits |
|---|---|---|
| `WARDEN_ALLOW_AUTOCONTAIN` | unset (`0`) | `1` lets suspend mode suspend accounts. Anything else: *would suspend* and an alert. |
| `WARDEN_AUTOCONTAIN_MAX_PER_HOUR` | `2` | The most automatic suspensions in any hour. Past it: *would suspend*. |
| `WARDEN_AUTOCONTAIN_MAX_PER_DAY` | `5` | The most automatic suspensions in any 24 hours. |

The caps count every attempt in the audit log (`AUTO_SUSPEND_ATTEMPTED`, less any the admin
check refused), re-read before each one, so several accounts in one run count against them too.

To measure the watch before turning it on, run it as a dry run. It reads the logs and prints
the decisions. It writes nothing, emails nobody and suspends nobody, and it works while the mode
is off:

```bash
sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/scan-exports.ts --dry-run --days 30"
```

The dry run reports the host gate as the **scheduler** sees it: a shell never has the scheduler
unit's drop-in, so it reads the unit's environment with `systemctl show` and says *unknown* if
it cannot. `scan-exports.ts` only measures; anything other than `--dry-run [--days N]` is a usage
error. A live run belongs to the scheduler, which holds the job lock and the gate:
`sudo systemctl start warden-loginscan.service` runs whatever is due. In suspend mode, a run
started by hand outside that unit that finds an account to suspend fails without recording
anything, so the scheduler still decides those events.

### Add your team

Under **Users**:
- **ANALYST** scopes, runs account checks, triages one item at a time and views. It cannot sweep,
  act on an account, or change a confirmed verdict.
- **RESPONDER** can also run sweeps, triage in bulk, and sign out, revoke, suspend or remove
  persistence on a district account.
- **ADMIN** can do everything: settings, users, the quarantine, password reset and un-suspend,
  and changing a confirmed verdict (with a reason, kept in the audit log).

Warden never acts on a Google Workspace super admin, and a delegated admin can only be contained
(sign-out, revoke, suspend, persistence removal) by a Warden ADMIN. Handle those accounts in the
Google Admin console.

A password you set for someone (create, reset, resend invite) works for one sign-in: Warden then
asks them to choose their own at **Change password**, and nothing else opens until they do.
Anyone can change their own password there at any time. Sessions end after 12 hours without
activity, or after 7 days. A console left open as an alarm is signed out too; its alert-sound
banner then says the sound is off.

---

## Releases

Releases are tagged on GitHub (see Releases). Each one publishes a matching Docker image,
`ghcr.io/mmeltonpts/warden:<version>`. On a VM, check out a release with
`git checkout v0.1.0` before running the installer, or follow `main` for the latest.
Versions below 1.0 are marked pre-release.

## Day to day

- **Responding to an incident:** see the [incident runbook](docs/RUNBOOK.md) — the order of
  operations for a reported phish, a compromised account, and a risky sign-in.
- **What does this mean?** Press the "?" beside a heading, finding, button or setting, or open
  **Help** in the navigation (`/help`, every role): a searchable guide to every page, finding,
  state, action and setting, with a link per entry you can paste into a ticket. It is built from
  the same registry as the "?" icons (and, for settings, from each field's own help text), so the
  two cannot disagree.
- **Using Claude:** the console has an advisory **Assistant** page — ask about an incident and
  it can draft a cleanup sweep that drops into the normal gated flow for you to run. Warden is
  also built to be operated and extended with VS Code + Claude Code; see
  [Running and extending Warden with Claude Code](docs/CLAUDE-CODE.md).
- **Checking for updates:** the **Updates** page shows when a newer Warden has shipped and the
  changelog *before* you upgrade. It is opt-in (Settings → Updates), and it never updates
  itself. [Network](#network) lists every outbound call Warden makes.
- **Upgrade:** `cd Warden && git pull && sudo ./deploy/install.sh`. Your answers, secrets,
  data and settings are kept. Migrations are forward-only, so **snapshot first** outside an
  incident: `sudo -u postgres pg_dump warden > warden-preupgrade.sql` (and a VM snapshot if you
  have one). To roll back, restore that dump and `git checkout` the previous tag.
- **Upgrading to 0.1.24:** Warden now runs GAM and the AI CLI only from an install directory.
  The GAM binary path must be an absolute path to `gam` inside `/opt`, `/usr/bin`,
  `/usr/local/bin` or `/usr/local/lib` (both installers use `/opt/gam7/gam`); a GAM anywhere
  else, such as under a home directory, is refused by every job until you move it and enter the
  new path. The path is masked in Settings; on a VM,
  `sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/gam-check.ts"` prints it. After
  upgrading, open the setup wizard (`/setup`, linked from Settings) at **Google Workspace** and
  press *Save & test GAM*: a refused path fails as "Refusing to run GAM".
  The same rule covers a custom **Settings → Claude → CLI program** (allowed: a bare `claude` /
  `codex`, or one inside those directories, `/app/node_modules/.bin` or
  `/var/lib/warden/.local/bin`).
  Existing accounts are not asked to change their password. To make everyone who still has an
  admin-issued password choose their own at next sign-in:
  `sudo -u postgres psql warden -c 'UPDATE "WardenUser" SET "mustChangePassword" = true WHERE "passwordChangedAt" IS NULL;'`
  (on Docker: `docker compose exec db psql -U warden warden -c '…'` with the same statement).
  It catches the first admin once too, which is harmless. Sessions idle for more than 12 hours
  are signed out once by the upgrade.
- **Upgrading to 0.1.26:** one additive migration (`WardenExportEvent`). The new data-export
  watch stays off until an ADMIN sets its mode, and automatic suspension also needs the host gate
  described in [Automatic suspension](#automatic-suspension-data-export-watch).
- **Upgrading to 0.1.27:** one additive migration (`WardenAdminSnapshot`, `WardenAdminFinding`).
  The new admin-rights audit stays off until an ADMIN turns it on (measure first with
  `npx tsx scripts/scan-admins.ts --dry-run` as the warden user). **Before upgrading, check that no
  host gate lives in the app's env files:**
  `sudo grep -nE '^[[:space:]]*(export[[:space:]]+)?WARDEN_(ALLOW_DESTRUCTIVE|SWEEP_|ALLOW_AUTOCONTAIN|AUTOCONTAIN_)' /opt/warden/.env* /opt/warden/prisma/.env`
  must print nothing. If it prints a line, move it to the root-owned drop-in and delete it there
  — from 0.1.27 such a line refuses every sweep. Also check that every gate you rely on is set with
  `Environment=` in a drop-in under `/etc/systemd/system/warden-web.service.d/` (or
  `warden-loginscan.service.d/`): from 0.1.27 a gate value the service has that no drop-in sets —
  from the unit file itself, `systemctl set-environment` or an `EnvironmentFile=` — keeps that gate
  closed. Data retention gains three optional periods (data-export events, admin-audit snapshots
  and findings); all default to keep.
- **Upgrading to 0.1.28:** one additive migration in all (the first item below), which the
  installer applies; snapshot first, as above. By hand: list your mail clients' OAuth client IDs
  (first item), and add an abuse.ch Auth-Key or switch off ThreatFox/URLhaus if the feed sync starts
  failing (second item). Three changes:
  - **Flag auto-scan reads filters, and auto-close is narrower.** One additive migration (two
    columns on `WardenRiskFlag`: `scanResult`, `scanAttempts`); the installer applies it. The
    auto-scan of flagged accounts (Settings → Sign-in risk) now also reads mail filters, one more
    GAM read per account: a filter that hides security or account mail, or forwards outside your
    staff and student domains, is a finding. A scan that cannot finish is retried on the next two
    runs, then shows "could not check — needs a person" on the flag and emails the team; it is never
    recorded as clean, and a run in which no scan completed (GAM down) shows as a failed job. The
    team email about a finding or a could-not-check flag is checked: one that did not go fails the
    job and is sent again every run until it does. Auto-close (scan clean, or a verification
    all-clear) now closes a flag only when every reason on it is low-severity — a new network, ASN
    or region, a consumer VPN, or a note that lowers risk — and its score is below the new
    *Auto-close only flags scoring below* (default 80). A verification all-clear closes its flag
    only when its closing account scan ran, completed and found nothing (a YES reply alone no longer
    does, and with *Scan the account when a verification resolves* off none does). Expect more flags
    to wait in `/risk`: Google-suspicious, foreign, filter, app-grant and mass-mail flags are no
    longer closed automatically. NEW flags scanned by an older version are scanned once more after
    the upgrade, because that scan never read filters. The flag scan and the verification's closing
    scan now use Settings → OAuth grants → **Allowed OAuth client IDs**: list your mail clients
    there by client ID (an app name does not count), or a mail client such as Outlook or iOS Mail is
    still a finding. An allow-listed mail client is recorded as expected, not a finding, but its
    flag is **held for a person** rather than auto-closed — an attacker can add a stolen account to
    the same public mail client — so expect flags of staff who read mail on their phone to wait for
    a quick "is that your iPhone?". Nothing else to do by hand.
  - **Scheduled jobs fail loudly, and Google's tenant-admin alerts always email.** No migration.
    The Alert Center ingest and the indicator hunt now check GAM's exit code and the shape of
    what it printed: a 403 from Alert Center, a revoked scope, a timeout or an error page is a
    **failed run** (the red failed-scan banner), never "0 new alerts" or "0 new hits". The sign-in
    risk scan, the KnowBe4 sync and the threat-feed sync record a failure as failed too — they used
    to record their own error and then report "completed". Expect the banner the first time any of
    these is actually failing; it was failing before, quietly. In particular the feed sync now
    fails when a switched-on feed answers with an error (for example ThreatFox or URLhaus without
    an abuse.ch Auth-Key): add the key or switch that feed off under Settings → Threat feeds. A
    KnowBe4 roster that comes back incomplete also fails the run (the rows it got are still
    refreshed). New setting **Settings → Alerts → Always email these alert types**, pre-filled with
    Google's tenant-admin alert types (a user granted admin privilege, a super admin password
    reset, an SSO profile change, the primary admin changed, a domain-wide export or Takeout, a
    suspended user made active, Email/Calendar/Drive/Mobile settings changed, government-backed
    attacks, suspicious programmatic login). These are emailed at any severity — the severity
    filter (default HIGH) used to drop several of them — are stored even if a type filter would skip
    them, are never cut from the digest however many arrive at once, are retried every run if the
    email fails, and are listed on **Admin rights** (`/admins`) with the Alert Center's health.
    A transient Google error no longer makes the indicator hunt repeat its whole domain walk twice
    (a mailbox counter such as "(500/1363)" in GAM's progress was being read as an HTTP 500); it
    gets at most one retry. Nothing to do by hand; review the list once.
  - **In-app help.** No migration. A new **Help** page (`/help`, in the navigation for every
    role) explains every page, finding, triage state, job status, account action and setting, and
    a small "?" beside each page heading, finding, state, response action and settings field opens
    the same entry. Every action that changes Google now says who may use it and how to undo it.
    Sixteen settings that had no help text now have it. Nothing to do by hand.
- **Upgrading to 0.1.29:** three additive migrations, which the installer applies in order —
  `20261201_forward_remediation`, `20261202_admin_events` and `20261203_admin_dependency`; snapshot
  first, as above. No new host gate, no re-authorisation (every new read uses the Reports and
  Directory scopes Warden already holds). **By hand:** (1) the **Admin activity watch is OFF by
  default** — measure it with its `--dry-run` first (below), then turn it on; (2) list your
  integrations' OAuth client ids under **Settings → Admin-rights audit → Known integrations**
  (`client id = name`, blank by default) so dependency-check reports name them; (3) put Warden's
  own GAM client id in *App client ids to ignore* if it is not there yet — the activity watch and
  the dependency check both rely on it; (4) re-run any dependency check that ran before the
  `userisactor` fix (below) — its Admin console read was of the wrong events. Each such check keeps
  the status and summary it was recorded with (often a green DONE), and is marked **STALE — run
  again** on **Jobs**, on **Admin rights** and on its job page, so look for that marker. Changes:
  - **Remove a forward or delegate from the Forwarding page, with read-back.** One additive migration,
    `20261201_forward_remediation` (two nullable columns on `WardenForwardItem`: `remediatedAt`,
    `remediatedBy`); the installer applies it. A RESPONDER or ADMIN now has **Remove** beside each
    active item on **Forwarding** (`/forwarding`). It takes only the item from the form (the mailbox
    and address come from Warden's own record), asks for the mailbox typed and a reason, and follows
    the account-check removal's rules: never a super admin, a delegated admin only for an ADMIN, never
    an alias. Warden reads the mailbox live first (a failed read changes nothing; an item already gone
    is recorded and closed without touching Google), writes the audit row before GAM runs, then reads
    the mailbox back: the item is closed — filed Benign, or kept Confirmed, with who removed it and
    when on the new **Removed** tab — only when the read-back shows it gone, and otherwise the page
    says INCOMPLETE in red and the item stays. Removing an auto-forward also deletes its saved
    forwarding address unless you untick the box; removing a forwarding address that forwarding points
    at turns forwarding off first, but forwarding to a different address is left alone. If the
    forwarding watch later finds a removed item back, it is marked "Back after removal" and set New (a
    Confirmed item stays Confirmed), even an internal one, and it is in the watch's digest email when
    the watch's email is on. A removal whose live read shows the mailbox now forwarding to a
    *different* address says so in red (outside the district) or amber instead of a plain green. The
    forwarding watch's digest email is now retried: one that does not go is kept (the
    `forwardwatch_notice_pending` setting row) and sent again every run, and the watch shows as a
    failed scan until it goes — it used to be logged and dropped. The watch's per-item writes are now
    conditional on what it read, so a Remove landing mid-scan is not undone. Nothing to do by hand.
  - **Admin activity watch (new, OFF by default).** One additive migration,
    `20261202_admin_events` (a new `WardenAdminEvent` table, and a nullable `dueAt` column on
    `WardenScheduleState`); the installer applies it. A new scheduled job, `adminlog`, reads the
    Google Admin console audit log every 10 minutes (`gam report admin`), the password/recovery/2-Step
    changes people make to their own accounts (`gam report user_accounts`) and the sign-ins of
    break-glass accounts (`gam report login user …`) and their token log (`gam report token user …`
    — an app acting as one leaves no sign-in), using the Reports scope Warden already holds — no
    re-authorisation. Critical changes (a new admin or role, a domain-wide delegation client with
    mail, admin, Drive or cloud-platform scopes, single sign-on, a domain, Gmail routing or
    compliance, a mail-routing destination added to a mailbox, any routing/forwarding/relay event,
    2-Step or session policy, a trusted app, an investigation export, the user list downloaded,
    Warden's own GAM client losing delegation, anything a break-glass account does or any app acting
    as one) are emailed within minutes, one email per admin per ten minutes; high ones per a setting.
    Password, 2-Step, suspend, delete, rename and org-unit changes count only on admin and
    break-glass accounts; any other user change Warden does not know on one of those is kept as
    unknown. A burst of user suspends, deletes or archives by one account — the new *Flag a burst of
    user suspends or deletes at (accounts)*, default 50, measured against 180 days of one district's
    log — is one high event. Events are listed on the new **Admin activity** page
    (`/admin-activity`) with a Reviewed button; when the admin-rights audit is on, a role change also
    runs it at once (when it is off, the job says so). A stretch of the log skipped after an outage
    longer than the catch-up limit is recorded and shown in red on that page, with the dry-run that
    reads it, until an ADMIN acknowledges it; the page also says in red when the watch is on but its
    schedule is 0. **Before enabling, measure it:**
    `sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/scan-adminlog.ts --dry-run --days 30"`
    prints counts per severity and the emails per month it would send, and changes nothing (on one
    district's 180 days: about 9 critical and 16 emails in all a month). Then turn on **Settings →
    Admin activity watch → Watch the Admin console audit log** (ADMIN). It works best with the
    admin-rights audit on (it supplies who counts as an admin); list emergency accounts in
    **Settings → Admin-rights audit → Break-glass accounts**, and put Warden's own GAM client id in
    *App client ids to ignore* so losing its delegation is critical. Data retention gains *Delete
    reviewed admin activity events older than* (default keep). See the runbook, section 6.
  - **Check dependencies before suspending an admin or service account (new).** One additive
    migration, `20261203_admin_dependency` (a new job kind `ADMIN_DEPENDENCY`, a nullable
    `resultJson` column on `WardenJob`, and a new `WardenDependencyItem` table); the installer
    applies it. **Admin rights** (`/admins`) has a **Check dependencies** button beside each user
    role holder (any role). It queues a read-only job that reads, over the new *Dependency check
    looks back (days)* (default 180, the most Google keeps), the account's token log
    (`gam report token user …`), the Admin console actions it took (`gam report admin user …
    userisactor …` — without `userisactor` Google's per-user admin report lists the changes made TO
    the account, such as its suspension or licence changes, instead of the actions it took), its
    sign-ins (`gam report login user …`), the OAuth grants it holds (`gam user … print tokens`) and
    the groups it owns (`gam print groups showownedby …`), and checks whether Warden's own settings
    or notification list use the address. Five places no API can show (SAML/auto-provisioning,
    alert and rule recipients, on-prem sync tools, a vendor's API user, SMTP relay) are manual
    checks a RESPONDER or ADMIN records on the job page, with who and when. The verdict is **CLEAR**
    only when every read completed, nothing depends on the account and every manual check is
    recorded as clear; any failed read is **UNKNOWN** (the job is INCOMPLETE); anything found is
    **DEPENDENCIES**, with counts, client ids (named from the new *Known integrations* setting) and
    last-seen dates. Warden never suspends the account. New settings under Admin-rights audit:
    *Dependency check looks back (days)*, *Known integrations*, and *Token-log window for dormant
    admins (days)* (default 30) — the daily audit's token read was a fixed 30 days and is now this
    setting; it stays short on purpose, because it repeats for every dormant admin every day. If
    a check is INCOMPLETE because GAM rejects `showownedby` or `userisactor`, update GAM 7. An Admin
    console read holding an event the account did not take (done TO it, or by another account) fails
    and says so; it is never counted as the account's action. A dependency check run on 0.1.29
    before the `userisactor` fix read the changes made to the account instead — UNKNOWN on almost any
    account ever suspended, licensed or given a role, or licence changes counted as "Admin console
    actions taken by this account" — so its job page now shows it UNKNOWN (*from before the
    userisactor fix — run again*), whether that read completed or failed then. Its stored status
    (DONE or INCOMPLETE) and summary are kept as recorded, so the check is marked **STALE — run
    again** beside its status on the job page, on **Jobs** (the old summary replaced) and on
    **Admin rights** (in place of the *last check* status); **re-run any such check** from its job
    page (*Run this dependency check again*, or *Try again* on an INCOMPLETE one). A dependency read is held
    in the console's own memory, so one that prints more than 100 MB (a very busy sync account's
    token log) is stopped and reported UNKNOWN rather than risking the console process; every GAM
    read through the shared reader now has a ceiling (400 MB) for the same reason. An account renamed
    inside the window is matched by its account id. See the runbook,
    section 7.
- **Upgrading to 0.1.30:** two additive migrations, which the installer applies in order —
  `20261204_schedule_health` and `20261205_open_work`; snapshot first, as above. No new host gate, no
  re-authorisation, no new Google scope or GAM command, no new outbound call unless you set one of the
  Health URLs (URLhaus moves to `urlhaus-api.abuse.ch`, below). **By hand:** (1) **set up an outside monitor** — a healthchecks.io check (period 2
  minutes; grace above your longest single job — start at 30 minutes, then use the figure **Jobs →
  Scheduler health → Longest in the last 24 h** suggests after a day, about 25 if a report ingest takes
  20 — and under the 90-minute stuck limit) or any URL monitor that alerts when pings stop — and paste
  its ping URL in **Settings → Health → Outside heartbeat URL**; it is the one alert that does not go
  through your Google tenant, and the only one that notices when the console itself is down;
  (2) **choose the digest hour and turn the digest on** under **Settings → Open work**
  (*Send the digest at*, default 07:00 console time, then *Email a daily digest of overdue items* — off
  by default), and review the time limits there; (3) **expect the banner, and a few emails, on the
  first day**: the watchdog (on by default) emails any enabled job that has been silently overdue,
  stuck or failing — a job you stopped on purpose should have its interval set to 0 rather than be
  left enabled — and every detector now fails its run when its team email did not go, so a relay or
  recipient problem that was silent before shows as a failed scan; (4) **expect old INVESTIGATING
  risk flags on the queue**, red — the queue counts every INVESTIGATING flag (the Risk badge used to
  count NEW only), aged from when it was raised, and the 7-day backfill does not cover them: give them a
  verdict on `/risk`. Then work **Needs a human** (`/queue`), first in the navigation. Changes:
  - **Job watchdog and outside heartbeat (new; the watchdog is ON by default).** One additive
    migration, `20261204_schedule_health` (six columns on `WardenScheduleState`: `failStreak`,
    `lastSuccessAt`, `lastFailAt`, `failingSince`, `alertedAt`, `alertKind`; `lastSuccessAt`,
    `lastFailAt` and `failStreak` are filled from each job's last run). The scheduler now writes its
    own heartbeat (a `_tick` row) at the start and end of every pass and counts each job's failures in
    a row; its job list is one shared table
    (`src/lib/schedule.ts`) that the banner, the queue pages and the watchdog read too. A watchdog in
    the console checks once a minute and emails the notification recipients **once when a problem
    starts and once when it clears**: the scheduler stopped (no pass for *The scheduler is stale
    after*, default 15 minutes), a pass hung or a job stuck (longer than *Assume a run is stuck
    after*, default 90), an enabled job overdue (more than twice its interval, allowing for the
    scheduler's own pass time; a job switched off or set to 0 never is), or a job failing *this many
    runs in a row* (default 3) — held as one problem until it has gone *A failing job is clear again
    after* (new setting, default 60 minutes) without a failure, so a job that fails on and off is one
    email, not a pair per streak. A failed send is retried every minute and never recorded as sent.
    *Email when Warden goes quiet* switches the watchdog's **email** only: its checks, the banner, the
    card and the webhook run whatever it says. The red banner now also shows a stopped or hung
    scheduler and stuck or overdue jobs, and the **Jobs** page opens with a **Scheduler health** card
    (every job's last run, last success, failures in a row and state; the heartbeat; the last outside
    ping and why it said `/fail`; the watchdog's last check, red as NOT RUNNING after 5 minutes without
    one; the last day's longest job, pass and gap between pings, with the grace they need). New settings
    tab **Settings → Health**; the setup wizard gains it as an optional step. **By hand (recommended):**
    set up an outside heartbeat (above) and paste its URL in *Outside heartbeat URL*; every watchdog
    email goes through the Google tenant Warden protects, and this is the signal that does not. The
    scheduler fetches it (GET, 10-second limit, no redirects followed) after each job it runs (at most
    once a minute) and at the end of every pass. It adds `/fail` (the healthchecks.io convention) on
    every ping while a job is failing or stuck, while the console's watchdog has not checked for 5
    minutes (the console, and its job worker, is down — nothing else notices that), while a queued
    console job has waited past the stuck limit with nothing running, or when a pass crashed — never
    for one failed run, so the check does not flap. A ping that fails never fails the pass. Optional:
    *Webhook for critical watchdog alerts* (a JSON POST with no personal data; its `text` field suits
    Slack or Teams; posted with the watchdog's email off too). Both URLs are https only, encrypted at
    rest and shown masked to their host; outbound access to their hosts is needed only when set (see
    [Network](#network)). *Settings →
    Schedule* gains *Run the data-retention prune every (minutes)*, which had no field. Expect one
    email per real problem; if a watchdog email names a job you had stopped on purpose, set its
    interval to 0 (or turn its feature off) rather than leaving it enabled. `tick.ts --only <key>` now
    refuses a key that is not a job, and hand runs with `--only` do not write the heartbeat or ping.
    See the runbook, *Warden went quiet*.
  - **Needs a human: one queue, owners, and aging (new).** One additive migration,
    `20261205_open_work`: `owner`/`ownedAt` on every table the queue reads (risk, grant, forward, export,
    admin-finding, admin-event, verification, indicator-hit and job rows); `handledAt/By/Note` on
    `WardenJob`; `reviewedAt/By` on `WardenIocHit`; `outcome` (the ALARM / REVIEW / CLEAR verdict) on
    `WardenSignInVerify`; `notifiedAt` on `WardenGrantFlag`; an index. Backfills, so nothing is re-sent
    and old closed-out work stays off the queue: existing grant flags and indicator hits count as
    already emailed; an INVESTIGATING flag a person moved is theirs; each verification's verdict is read
    back from its audit row; and items of the kinds that had no way to be closed before (incomplete
    jobs, survivors, dependency checks, REVIEW and unsent verifications, indicator hits) that ended more
    than 7 days before the upgrade are marked handled by `upgrade:0.1.30` (unchanged on their own pages;
    a DENIED or HIDDEN verification is never marked). Not backfilled: **INVESTIGATING risk flags** are
    all on the queue, aged from when they were raised, so old ones arrive red (see *By hand* above). An
    item that comes back (a re-added forward, an admin finding that returns) starts with no owner. The new **Needs a human** page (`/queue`, every role; the
    verification items RESPONDER and ADMIN) lists every open item, overdue first, then oldest first, with
    filters by kind and *Mine*; each row links to the item's own page, where it is decided. **Take it**
    records who is on an item (a conditional write: if a colleague took it first, nothing changes and
    the page says so; an ADMIN can take one over; *Release* gives it back; both are audited); an item a
    job moved shows *nobody (moved by system:…)*. Indicator hunt hits, which had no page, are grouped by
    indicator there with a **Reviewed** button. A kind whose read fails is shown in red as *could not
    read*, never as empty. New tab **Settings → Open work**: a time limit per kind (verification and
    critical admin activity 4 hours; risk, forwarding, grants, other admin activity, unread log stretches
    and incomplete jobs 24; exports, admin findings, dependency checks and hunt hits 72), and the daily
    digest (off; a new scheduler job `openwork`, *Settings → Schedule → Check whether the needs-a-human
    digest is due every*, default 30 minutes — one email a day listing everything overdue, nothing when
    nothing is; recorded as sent only after the relay accepted it, retried and failing the job until
    then). Navigation badges keep their counts and now turn **amber** when something behind the page is
    past its limit and **red** past twice it. The **Sign-in risk** count now also counts INVESTIGATING
    flags nobody has taken — the flag auto-scan (owner `system:flagscan`) and the verify job
    (`system:verify`) move flags there without a person, and those used to drop out of the count.
    Investigate (or a move to Investigating) on `/risk` makes the flag yours. The **Verify** page lists
    REVIEW, scan-alarm and unsent verifications beside the NO / hidden ones, and *Mark handled* covers
    them; *Close (handled another way)* now counts as handled. A job page shows **Needs a person** with
    *Mark handled* (a note) for a sweep, verify, scope or account check that ended INCOMPLETE or ERROR, a
    verify that found survivors, or a dependency check with manual items open. See the runbook, *Work
    the needs-a-human queue*.
  - **Team emails are retried, never dropped.** No further migration. One rule for every detector
    (`src/lib/notice.ts`): an item is marked emailed only after the relay accepted the email; an SMTP
    error or *no recipients* leaves it unmarked, **fails the job** (the red banner; the watchdog after
    three runs) and the next run sends it again. Fixed: the OAuth-grant watch (now `notifiedAt` on the
    flag — it used to log the failure and report OK), the indicator hunt (`WardenIocHit.notified` — it
    failed once and never mentioned those hits again), the sign-in risk scan, the mass-mail watch, the
    CrowdStrike pull, the quarantine read, the data-export digest, the report digest and the
    "no reports arriving" notice (each now keeps a `<job>_notice_pending` settings row, the 0.1.29
    forwarding-watch pattern), the sign-in verification's alarm / all-clear / needs-review emails (they
    were `sendMessage(…).catch`, dead code over a mailer that never rejects; now kept in
    `verify_notice_pending` and rebuilt from the stored verdict), and the admin-rights audit (a
    standing-finding email or *no recipients* now fails the run too). A staff verification email that
    could not be sent is sent again, same code, while its check window is open. Every carried item is
    re-read and one closed meanwhile is dropped (a verification marked handled is not mailed as news),
    and a run that stores items and then fails still queues them. Switching a detector's email (or all
    email) off clears its pending list rather than mailing a backlog later; column-marked items still
    open when it comes back on (OAuth grant flags still NEW, indicator hits nobody reviewed) are in the
    next email. A pending list holds at most 200 ids: on overflow the oldest are kept, and the job's
    error, the log and the next email that goes say how many were left out. Sweep and verify jobs say
    on the job page when their team email did not go. Emails that said "Warden:" in the subject now
    use the product name from Settings → Branding. See the runbook, *Team emails that did not go*.
  - **URLhaus works again.** abuse.ch retired the keyless URLhaus CSV download on 21 October 2026; it
    answers `410 Gone`, so since then the feed sync has failed on URLhaus every run (the other feeds
    were still stored). URLhaus now comes from its documented recent-URLs query,
    `urlhaus-api.abuse.ch/v1/urls/recent/`, with the abuse.ch Auth-Key sent as a header (never in the
    URL). It returns the newest 1,000 URLs of the past 3 days, about 14 hours of URLhaus on a normal
    day, so keep the feed sync interval under that (the default is 6 hours). Nothing to do by hand if
    the Auth-Key is already set; without one, URLhaus fails the sync and says so, as before. If your
    firewall allow-lists outbound hosts, allow `urlhaus-api.abuse.ch` (`urlhaus.abuse.ch` is no longer
    used).
- **Upgrading to 0.1.31:** two additive migrations, which the installer — or the agent's deploy
  script — applies in order: `20261206_grant_scope_classes` (`WardenGrantFlag` gains `classes`,
  `recordOnly` and `nameMatch`) and then `20261207_forward_dest_class` (`WardenForwardItem.destClass`,
  nullable, and a new job kind, `FORWARD_EXPOSURE`); snapshot first, as above. No new host gate,
  Google scope, re-authorisation or outbound call. One new GAM command, run only when someone presses
  *Measure exposure* (`gam user <mailbox> print messages query "<query>" includespamtrash countsonly`).
  New settings, with their defaults: **Settings → OAuth grants** — *Flag these classes* and *Email
  these classes* (both: read mail, send or change mail, admin; Drive and contacts are recorded, not
  flagged); **Settings → Forwarding watch** — *Personal-mail providers* (about 25 freemail and
  consumer ISP mail domains), *Partner agency domains* (blank), *Sensitive terms to count when
  measuring exposure* (blank) and *Measure exposure over (days)* (30); **Settings → Open work** —
  *Forwards to a partner agency need a person within (hours)* (72). A new ADMIN page, **Host
  posture** (`/posture`). **By hand, in this order:**
  1. **Measure the OAuth grants, then allow-list your mail clients by client ID — soon.**
     `sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/scan-oauth-grants.ts --dry-run --days 30"`
     is read-only (no database write, no cursor move, no email; INCOMPLETE and no counts if a day
     cannot be read). Allow-list by client ID every real mail client it lists as *name matches
     allowed* (Allow-list on `/grants`, or Allow on an account check) — until then, account checks of
     people using that client read REVIEW, and each such grant is a flag on Needs a human (it does
     **not** count as corroboration for an automatic suspension, and it is not emailed on its own).
     **Decide on Drive and contacts after measuring:** they stay recorded only (the *Recorded only*
     tab) until you add them to *Flag these classes*, and adding them flags grants recorded from then
     on — the ones already recorded stay there (mark one *Investigating* or *Confirmed* on that tab to
     work it). Mail and admin cannot be taken off *Flag these classes*.

     **Also confirm what an empty window looks like** (the grant scan treats empty output as a failed
     read): on the host, `gam report token start <an ISO time 10 minutes ago> event authorize`.
     With no grant in those minutes GAM 7 is expected to print a lone `name` line and exit 0 — verified
     live for `gam report admin`, **not yet for `report token`**. If it prints nothing at all, every
     quiet run will fail with *gam report token printed nothing*; see the runbook, *When something will
     not run*.
  2. **Review the forwarding settings** under **Settings → Forwarding watch**: add the agencies your
     staff legitimately forward to (a special-education cooperative, say) to *Partner agency
     domains*, add the terms you want counted (such as `IEP`) to *Sensitive terms*, and check the
     *Personal-mail providers* list. List each agency's own domain — a suffix many organisations share
     (a state's k12 suffix) is refused. Then sort the existing forwards now rather than at the next daily
     run: `sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/scan-forwarding.ts"`
     (Docker: `docker compose run --rm warden shell -c "npx tsx scripts/scan-forwarding.ts"`). Expect
     that run's digest to name any active forward an older version filed as internal that now sorts
     outside — above all a staff mailbox forwarding into your student domain, now *another district
     domain* (high) — moved to NEW on Needs a human.
  3. **Check Measure exposure once**, on a test forward: its job page must read a number (it lists
     the Gmail searches it ran). A GAM whose `countsonly` output differs from `User,messages` shows
     UNKNOWN, never a wrong number. A term that matched nothing reads 0: GAM ends that search with
     exit code 60, which Warden accepts only together with the printed 0 for the mailbox.
  4. **If an agent deploys to this host (`deploy/grant-deploy.sh`), take root away from its key —
     as root, once, after the 0.1.31 deploy.** Until you do, whoever holds the key can make
     themselves root (see *The deploy key is no longer root*, below). The `deploy/` folder you run it
     from must come from a source root got **independently of the agent** — your own checkout of the
     release, or copied from the workstation you build releases on with your own account (scp as
     yourself). **Not `/opt/warden/deploy`**: the agent's own 0.1.31 deploy wrote it, and a
     compromised key could have put `User=root`, an `ExecStartPre=+…` line or a host gate into a unit
     file there, which `grant-deploy.sh` would then embed with root's approval. Save the old files for
     a rollback, run `--check`, compare, then run it:

     ```bash
     sudo cp -a /usr/local/sbin/warden-deploy /root/warden-deploy.pre-0.1.31
     sudo cp -a /etc/sudoers.d/warden-agent-deploy /root/warden-agent-deploy.pre-0.1.31
     sudo install -d -m 0700 /root/warden-deploy-src           # put the trusted deploy/ in here
     sudo bash /root/warden-deploy-src/deploy/grant-deploy.sh --check
     ```

     `--check` installs nothing. It prints the sha256 of `grant-deploy.sh` and of the six files it
     embeds (`render-nginx.sh`, `conf.sh`, `nginx-warden.conf.template`, `warden-web.service`,
     `warden-loginscan.service`, `warden-loginscan.timer`): compare each with `sha256sum deploy/<file>`
     on the copy you trust — all seven must be identical. It also prints, for each unit, whether the
     installed one differs and the `diff`; read every line (a hand-tuned unit on this host would be
     replaced at the next deploy). Then:

     ```bash
     sudo bash /root/warden-deploy-src/deploy/grant-deploy.sh
     ```

     **Check it worked:** `sudo -l -U warden-agent` shows `/usr/local/sbin/warden-deploy` as the
     only deploy command, and `sudo -l -U warden-agent | grep -E 'systemd/system|setup-tls|daemon-reload'`
     prints nothing; `sudo grep -c WARDEN_DEPLOY_FORMAT=2 /usr/local/sbin/warden-deploy` prints 1;
     **Host posture → Deploy key** reads OK; the next deploy logs *systemd units … unchanged* — or, for
     a unit `--check` said differs, *saved the installed … as /var/backups/warden-units/…* and
     *installed … (changed)*.
     **Roll back:** `sudo install -o root -g root -m 0755 /root/warden-deploy.pre-0.1.31 /usr/local/sbin/warden-deploy`
     and `sudo install -o root -g root -m 0440 /root/warden-agent-deploy.pre-0.1.31 /etc/sudoers.d/warden-agent-deploy`,
     then `sudo visudo -c`; a unit a deploy replaced is back with
     `sudo install -o root -g root -m 0644 /var/backups/warden-units/<unit>.<time> /etc/systemd/system/<unit>`,
     `sudo systemctl daemon-reload` and a restart of that unit. Or revoke the agent outright with
     `sudo rm /etc/sudoers.d/warden-agent-deploy /usr/local/sbin/warden-deploy`.
  5. **Open Host posture** (`/posture`, ADMIN). Expect **CRITICAL on Console transport** while the
     console is on plain HTTP. **Before fixing it, check how this host's nginx was set up:**
     `test -f /etc/warden/install.conf && echo installer || echo hand-made`.
     - *installer*: as root, from your checkout, `sudo ./deploy/setup-tls.sh selfsigned` (or `custom
       fullchain.pem privkey.pem`), then set **Settings → General → Console URL** to the `https://`
       address.
     - *hand-made* (an older install, or a site set up by hand): **do not** run `setup-tls.sh` — since
       0.1.31 it refuses, because it would replace your site with the installer defaults (port 8443,
       every private network allowed). Either re-run `deploy/install.sh` from your checkout (it asks for
       the port and networks, writes `install.conf`, then sets up TLS), or add TLS to your own nginx site
       by hand.

     Expect **COULD NOT CHECK on Console transport** if your proxy does not send `X-Forwarded-Proto`
     (a hand-made site often does not): add `proxy_set_header X-Forwarded-Proto $scheme;` to its
     `location /` block — without it the session cookie cannot be marked `Secure` either. Expect
     **WARN on Audit log protection** on a standard install, where the app owns the tables it migrates
     (the fix shown is optional and reversible); and **WARN on Deploy key** until step 4. Host posture
     is not on Needs a human and sends no email: open it after every upgrade and at least monthly.

  Changes:
  - **What an OAuth grant can do (scope classes), and the grant watch's late events.**
    `WardenGrantFlag` gains `classes`, `recordOnly` and `nameMatch` (`20261206_grant_scope_classes`);
    existing flags keep their state and are classified from their stored scopes (before 0.1.31 only
    the mail scopes were stored; a row whose scopes cannot be read shows *not classified (before
    0.1.31)*). The scan's GAM call is unchanged (`gam report token start <time> event authorize`), now
    with a timeout and a fail-loudly read.
    - **Read-only mail access counts.** `gmail.readonly` and `gmail.metadata` (an app that reads every
      email) were described as "sign-in only" (review G5). They now count as mail access everywhere:
      the grant watch, the account check, the flag auto-scan, the verification's closing scan, and the
      sign-in score (+45, like a filter created). So do the sending and reading scopes not named
      `gmail.*` — Apps Script's `script.send_mail` ("Send email as you") and the Gmail add-on scopes
      `gmail.addons.current.action.compose` and `gmail.addons.current.message.*` — and admin and cloud
      scopes (`admin.*`, `apps.*`, `cloud-platform`, `ediscovery`). Expect some new grant flags and
      some account checks reading REVIEW that read clean before — each is an app that really can read
      the mailbox or send as it.
    - **Drive and contacts are recorded, not flagged** (the new *Flag these classes* and *Email these
      classes*). A grant with only Drive or contacts access is kept on the new *Recorded only* tab of
      `/grants` — never on Needs a human, never emailed — until you flag those classes (step 1).
      Flagging a class applies to grants recorded after that; a person can work a recorded grant with
      *Investigating* or *Confirmed* on that tab, which moves it to the flags. **Mail and admin are
      always flagged:** *Flag these classes* can only add Drive or contacts (a list without mail read,
      mail write or admin is refused), because the flag auto-scan, the verification's closing scan and
      the auto-close hold read it too.
    - **A re-authorization never hides a grant.** An app authorized twice on one mailbox in one run's
      window — say for mail, then for Drive — is one flag carrying everything it was given (a token is
      cumulative); keeping only the latest event recorded a mail-reading app as Drive-only.
    - **An allowed app name no longer hides a grant (review G3).** An app whose name matches *Allowed
      app names* but whose client ID is not allow-listed used to be dropped by the grant watch and
      cleared on the account check. It is now flagged (on `/grants` and Needs a human, marked "name
      matches", not emailed on its own) and counts for review on the account check (step 1). It does
      **not** corroborate an automatic suspension by the data-export watch (the mass-mail watch does
      read such a mailbox's sent mail, and flags only on the blast itself).
    - **Late token events are no longer missed (review C3).** Each run re-reads the 3 hours before the
      previous run; a grant read twice is recorded and emailed once.
    - **One open flag per mailbox and app.** While a grant flag is New or Investigating, the same app
      re-authorizing on that mailbox without asking for anything new is not flagged or emailed again.
      Service integrations re-authorize all day (a provisioning service about 1,300 times a day), and
      once admin access counted, each hourly run re-flagged and re-emailed them. New access, or any
      authorization after a person closes the flag, is flagged as before — so allow-list by client ID
      the service apps that are yours (the first runs after the upgrade name them).
    - **Auto-close of "Sign in with Google" (R1 revisit).** A sign-in flag whose only app reason is a
      grant of known sign-in scopes (openid, email, profile and the userinfo pair) can now be closed
      automatically, with the other R1 conditions. Flags from before 0.1.31 keep waiting for a person.
    - Runbook: [§8](docs/RUNBOOK.md#8-an-app-granted-access-to-mail-drive-or-admin-data-oauth-grant-watch).
  - **Forward destinations (personal / partner / other) and Measure exposure.**
    `WardenForwardItem.destClass` and the `FORWARD_EXPOSURE` job kind (`20261207_forward_dest_class`).
    - **Every external forward is sorted by where it goes**, on every forwarding-watch run: *personal*
      (a personal-mail provider — raised as high), *partner* (a domain on your partner list — medium) or
      *other* (anything else outside the district, or an address Warden cannot read — critical, as every
      external forward was before). The reasons, the digest email and the Needs a human titles say which.
      **Existing rows are not sorted by the migration:** they show *Not sorted yet* (and are raised as
      before) until the next forwarding-watch run, which sorts every row, removed ones included (step 2
      runs it now). **Internal now means the mailbox's own domain:** a staff mailbox forwarding into
      your student domain (or the reverse) is sorted as *another district domain* — raised as high, on
      Needs a human and in the digest, and measurable — whether or not student mailboxes are scanned. An
      active row an older version filed internal (BENIGN) that now sorts outside — such a staff-to-student
      forward where students were scanned, or an address the old parser could not read — moves to NEW at
      that first run and is in its digest once. A partner list entry that is a registry suffix many
      organisations share (a state's k12 suffix, a country's school or company suffix) is refused, and an
      existing one is ignored: it would have made every district under it a partner.
    - **Measure exposure** on each outside forward or forwarding address (RESPONDER or ADMIN) queues a
      read-only job that counts the mail the mailbox received in the window, and one count per sensitive
      term, with `gam user <mailbox> print messages query "<query>" includespamtrash countsonly` (counts
      only — no message is read). The row and the job page show it as an **upper bound** ("up to N
      messages could have been forwarded"), with the window and when it was measured; a count GAM could
      not complete is **UNKNOWN**, never 0, and the job is INCOMPLETE (step 3).
    - Runbook: [§9](docs/RUNBOOK.md#9-an-external-forward-personal-vs-partner-vs-other).
  - **The deploy key is no longer root** (only if you use `deploy/grant-deploy.sh`). Until now the
    sudoers entry `grant-deploy.sh` wrote let the deploy agent install unit files it had staged into
    `/etc/systemd/system` and run a staged `setup-tls.sh` as root, and the deploy script ran
    `deploy/render-nginx.sh` from the tree the agent had just staged, as root. Each was root for
    whoever held the key — and a unit file sets its own environment, so it could hand itself the host
    gates. The 0.1.31 `grant-deploy.sh` writes a deploy script that carries its own copies of the
    three unit files, the nginx template and the renderer (copied in when root runs it), installs and
    runs only those, and runs nothing from the staged tree or `/opt/warden` as root: the tree is
    unpacked by the `warden` user, and `.env` is never taken from it. The sudoers entry is that one
    command. So changing a unit file or the nginx template now takes root — **re-run
    `grant-deploy.sh` whenever a release says either changed** — and TLS is `setup-tls.sh`, run by a
    person. The key is still code execution as the `warden` user, and so still reaches the GAM
    credential, as `grant-deploy.sh` says. **Nothing changes until root runs it (step 4):** the 0.1.31
    deploy itself goes through the deploy script already installed, and works — `deploy/render-nginx.sh`,
    `conf.sh` and the template are kept, unchanged, for it. The installer now installs unit files from
    the checkout it runs from, not from `/opt/warden`. The new deploy script never reads the staging
    directory as root (the agent's own account checks and archives it — a symlink swapped in there
    could otherwise have had root archive `/etc` or `/root` into `/opt/warden`), and before it replaces
    an installed unit it saves the old one in `/var/backups/warden-units/`. `grant-deploy.sh` gains
    `--check` (prints the files' sha256 and each unit's diff, installs nothing) and creates the staging
    directory as the agent. After step 4, a deploy that stops at *syncing
    staged tree* with `Permission denied` means a file in `/opt/warden` is not the `warden` user's (the
    old script chowned everything as root): check what it is, `sudo chown -R warden:warden /opt/warden`,
    deploy again. See the runbook, [Host posture and the deploy key](docs/RUNBOOK.md#host-posture-and-the-deploy-key).
  - **Host posture page (new, ADMIN).** **Host posture** (`/posture`, in the navigation) runs
    read-only checks each time it opens, as the `warden` user: plain HTTP (from the proxy's header and
    Console URL — critical); the nginx allow list (`allow all`, a whole-internet, very wide or public
    range, or no `deny all` — a warning); the certificate nginx serves (under 14 days a warning,
    expired critical); the modes of `.env` and GAM's credential files (stat only, never opened;
    group-readable a warning, world-readable critical); whether Warden's database account can
    UPDATE, DELETE or TRUNCATE the audit log (`has_table_privilege` — a warning); secret settings
    stored without `enc:v1` encryption (critical; names only, never values); host gates set in a file
    the `warden` user can write (critical; the banner's check); and the deploy script (a pre-0.1.31 one
    is a warning). Each reads OK, WARN, CRITICAL or COULD NOT CHECK — a check that cannot read its
    file, fails, or runs over 5 seconds is never OK, and a proxy that does not report the protocol is
    COULD NOT CHECK whatever Console URL says — with the fix for this install (VM or Docker). It
    does not check sudo rights, sshd or the firewall, which the `warden` user cannot read (runbook,
    *Known limitations*). It runs only when an ADMIN opens it: nothing from it reaches Needs a human or
    an email.
  - **`setup-tls.sh` refuses on a host without `/etc/warden/install.conf`** (nginx set up by hand or by
    an older installer), changing nothing: it used to fall back to the installer defaults (port 8443,
    every private network) and replace the site. Re-run `deploy/install.sh` there instead (step 5).
- **Upgrading to 0.1.32:** one additive migration, `20261208_queue_region_bulk_close`, which the
  installer — or the agent's deploy script — applies (`WardenRiskFlag` gains six nullable columns:
  `netOrg`, `netClass`, `scannedAt`, `scanVersion`, `scanWindowFrom` and `closeBatch`; two new tables,
  `WardenBulkBatch` and `WardenBulkBatchItem`; no existing row is changed); snapshot first, as above. No
  new host gate, Google scope, re-authorisation or outbound call. Two new **read-only** GAM reads, run by
  the flag auto-scan once per scanned account, with the Reports scope Warden already holds:
  `gam report user_accounts user <mailbox> start <time>` and
  `gam report token user <mailbox> start <time> event authorize`. New settings, all under **Settings →
  Sign-in risk** (ADMIN), with their defaults: *Home regions* (blank), *Offer "close scanned flags" on
  Sign-in risk (bulk close)* (off), *Bulk close: most flags per batch* (100), *only flags older than
  (days)* (7), *account scan no older than (days)* (7) and *never close flags on these mailboxes*
  (blank). **By hand, in this order:**
  1. **Nothing, to start the backlog scan.** With the flag auto-scan on (Settings → Sign-in risk), the
     first run after the upgrade starts scanning the open Investigating flags nobody ever scanned, after
     the New ones, one scan per account (*Max accounts to auto-scan per run* now counts accounts). At
     the default 25 accounts per 10-minute run, about 250 accounts take about two hours; the line under
     the Sign-in risk heading counts it down and says **Backlog drained** when nothing the scan covers is
     left (flags waiting for a person, below its minimum score, or older clean scans are listed apart and
     never counted as backlog). **Expect FOUND and held emails while it drains:** it
     reaches flags nobody has looked at, and it now also reads each account's 2-Step, recovery and
     password changes and the apps authorized since its oldest open sign-in. Someone who changed their
     own password or added a second factor since an old sign-in reads FOUND — ask them. With the
     auto-scan off, none of this runs and the line says so.
  2. **Work the alarms first:** every said-NO, hidden or ALARM verification on **Verify**, and every
     flag whose auto-scan line says FOUND, could not check, held for a person or — newly shown, in red —
     *Earlier auto-scan (before 0.1.28) found* (a finding older versions wrote and `/risk` did not show).
     The runbook's [Clear the sign-in backlog](docs/RUNBOOK.md#clear-the-sign-in-backlog-backlog-scan-and-bulk-close)
     gives the order.
  3. **Optionally, release the flags *Investigate all* made yours.** Before 0.1.32, *Investigate all*
     made whoever pressed it the owner of every flag it moved. If you hold such flags, Sign-in risk shows
     *Release N flags you hold only because of Investigate all*: it makes exactly those unowned on
     Needs a human. Nothing is closed.
  4. **Set home regions, if you want the label:** **Settings → Sign-in risk → Home regions**, up to four
     ISO 3166-2 codes (`US-CO, US-WY`), each in one of your *Home countries*. It adds a muted *home* tag
     and the *home* / *away* chips, and nothing else: it never lowers a score, skips a scan or a
     verification, or makes a flag closable. Do not add a state because a carrier or VPN lands there
     (runbook, [Home regions](docs/RUNBOOK.md#home-regions)). It is district data, so it lives only in the
     database.
  5. **Bulk close: only after the line says *Backlog drained*, and after a dry run.** It is off by default, and
     the rule can only be previewed while it is on — but a preview closes nothing. At a quiet time an
     ADMIN fills *Bulk close: never close flags on these mailboxes* (the superintendent, business
     office, payroll, HR — one full address per line), turns on *Offer "close scanned flags"*, previews
     the *Open* and *Staff* views on Sign-in risk, and reads *Will close* and *Held for a person*. If it
     is not what you expect, turn it off again; while it is on, any RESPONDER can confirm their own
     preview. Check first that the **admin-rights audit** is on and its last run succeeded: without a
     successful snapshot Workspace admins cannot be told apart, so every flag is held. Expect few flags to
     qualify at first: none until the backlog scan has read them with this version, and only sign-ins at
     least 7 days old. Turning it on also makes the auto-scan re-read clean flags whose scan is from an
     older version or about to be too old for a bulk close — a few more scans per run.

  Changes:
  - **Where a sign-in came from: the Where column and region chips.** **Needs a human** (`/queue`) gains a
    **Where (IP location)** column between Who and Owner, and Sign-in risk's network column shows the
    same: `US-CO · AS64500 Example Wireless` — the region Google gives the exit network, the ASN and its
    registered owner, which the sign-in scan now stores on each new flag (`netOrg`, `netClass`) from the
    lookup it scored with. A flag raised before 0.1.32 shows the owner from Warden's network cache, marked
    *(looked up later)*, on both pages. A hosting/VPN ASN or an anonymizer netblock adds *VPN/hosting/proxy —
    the location is the exit, not the person*; a missing location reads *no location* (amber); an OAuth grant
    *IP only — not located*; a kind with no sign-in *—*; a collapsed flag *collapsed N*. A verification's
    network and region moved here from the Who column, with the ASN and class of the sign-in it was sent for
    (read from its flag), so a relay exit in a home region still reads *VPN/hosting/proxy*. Region chips on both pages (*All*, each region, *home*, *away*,
    *no location*) are counted from every open item in the database, not the rows shown. On the queue the
    region is applied in the query, so the 300-row limit applies inside it, with *N more not shown* linking
    to `/risk` on the Open tab, oldest first, starting at the first flag the queue did not show; a **Not
    located — still open** section lists every other kind with its full count (the no-location flags are
    left out of it when *no location* is the filter: they are the list), so a filtered queue never looks
    finished. A region chip pressed while a kind with no location is chosen goes back to all kinds. The choice is never saved. Nothing reads the location to score,
    scan, verify or close. Runbook: [Where a sign-in came from](docs/RUNBOOK.md#where-a-sign-in-came-from-ip-location-and-home-regions).
  - **By person on Needs a human; group by account on Sign-in risk.** The queue opens **By person**: one
    group per account, ordered by its most urgent item, whose summary gives the count and kinds, the
    highest score, how many Google called suspicious, the regions, the oldest age, the overdue count and
    who holds them; items with no single account are under *Not tied to a person*. **One list**
    (`?view=list`) is the old flat table. *Take it*, *Release* and *Reviewed* now bring you back to the
    view you were on (source, mine, region, view) instead of jumping to the item's kind. Sign-in risk has a
    display-only **Group by account** toggle, a new **Open** tab (New and Investigating together), a **Sort**
    (highest score, oldest first, newest first) with **Next / Previous** pages past 200, and two filters the
    queue links with: `/risk?mailbox=<address>` (one account's flags; without a tab it opens **Open**, so the
    queue's *Every sign-in risk flag on this account →* shows Investigating flags too) and `/risk?id=<flag>`
    (one flag, on any tab — the queue's links reach flags outside the first page).
  - **The backlog scan (flag auto-scan version 2).** The auto-scan now takes NEW flags first, then open
    Investigating flags never scanned or still retrying (the flags *Investigate all* moved where the scan
    did not look), then — only while bulk close is on — clean flags whose scan is old. It scans each
    account once per run and writes the result to all its open flags raised before the scan; **found,
    held and could-not-check results are never written over**, and it never changes an Investigating
    flag's state or owner (auto-close still acts only on NEW). Each scan also reads, over the window from
    the account's oldest open sign-in (at most 180 days back): any 2-Step, recovery or password change is
    FOUND; an app authorized with mail or admin access not on the client-ID allow-list is FOUND, an
    allow-listed one holds the flag, a sign-in-only or unflagged one is a receipt, and Warden's own GAM
    client is ignored. A history read that fails or prints something that is not the report makes the
    scan incomplete — retried, then *could not check* — never clean. Each flag records when it was
    scanned, the scan version and where the history read began. Each run's summary adds the accounts
    scanned, how many came from the backlog and the flags updated. Older account checks on the account show
    under the flag as a *receipt, not a clean scan*. Runbook: [The backlog scan](docs/RUNBOOK.md#the-backlog-scan-flag-auto-scan-version-2).
  - **Earlier findings are shown.** A flag whose latest auto-scan entry was written before 0.1.28 showed
    nothing on `/risk`, even when that entry was a FOUND. It now reads *Earlier auto-scan (before 0.1.28)
    found: …* in the danger colour (or *did not complete*, in amber) until this version scans it again.
    After that scan the line still quotes the earlier entry, whatever the new result (clean, held,
    retrying, could not check) — and a flag that ever recorded a found or could-not-check entry is never
    closed in bulk.
  - **Close scanned flags (bulk close, new, OFF by default).** On the New, Investigating and Open tabs, a
    card *Close flags that are only a new network, ASN or region*. **Preview** (any role) checks every flag
    in the view and opens `/risk/bulk/<code>`: the flags it would close, grouped by account with every
    reason and scan receipt, and how many are held for a person by their first failing reason, each with a
    link. A flag qualifies only when every reason is a new network, ASN or region; Google did not call it
    suspicious; its ASN is known and not on the hosting/VPN list and RDAP did not call it an anonymizer; it
    has a real region; it scores below 70 and below *Auto-close only flags scoring below*; it is at least 7
    days old; its auto-scan is clean, version 2, after the sign-in, at most 7 days old and covering it, and
    no scan ever found anything on it; the account showed a second factor at least twice before the
    sign-in; nothing else is open on the account, and no grant, forward or alarming verification has
    appeared since; and the account was never a confirmed compromise, is not yours, a Warden user's, a
    Workspace admin's or on the protected list. These are code constants; the settings can only make them
    stricter. **Region is never a criterion** — a region chip only narrows what you preview. **Confirm**
    (RESPONDER or ADMIN, only the person who previewed, within 15 minutes) posts only the batch code, a
    required reason and the count typed back; inside one Serializable transaction each flag is re-checked
    and closed only if it is still exactly as previewed (*Closed X of Y; Z changed since the preview and
    stay open*). Over *most flags per batch* it refuses, never trims; a confirmed compromise is never
    touched. After a close the server draws a **second look** sample (5%, at least 2) that someone other
    than the closer records on the Benign tab before anyone can preview or confirm the next batch; an
    ADMIN may record an audited *no second person available* waiver only when nobody else holds RESPONDER
    or ADMIN. **Reopen batch** on the Benign tab moves a batch back to Investigating, owned by whoever
    reopens it (a RESPONDER their own batches, an ADMIN any), never to New; a reopened flag leaves the batch
    (its note keeps which), and so does a flag a person sets to any state, so neither a later finding nor
    the batch's Reopen ever undoes a person's one-by-one verdict. **Automatic reopen:** when the
    auto-scan finds something or cannot check, the grant watch raises a flag, the forwarding watch finds
    a new external forward, a verification ends DENIED, HIDDEN or ALARM, or the mass-mail watch flags, that
    account's flags closed in any batch in the last 90 days go back to Investigating with no owner and the
    team is emailed with the batch, its date and who closed it. For 30 days after such a close, the
    mass-mail watch also reads that account's sent mail: its per-run cap (*Most mailboxes to probe per
    run*) now takes turns, longest-unread first, so every suspect is read within a few runs (accounts with a
    new flagged grant or external forward every run). A *Release* on Needs a human counts as an owner change,
    so a bulk close waits 24 hours on a released flag too. The preview covers exactly the view, one account
    included when the page is filtered to one, and its button names the filter. Runbook: [Clear the sign-in backlog](docs/RUNBOOK.md#clear-the-sign-in-backlog-backlog-scan-and-bulk-close).
  - **"Acknowledge all" and the students card, tightened.** *Acknowledge the N flags shown on this page as
    benign* and *Clear the N student flags shown* now act only on the flags the page listed (at most
    200; the rest of the view is not touched — before, Acknowledge closed the whole view, shown or not),
    each only if it is still in the state shown. They never close a confirmed compromise, a flag someone
    else owns, or one whose auto-scan is found, held, could not check or retrying, or ever recorded a found
    or could-not-check entry; the card says beforehand how many will stay open and why. Each press is a
    recorded batch with every flag id, undone with *Reopen batch*, and covered by the automatic reopen and
    the 180-day retention floor. Neither is offered on a region-filtered view, and a post from one is
    refused: choosing a region would choose which flags are closed. RESPONDER or ADMIN.
  - **"Investigate all" no longer makes you the owner.** It still queues one account check per account
    (riskiest 50) and moves the view's New flags to Investigating, but they are owned by
    `system:bulk-investigate` — *nobody (moved by …)* on Needs a human — until someone takes one. The
    one-time release button (step 3) undoes the old behaviour; it never offers flags you took back with
    *Reopen batch*, which carry the same stamp. A released flag waits 24 hours before a bulk close may take
    it.
  - **Retention counts from the close.** *Delete reviewed-benign sign-in flags older than (days)* now
    deletes a Benign flag only when both its sign-in and its close are older than the period (a flag that
    waited weeks and was closed today is kept the full period from today), and a flag closed in any batch
    is kept at least 180 days after the close, whatever the period. Batch records and audit rows are never
    pruned.
  - **Sensitive settings changes are recorded with old and new values, and emailed.** A save that changes
    any retention period, *Risk flag threshold*, *Auto-close only flags scoring below*, *Home regions* or a
    bulk-close setting lists each as `key: before → after` in its `settings_update` audit row (protected
    mailboxes as the addresses added and removed) and emails the notification recipients; a new
    `settings_update_notice` row records whether that email went (sent, email off, or failed — a failed
    email never fails the save). "Close in bulk, then shorten retention" cannot go unseen.
  - **New audit actions:** `risk_bulk_preview`, `risk:BENIGN:bulk-novelty-scan`,
    `risk:BENIGN:bulk-ack-view`, `risk:BENIGN:bulk-students`, `risk_bulk_reopen` (a person, or
    `system:bulk-reopen` for the automatic reopen), `risk_bulk_spotcheck`, `risk_bulk_spotcheck_waived`,
    `risk_release_bulk_owned` and `settings_update_notice`. *Investigate all* still writes
    `account_check_bulk`, now saying the owner is `system:bulk-investigate`. To see them all on `/audit`,
    choose *Everything*.
- **Upgrading to 0.1.33:** nothing to do by hand — no migration, no new setting, host gate, Google
  scope, re-authorisation or outbound call, and no change to nginx, the systemd units or the deploy
  scripts. Optionally, once: open **Trust certificate**, compare its fingerprint with
  `sudo openssl x509 -noout -fingerprint -sha256 -in <the ssl_certificate file>` on the host, and send
  the other admins the link and the fingerprint. If the page shows the amber *also a certificate
  authority* warning (the installer's certificate does), install it only on Warden users' devices, or
  re-issue it as a non-CA certificate first (runbook) before any Group Policy or Admin console rollout.
  Changes:
  - **Trust this console's certificate** (`/trust`, new, every role, in the navigation above Help): the
    certificate nginx serves — name, the names it is valid for (SANs), validity, issuer (self-signed or a
    CA) and SHA-256 fingerprint, plus the SHA-1 Windows calls the Thumbprint — read each time the page
    opens; a **Download** button; and directions: check the fingerprint first (against the host, by a
    channel other than the console), Windows 11 one PC (Local Machine or Current User → Trusted Root
    Certification Authorities), many PCs by Group Policy, macOS (System keychain, Always Trust),
    Chromebooks managed in Google Admin (Devices > Networks > Certificates > Create certificate — *Add
    certificate* in older consoles — with Chromebook selected under Certificate authority; one
    certificate per file), Firefox (120 and later use the Windows/macOS store; otherwise *Allow Firefox
    to automatically trust third-party root certificates you install*, or import), then reopen the
    browser, use a name the certificate lists, and repeat after every renewal. The Group Policy and
    Chromebook steps start by checking the file's fingerprint against the host and keeping it to the
    OU that holds the devices of people who use Warden, never the top-level organization.
  - **CA warning:** when the certificate is self-signed **and** a certificate authority (`CA:TRUE` —
    true of the installer's `setup-tls.sh selfsigned` certificate), the page, its Group Policy and
    Chromebook steps and the sign-in page say so in amber: a device that trusts it will accept a
    certificate for any website signed with the console's key. Install it only on Warden users'
    devices, never fleet-wide, until it is re-issued as a non-CA certificate (runbook recipe, which now
    adds `basicConstraints=critical,CA:FALSE` and a check). **Known limitation:** `setup-tls.sh
    selfsigned` still issues a 10-year CA certificate; this release does not change the deploy scripts.
  - **CA-issued certificates** (`setup-tls.sh custom` with your own CA): devices that trust the CA need
    nothing; the download is labelled *the server certificate, for checking only*, the steps name the
    CA's root (from whoever runs it) as the file to install, and the sign-in page offers no download.
    When Safari would still refuse the certificate (valid for more than 825 days or no
    server-authentication usage — true of the installer's 10-year self-signed one), the macOS step says
    so. A certificate that cannot be read — or a site naming more than one `ssl_certificate` — is grey,
    *not available*, never green; an ADMIN is pointed to Host posture.
  - **Public download, `/api/tls/certificate`:** reachable without signing in — that exact path, GET only,
    the one new exception in the sign-in middleware — because every connection already sends this
    certificate and people meet the warning before they can sign in. It reads only the file nginx's
    `ssl_certificate` names in the site Host posture reads, and serves only the certificate blocks in it,
    re-encoded after Node parsed each one, named after the certificate's own CN (`<name>.crt`), never
    cached. It refuses a file with a private key anywhere in it, no certificate, a block that is not one
    or over 256 KB (500, *could not be served*), and answers 404 *not available on this host* when the
    file cannot be read, the site names more than one `ssl_certificate`, nginx serves plain HTTP, or on
    Docker (Caddy holds the certificate). No path or reason is ever in the answer.
  - **Sign-in page:** a small *Browser warning about this site's certificate?* link under the form opens
    the fingerprint, the download and the short directions. The form itself is unchanged.
  - **Host posture:** the TLS certificate check links to the new page.
- **Upgrading to 0.1.34:** two additive migrations, `20261209_grant_listed` (`WardenGrantFlag.listed`, default
  false, and an index) and `20261210_backlog_close` (`WardenBulkBatchItem.seenScanResult`, nullable), which the
  installer and the deploy script apply in order; no host gate, Google scope,
  re-authorisation or outbound call, and no change to nginx, the systemd units or the deploy scripts. Two new
  settings, both empty or at their floor: *Settings → OAuth grants → Service client IDs* and *Settings →
  Sign-in risk → Bulk close: wait after the client-ID allow-list is loosened (hours)* (24). **By hand, once:**
  0. **Before upgrading**, switch off *Settings → OAuth grants → Watch for new OAuth apps* (and switch it back
     on after step 1). The grant watch's first run after the upgrade would otherwise record a listed row for
     every mailbox a district service app (a Phish Alert add-on, a mail-insert app) touches — each reopening that
     mailbox's bulk-closed flags with a team email — before you have had the chance to class those apps. Nothing
     is lost: the next run re-reads from its cursor minus 3 hours.
  1. On **OAuth grants**, open the *Client-ID allow-list* card and class each allowed app. Leave every app a
     person connects themselves **public** (iPhone and Mac Mail, Outlook, Thunderbird, Aqua Mail, Samsung Email,
     OpenAI, Claude…) — Warden refuses service for these by their vendor ID (and for any app Google reports as
     installed on a device), so never class one of them service yourself. Press **Make service**
     only for apps IT installed for the whole domain — confirm each in the Admin console first (a Phish Alert
     add-on, a district-wide mail-insert add-on, your own GAM project). Then switch the grant watch back on.
     Until an app is classed service, its authorizations are recorded as listed rows on every mailbox it
     touches; each new one reopens that mailbox's bulk-closed flags. Rows recorded before the class change stop
     holding the bulk close's "grant since the sign-in" gate once the app is service (both closes read today's
     class), unless the token log called the app `NATIVE_*`.
  2. Wait out the 24 hours (or the longer wait *Settings → Sign-in risk* sets) the bulk close and the backlog
     close are refused after any app is added to the allow-list, made service, or added to *Admin-rights audit →
     App client ids to ignore in the token log*; the Sign-in risk card says when they open. Any save of *Settings
     → OAuth grants* or of the setup wizard's OAuth step, and any *Allow-list this app* / *Allow* click, in the
     24 hours before the upgrade counts too — the older records name the whole list (every save of that tab
     wrote it), so they cannot say what was added — and so does a save of the Admin-rights audit tab. Expect the
     wait right after the upgrade.
  3. **Only if you accept the risk:** on **Sign-in risk** (Open tab, no region filter), press *Preview the
     backlog close (every open flag)…* under *Close the old backlog (one-time, admin-accepted)*. Read *What you
     accept*, the *Will close* list (each flag's reasons, Google-suspicious yes/no, latest scan entry and apps)
     and *Not nominated — left open for a person* with its counts. Nothing is closed by a preview.
  4. **Confirm** within 15 minutes with a reason of at least 20 characters and the count typed back — or do
     nothing and let it expire. Undo at any time with *Reopen batch* on the Benign tab.
  5. **Work the rest per person.** On **Sign-in risk** (New, Investigating or Open tab, no region filter) press
     *Group by account*. Under each account, *Review this person* shows the scan age of its open flags, how
     many carry relay-MFA or Google-suspicious reasons and any later activity. Read the flags, ask the person or
     run *Investigate*, write what you checked and press *I reviewed this account — close these N as Benign*. A
     flag with no usable scan from the last 30 days needs the tick *I checked this account myself*. *Every
     sign-in risk flag on this account →* on Needs a human opens the same card for one person. Undo with
     *Reopen batch* on the Benign tab.
  Changes:
  - **Allow-listed public apps stay watched** (security fix). Since an app could be allow-listed, its
    authorizations were dropped, so once iOS Mail was allow-listed an intruder adding a stolen account to
    iPhone Mail left no trace. Each authorization by an allow-listed app that is not a district service app is
    now kept as a *listed* row with its address, on the new *Listed apps (watched)* tab of `/grants`: never on
    Needs a human, never emailed, never an open grant flag to the mass-mail or data-export watch, and not
    changed from the page; it counts for the bulk close's "app granted since the sign-in" gate and reopens the
    account's bulk-closed flags. Service apps are not recorded (since 0.1.36 they are kept as traces, on *District
    apps*).
  - **Every allowed client ID has a class**, public (default) or district service app, shown and switched
    (ADMIN) on the new allow-list card on `/grants`. Service is refused for a built-in list of public vendor
    clients and for any app Google reports as installed on a device (GAM `nativeApp: True`, token-log
    `NATIVE_*` — recorded by the grant watch, the flag scan and an account check's Allow). *Allowed OAuth client
    IDs* and *Service client IDs* are **watched settings**: each change is audited as the IDs added and removed
    and emailed to the notification recipients.
  - **24-hour wait after a loosening.** Adding an app to either list refuses the bulk close's preview and
    confirm (and the one-time backlog close) for 24 hours — a code floor Settings can only lengthen; removing
    one has no wait. If the change history cannot be read, they stay refused.
  - **The pages explain themselves.** Under each flag's auto-scan line on Sign-in risk, every app (client ID)
    that scan named, against today's lists: *on the client-ID allow-list since … — after this scan; sign-in flags
    are not re-checked yet*, *NOT on the client-ID allow-list — the name in allowed names never allows an app*,
    or *district app (service)*. *Allow-list this app* now says how many NEW grant flags it cleared and that it
    changes no sign-in flag. *Allowed app names* are labelled "names only — never allow an app".
  - **One-time backlog close (ADMIN, admin-accepted).** A new card on Sign-in risk, *Close the old backlog
    (one-time, admin-accepted)*, previews and closes, as ONE batch (kind `risk-backlog`), the open flags whose
    sign-in is at least 14 days old (a code constant) and whose latest complete version-2 account scan is clean
    or held: every found entry ever on the flag must be exactly the unlisted-app list form with every client ID
    allow-listed now, and a flag whose CURRENT result is FOUND is never nominated (a FOUND scan never wrote down
    which allow-listed apps were authorized after the sign-in); a held app list must have been read in full (a
    list cut at 200 characters, or an app cut at 160, is never nominated — the scan kept no longer copy), with
    no public app authorized inside the scan's window (district service apps never hold); no later
    Google-suspicious sign-in, no confirmed compromise, no other open finding on the account (another open flag
    that is FOUND, or whose held list is cut off or unreadable, holds it too), no open grant flag, no New or
    Investigating forward, no said-no verification — and **no app authorized and no forward or delegate added
    on the account after the sign-in, in any state** (a grant cleared by an allow-list click, a forward the
    intruder or a responder removed: the scanned-flag close's "since the sign-in" gate); never a Workspace
    admin's, a protected, your own or a Warden user's mailbox. A service class Google has since contradicted
    (the app reported as installed on a device) is read as public. The sign-in itself is not judged —
    Google-suspicious, relay-MFA, collapsed and VPN sign-ins are included, and the preview says so. The confirm
    is ADMIN-only, by the person who previewed, within 15 minutes,
    with the count typed back and a reason of at least 20 characters, outside the allow-list wait; it re-reads
    and re-checks every flag and closes one only if it is exactly as previewed (state, owner, scan result and
    time), never a confirmed compromise. Every closed flag reads *[backlog close B-…] one-time, admin-accepted —
    not individually reviewed: <reason>*. *Reopen batch* undoes it; the automatic reopen and the 180-day
    retention floor apply as to any bulk close. Runbook: [The one-time backlog close](docs/RUNBOOK.md#the-one-time-backlog-close-admin-accepted-0134).
  - **Acknowledge all is stricter** (and the students card). It also leaves open a flag on an account with a
    confirmed compromise (a sign-in, grant or forwarding item, ever), and one with later activity on its
    account — a later Google-suspicious sign-in, or a later open flag that is Google-suspicious, passed a
    relayable MFA challenge, involved a sensitive Gmail action or an app grant, or whose scan found something,
    was held or could not check. A flag whose account records cannot be read stays open too. The card says how
    many rows carry a relay-MFA or Google-suspicious reason and how many of those the click would close; the
    audit row records it (`strongClosed`).
  - **Per-person review card** (RESPONDER or ADMIN). *Group by account* on Sign-in risk now puts a card under
    each account: the scan age of its open flags, the relay-MFA / Google-suspicious count, later activity, and
    one close of **every** open flag on the account as Benign with a required note — offered only when the
    page shows all of them. Refused while a scan on the account is retrying, with a confirmed compromise on the
    account, a flag owned by another person, or a region filter; a flag never scanned, could not check, from an
    older scan version, scanned before the sign-in or more than 30 days ago (a code constant) needs the tick *I
    checked this account myself*. One batch (kind `risk-person`) with every id and what each showed; inside one
    transaction every open flag on the account is re-read and re-checked and each closes only if its state,
    owner, scan result, scan time and attempts are exactly as read — all or none, never a confirmed compromise.
    Each flag reads *[person review B-… by you] <note>*. *Reopen batch*, the automatic reopen and the 180-day
    retention floor apply. Needs a human's *Every sign-in risk flag on this account →* now opens that account
    grouped, on its card. Runbook: [Review one person](docs/RUNBOOK.md#review-one-person-the-per-person-review-card-0134).
  - **The automatic-reopen email** no longer says the flags were "not read by a person" (a person-review or
    Acknowledge batch was): it names the batch, when it closed and by whom. The mass-mail watch's reason for a
    mailbox with a batch-closed flag now reads "a sign-in risk flag closed in a batch in the last 30 days".
  - **Scan notes are read strictly, and written so an app name cannot forge them.** An app's display name is
    chosen by its developer: the account scan and the history read now collapse its whitespace and blank
    `( ) ; : |` before writing it into a note, and the strict FOUND and held readers never trim the end of an
    entry (a list cut inside padding an app name carried is "cut", never a short complete list), refuse
    whitespace Warden never writes, and treat a list one character short of its cut — or a held item at its
    160-character cut — as cut off. A FOUND scan also records the allow-listed apps it saw in a
    `flag_autoscan_found_held` audit row (the note never carried them).
  - **Admin-rights audit → App client ids to ignore in the token log** is now a watched setting (audited as
    IDs added and removed, emailed), an addition starts the allow-list wait, and an app being added there is
    refused when it is a public vendor app, an app allow-listed as public or one installed on a device; the flag
    auto-scan never ignores a public app whatever is stored (an ignored iOS Mail would hide the "authorized
    <time>" markers).
  - **A settings save and its audit row are one transaction**, so a client-ID list can never be loosened
    without the row the wait reads; the notice email goes after the commit.
  - **Retention:** *Delete sign-in history older than* now also prunes the grant watch's listed rows (each
    carries an IP) — never one from the last 90 days, nor one at or after the oldest open sign-in flag's
    sign-in.
  - **The native-app record** is written as a compare-and-swap (the grant watch and the flag scan can record at
    once without losing each other's IDs), and an unreadable record refuses new service classes instead of
    quietly reading as empty.
  - **An app taken off the allow-list within 3 hours of one of its authorizations** — that authorization, re-read
    by the overlapping run, now turns its listed row into a flag (queued and emailed) instead of being skipped as
    "already recorded".
  - **New audit actions:** `grant:client-class`, `risk_backlog_preview`, `risk:BENIGN:bulk-backlog`,
    `risk:BENIGN:bulk-person`, `flag_autoscan_found_held`. `grant:allowlist` and `oauth_allow` say the app was added as public.
- **Upgrading to 0.1.35:** one additive migration, `20261211_scan_record` — eight nullable `WardenRiskFlag` columns
  (`scanFindings`, `heldApps`, `heldEverClientIds`, `cleanBasis`, `rescanRequestedAt`, `rescanReason`, `rescanAuditId`,
  `rescanAttempts`) and an index on `rescanRequestedAt`, no backfill (a flag gets a record only when a version-3 scan reads
  it) — which the installer and the deploy script apply; no new setting, host gate, Google scope, re-authorisation or
  outbound host, and no change to nginx, the systemd units or the deploy scripts. The flag auto-scan makes more read-only GAM
  calls: its history reads start up to 30 days earlier, and for each public allow-listed app on a complete scan it makes at
  most one domain-wide read per run (`gam report token start <180 days ago> event authorize filter client_id==<id>
  maxactivities 1`) unless the scan's own reads or the grant watch already show that app in the domain. **By hand, once:**
  1. On **OAuth grants**, check the *Client-ID allow-list* classes: an add-on IT installed for the whole domain (a Phish
     Alert add-on, a mail-insert add-on) **service**; every mail app a person adds themselves public. From this release the
     class decides whether an app holds a sign-in flag.
  2. **Before pressing anything, decide about auto-close.** With *Settings → Sign-in risk → Auto-close flags whose scan is
     clean* on, a NEW flag a re-check turns clean on *basis none or service* (a flag held only by a district add-on, say)
     is then auto-closed like any clean flag whose reasons are all low-severity (audit `flag_autoclose_clean`; reopen one
     from the Benign tab). Turn auto-close off first if you want to read them.
  3. On **Sign-in risk** (New, Investigating or Open tab), an ADMIN presses **Re-check all open FOUND/HELD flags** once. The
     button only queues — no state, owner or result changes — for the accounts the auto-scan reaches (staff only unless
     *Auto-scan student accounts too* is on), and is audited (`risk_recheck_all`). The re-checks it queues judge each flag
     again (step 2 says what that can close).
  4. **Check once that the domain-wide read works** (0.1.35 could not try it on a live tenant):
     `gam report token start <ISO date 180 days ago> event authorize filter "client_id==<iOS Mail client ID>" maxactivities 1`
     must print one row naming that client ID. A row naming another client means GAM ignored the filter: every public app
     is then *unknown* and keeps holding (fail closed), and the scheduler log says *answer could not be used*.
  5. **Wait for the queue.** The *Re-check queue* card shows how many are left, how many are still inside 24 hours of their
     sign-in, and an ETA at the auto-scan's pace (new flags go first). Expect FOUND emails where a re-check finds something
     new. If a public app never turns *basis prior* anywhere, re-run the check in step 4.
  6. Recommended: the one-time canary in the runbook (*Re-check found and held flags*) — add a test account to iPhone Mail
     and Mac Mail on a district device and check the token log shows those authorizations; the timing test rests on it.
     Keep the OAuth grant watch on: it is what catches an authorization Google logged late (runbook, same section).
  7. **After the cool-off** (since 0.1.38 an app added or made service holds only the flags whose scan saw it, for 24 hours;
     a key watch or network change still holds the whole close), run the backlog preview again
     (*Preview the backlog close (every open flag)…*). Flags held for *held list cut off* or *a FOUND scan never wrote down …*
     are judged on their new records now; read *Not nominated* before confirming anything.
  Changes:
  - **Structured scan record (scan version 3).** Every flag auto-scan result — clean, held, found, retrying, could not
    check — also writes a record on the flag, never cut: which reads completed and this flag's own history window (from the
    earlier of 30 days before its sign-in and the oldest open flag on the account, at most 180 days back; a clamped window
    never proves a public app's token predates the sign-in, and the backlog close holds every clamped flag); every finding
    with its kind, client IDs and source; every allow-listed app seen, with its class then, a token now or its first and
    last authorization, how many, and the networks (receipts only, never evidence); every app authorization the read saw,
    listed or not, ignored or not; and every client ID ever held or found on the flag, so a revoked token still counts (a
    list that cannot be read, or one over its cap, keeps every later record cut). Findings still count from the oldest open
    sign-in, as before: the extra days only time the allow-listed apps. The notes stay the human record. The account scan
    and the history read compare the client-ID allow-list without `.apps.googleusercontent.com` and ignoring case, and
    *App client ids to ignore* never hides an app Google reports as installed on a device.
  - **Per-flag verdict.** A complete scan that found nothing is judged for each flag against its own sign-in, over every
    client ID ever held or found on it: a district service app never holds (clean, *basis service*); a public app stops
    holding only when the whole account and both history reports were read, the window reaches 30 days before the sign-in
    (or the oldest open flag) unclamped, the read was 24+ hours after the sign-in, the client has no authorization in that
    span, and Google has logged that client in the domain in 180 days (clean, *basis prior*). Anything else is held. The
    apps older found or held entries in the notes named are judged on every scan too. Auto-close and a verification close
    only on *basis none or service* (re-read against today's classes), never a flag whose notes ever recorded a finding;
    *prior* is never closed automatically. *Acknowledge all* and the students card leave *prior* (and any basis that no
    longer holds today) for a person; the scanned-flag close takes a clean of any basis while what made it clean still holds
    against today's lists. A verification's closing scan no longer holds on a district service app. A held line says *can
    add mail, cannot read it* for an app that can only add mail. Every scan write is conditional on the flag still being
    open, so a responder's confirm or close made while the account is read is never written over. The auto-close pass
    re-reads the client-ID lists first, and closes nothing scanned in a run during which they changed.
  - **Re-checks of found and held flags.** *Allow-list this app* (OAuth grants), *Allow* (account check) and *Make service
    / Make public* queue a fresh check of the open found or held flags that named the app and of every held flag — never a
    close: *N sign-in flags queued for a fresh check; none closed*. The new ADMIN card *Re-check queue* on Sign-in risk
    shows the queue and an ETA and carries *Re-check all open FOUND/HELD flags*. The auto-scan re-checks after new flags,
    from the same budget, each flag 24+ hours past its sign-in: any finding → FOUND (emailed; bulk-closed flags reopen);
    incomplete → no change (3 attempts, then the request is dropped with a note); complete → the verdict above, and a found
    flag only when its earlier findings named nothing but apps listed now (the entry stays in its notes, so the
    scanned-flag close, *Acknowledge all* and auto-close still refuse it). A flag held by a read less than 24 hours after
    its sign-in (every new flag's first scan) queues its own re-check for when the 24 hours have passed.
  - **The backlog close reads the record** (rule `backlog@2`). A flag whose latest scan is version 3 is judged on its
    record, not its notes: complete, uncut and unclamped; every finding an app not listed then and listed now; every app
    ever held or found a service app, or public with the timing proof for that flag (run again against the oldest flag
    open on the account now); earlier found entries only when the record saw every app they named. A version-3 FOUND can
    be nominated only when everything it found is a service app now. New reasons a flag is not nominated: *a version-3
    scan record that cannot prove anything*, *an earlier FOUND entry naming an app the latest scan never saw*, *a public
    app whose token the latest scan could not show predates the sign-in*. Version-2 flags are judged exactly as in 0.1.34.
  - **Sign-in risk explains itself from the record.** Under a version-3 flag each app shows its class, a token now or
    when it was authorized relative to the sign-in, and *basis "service"*, *basis "prior"* or why it holds; a clean flag
    says *Clean because: …*; a queued flag says *re-check queued …* or *re-checking …*. The backlog preview's app lines
    read the record too. The 0.1.34 line *sign-in flags are not re-checked yet (coming)* is gone.
  - **Known limit, accepted with the timing test:** an intruder who added a stolen account to a public mail client more
    than 30 days before the sign-in, through a sign-in that was never flagged or was already closed, reads as the owner's
    token. The 30 days and 24 hours are code constants in this release (no setting lengthens them). An authorization
    Google logs late, just before the re-check's read, is caught by the OAuth grant watch's listed rows, and the backlog
    close waits until the read is 24 hours old before relying on it. Runbook: [Re-check found and held flags](docs/RUNBOOK.md#re-check-found-and-held-flags-0135).
  - **New audit actions:** `risk_recheck_queue`, `risk_recheck_all`, `flag_recheck`.
- **Upgrading to 0.1.36:** one additive migration, `20261212_key_watch` — a new table `WardenGrantTrace` (the
  district-app trace) and one nullable column `WardenGrantFlag.keyAlarm` with its index; no row is changed and
  nothing is backfilled — which the installer and the deploy script apply. No new host gate, outbound host or Google
  scope, and no change to nginx, the systemd units or the deploy scripts. What changes on the box:
  - **A new scheduled job, the key watch (`keywatch`), ON by default, every 15 minutes** (*Settings → Key watch*;
    5–60 minutes; it can only be stopped by its switch, which is audited and emailed). It is read-only toward Google.
    Each run makes one filtered token-log read per district key —
    `gam report token start <that key's last recorded read − 3 h> event authorize filter client_id==<id>`, all
    domains (two reads for an OAuth client: with and without `.apps.googleusercontent.com`; a longer stretch in reads
    of 4 hours, each split in half again if it is too large) — and **once a day** `gam show sakeys` (the keys of
    Warden's own service account, read with that account's own credentials). Each key keeps its own place in the
    log, so a key whose reads fail holds back only itself. `scripts/scan-keys.ts --dry-run` makes the same reads
    for the last day and only prints what it found.
  - **The scheduler now opens Warden's GAM key files.** To know which keys are Warden's own, the key watch reads
    `oauth2service.json` and `client_secrets.json` in GAM's config directory, looked for where GAM looks (`$GAMCFGDIR`,
    else the warden user's `~/.gam`, then `/var/lib/warden/.gam`) with a strict reader that keeps only the service account's `client_id`,
    GAM's OAuth `client_id`, and 16-hex hashes of `private_key_id` and of the account's address (in the
    `own_gam_keys` settings row). The **private key** is parsed in memory with the rest of the JSON and dropped: it is
    never logged, stored, returned or put in an error message, and a file over 64 KB or not a regular file is not
    read. The console (warden-web) and Host posture still never open a key file.
  - **Service apps are recorded again, as traces.** The OAuth grant watch used to drop every authorization by an
    app classed service; it now keeps one row per app, mailbox and day (*OAuth grants → District apps*) — a few
    thousand rows a day on a district of this size, so *Settings → Data retention → Delete district-app traces older
    than* defaults to **180** days (never fewer than 30; 0 keeps them), unlike the other retention settings.

  **Before you deploy — the district network.** Until you list prefixes under *Key watch*, the key watch's
  **district network** is *Settings → Sign-in risk → District egress IP prefix*: the start of the district's public
  address as Google sees it, ending in a dot (`203.0.113.` for a /24), or one whole address (that address only).
  It is matched as an address range, so it must cover every way the Warden box reaches Google. What a wrong one does:
  - **A value the key watch cannot use** (no trailing dot, CIDR, a private range) or none at all: every use is
    *unchecked*, nothing can alarm, and the key watch job shows as **failing** until one is set.
  - **None of Warden's own uses come from it** (typical of a cloud or Docker host, or a box on another line): the key
    watch raises **one** critical notice (*egress mismatch*, naming the networks Warden was seen from), keeps those
    uses as unchecked traces and fails the job until you list the right prefixes under *Key watch*. This guard only
    applies while *Key watch* lists no prefix.
  - **It misses one of the district's ways out** (a second line, the box's IPv6 prefix on a dual-stack host), or a
    *Key watch* list is wrong: every routine use of Warden's own key from that way out is an **ALARM** — one new
    alarm row per mailbox Warden touched since the last run, **every run** (on ~1,400 staff mailboxes, about 350
    rows a run), never pruned, each emailed. Each new alarm also **reopens its mailbox's bulk-closed sign-in
    flags** to Investigating (undoing recent bulk and backlog closes), and the alarms are open grant flags on the
    queue and in the mass-mail watch's rotation (never corroboration for an automatic suspension). The *Key watch*
    suggestion card does not help here: it lists only networks already inside the district network. To recover:
    confirm the network, add it under *Key watch → District network*, then close that key's alarms with **Benign
    all** on *OAuth grants* (the per-app state buttons). A Benign alarm whose address is now inside the district
    network no longer holds the bulk close or the backlog close; *Reopen batch* restores any batch you want back.

  **If the Warden box may not leave through the sign-in prefix** (a cloud or Docker host, IPv6), set *Settings →
  Key watch → District network* in the first minutes after the upgrade, before the second key-watch run.

  **By hand, once:**
  0. **Measure first (before you deploy, on the current version).** As the warden user, read the last day of Warden's
     own key, with its service account's numeric `client_id` (printed alone, without the rest of the key file, by
     `sudo -u warden -H python3 -c 'import json;print(json.load(open("/var/lib/warden/.gam/oauth2service.json"))["client_id"])'`):
     `sudo -u warden -H /opt/gam7/gam report token start <ISO time 24 hours ago> event authorize filter client_id==<client_id>`
     — every `ipAddress` must be inside the district network above (IPv6 included). After deploying,
     `npx tsx scripts/scan-keys.ts --dry-run` (as the warden user, from the app directory) prints the same per key
     and per network for every district key, writing nothing. A **hand run without `--dry-run` is a live run**: it
     records alarms, emails and reopens flags like the scheduled one.
  1. **Check the key inventory works on your install:** `sudo -u warden -H /opt/gam7/gam show sakeys` (Docker:
     `docker compose run --rm warden shell -c "/opt/gam7/gam show sakeys"`) lists the service account's keys and
     marks one `usedToAuthenticateThisRequest: True`. If it fails, Host posture shows *Warden's own GAM key* as
     COULD NOT CHECK (the inventory is never read as fine); after 48 hours without a good read the key watch job
     fails (the watchdog emails) — the rest of the key watch still works meanwhile.
  2. **Set the district network** (*Settings → Key watch → District network*): every public address prefix the
     Warden box and the district's GAM machines leave by — a second provider, a backup line, the IPv6 /48 on a
     dual-stack host. The same tab lists *Networks Warden's own key was seen from* in the last 24 hours, but only
     networks already **inside** the district network (or every network when none is set, or during an egress
     mismatch): a way out you missed shows up as **alarms**, or in the dry run — never as a suggestion. Confirm each
     network with your network team before you enter it.
  3. **List the district's other keys** under *Other district keys*: above all an admin workstation's GAM service
     account — its numeric `client_id` (in that machine's `oauth2service.json`). Its uses from the district network
     then never hold sign-in flags; its uses from anywhere else alarm. That GAM's **OAuth client** is usually reported
     by Google as an app installed on a device (a *Desktop* client whose secret is not secret: anyone can put their
     own account through its consent screen), and Settings refuses those; one it accepts is watched for uses from
     outside the network only — its uses from inside still go through the OAuth grant watch and hold sign-in flags as
     before. For a key nobody should use unannounced, also put it on *Alert on every use* (every use is then emailed,
     one line per key, mailbox and day). Warden's own keys are read from its key file and refused there.
  4. **Open Host posture → Warden's own GAM key** after the first runs. OK means one user-managed key, the one Warden
     uses, recent, every use from the district network. A WARN for a key older than 180 days (*Settings → Key watch →
     Warn when Warden's key is older than*) or for extra user-managed keys: rotate it and delete the others — GAM's
     *rotate sakey* and *delete sakeys* commands; see GAM's documentation for your version for their options, try
     them on a non-production project first, then the setup wizard's *Save & test GAM*. Runbook:
     [10. A district Google key used from outside the district network](docs/RUNBOOK.md#10-a-district-google-key-used-from-outside-the-district-network-key-watch).
  5. **Expect the bulk-close wait** after steps 2 and 3: any change to the district network or the district keys
     starts the 24-hour cool-off, like an allow-list addition.

  Changes:
  - **Key-watch alarms.** A district key — Warden's own GAM keys, or one under *Other district keys* — used from
    outside the district network, or with no IP address in the token log, is an ALARM: an ordinary open grant flag
    on that mailbox (*District key used from outside the district network — …*, naming the key by app name **and**
    client ID, the time, the address and the network expected), emailed at once with "ALARM:" in the subject whatever
    *Email when a new grant is flagged* says, never repeat-suppressed. It is on Needs a human and holds the bulk close
    and the backlog close on that mailbox even when its app is classed service; **allow-listing never clears one**.
    A use from the district network is a trace. A new key on Warden's service account that Warden is not using, a
    key file that now belongs to another project, a rotation and an unread gap are notices, audited
    (`key_watch_notice`) and emailed.
  - **OAuth grants → District apps** (new tab, read-only): per app, last use, mailboxes over 1, 7 and 30 days, uses,
    networks and whether a district key's uses were checked; per-mailbox drill-down and a mailbox search. The
    client-ID allow-list card shows when each app was last used and which entry is Warden's own key.
  - **The flag auto-scan judges district keys by where they were used.** With a district network set, a district
    **service account's** authorizations from it are set aside (a receipt; they never hold the flag); an **OAuth
    client's** (GAM's admin client included) take the ordinary path, because anyone can consent to one. Any district
    key's authorizations from outside the network, or with no IP, are the FOUND finding *DISTRICT KEY USED FROM
    OUTSIDE THE DISTRICT NETWORK SINCE …* — even for a key on *App client ids to ignore*. The backlog close holds the
    finding, and any key-watch alarm since the sign-in, under *bl-district-key* (rule `backlog@3`); an alarm closed
    Benign whose address has since been added to the district network no longer holds.
  - **The OAuth grant watch** leaves the uses of the district's **service-account** keys to the key watch while it is
    on; an OAuth client's uses, and anything the token log calls an app on a device, are judged as before.
  - **Break-glass accounts (admin activity watch):** the ignore list and Warden's own service account acting on one
    are routine only from the district network; from outside it — or an *authorize* with no IP — it is critical, as
    is any other district key used that way and GAM's admin OAuth client wherever it is used from. Warden's other
    token events with no IP (activity, request) stay routine.
  - **Neither the data-export watch nor the mass-mail watch treats an alarm as evidence about the account:** an
    alarm never corroborates an automatic suspension, and alarmed mailboxes rotate through a fifth of the mass-mail
    watch's slots instead of crowding out the sign-in suspects.
  - **The bulk-close cool-off also starts** on any change to *Key watch → District network* or *Other district keys*
    (an addition or a removal), any change to *Sign-in risk → District egress IP prefix* (now audited with its old
    and new value and emailed), and turning the key watch off. *Alert on every use* is audited and emailed but starts
    no wait. *Watch for new OAuth apps* and *Check for new OAuth grants every* are now audited and emailed too.
  - **Sign-in risk:** during the cool-off the bulk-close and backlog-close buttons stay on their cards, greyed out,
    with *Available at <time>* (or *Unavailable* when the record of changes cannot be read). The backlog preview
    names the apps behind each hold: *held by <name> (<client ID>) on N*.
  - **Host posture → Warden's own GAM key** (new check, database only): CRITICAL on an open key-watch alarm or an
    unexpected key; WARN on extra keys, an old key, no district network, the watch off or late, Warden's keys not
    read (or GAM's OAuth client not re-read), or the key GAM used for the inventory not being the key file the watch
    read; COULD NOT CHECK until the watch has run.
  - **Key watch notices** (audited `key_watch_notice`, emailed): a different project or OAuth client in the key file
    (critical), a rotation (high), a new key on the service account Warden is not using (critical), the key in use
    changing (high), the key file not being the key GAM uses (high), an egress mismatch (critical), and a stretch
    over 7 days a key was not read (high). Each is queued for its email when it is recorded, so a later failure in
    the same run cannot lose it.
  - **Known limits:** the egress check cannot see misuse from inside the district network or from the Warden box
    itself (0.1.37's run ledger narrows the first); a district network that misses a way out makes one alarm per
    mailbox per run until it is fixed (above). Whether a refresh-token use of GAM's admin OAuth client writes an
    *authorize* event has not been verified: if it does not, a stolen `oauth2.txt` used elsewhere is not seen by the
    key watch (the service-account key, which every Warden job uses, is). Runbook §10 has the details and the
    response steps.
- **Upgrading to 0.1.37:** one additive migration, `20261213_gam_ledger` — two new tables, `WardenGamRun` and
  `WardenGamRunEnd` (the GAM run ledger), and one column `WardenGrantTrace.unledgered` (default 0); no row is changed
  and nothing is backfilled — which the installer and the deploy script apply. No new host gate, outbound host or
  Google scope, and no change to nginx, the systemd units or the deploy scripts. What changes on the box:
  - **Every GAM command Warden runs is recorded first** (*GAM runs*, `/gam-runs`, ADMIN): a start row before GAM
    starts and an end row when it ends. **If the start row cannot be written, GAM does not run** and the job, page or
    scheduled run that wanted it fails — a database that is down or read-only now stops GAM too. A run whose process
    died with no end is marked abandoned at the first scheduler pass (or worker start) after its kill timer plus 10
    minutes; until then *GAM runs* shows it as running. A scheduler stopped by systemd, or `npm run gam` stopped with
    Ctrl-C or a closed session, stops GAM and records the end before it exits.
  - **GAM runs with a minimal environment**: `PATH`, `HOME`, the user, locale and time zone, `TMPDIR`, GAM's own
    variables (`GAM*`, `OAUTHFILE`, `CLIENTSECRETS`, `OAUTHSERVICEFILE`) and the proxy and CA variables
    (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `ALL_PROXY`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`,
    `CURL_CA_BUNDLE`) — never `DATABASE_URL`, `SESSION_SECRET`, `WARDEN_MASTER_KEY`, mail or AI settings. A GAM that
    needs another variable (a proxy set some other way) fails loudly: tell us which.
  - **Every GAM run has a kill timer** (up to two hours); four kinds had none (the sign-in log read, the Gmail
    delivery log read, the mass-mail watch's sent-mail read, `gam-check`'s version check). The by-hand scripts no
    longer block while GAM runs, and the student-VPN job no longer treats a failed directory read as "no OU" (it
    skips that student, counts it and fails the run).
  - **GAM refuses argument shapes the ledger cannot describe** (`all users`, OU, group, file or CSV targets, `batch`,
    `config`, `todrive`, `showsecret`, a password typed into `update user`, a domain-wide change, a list of more than
    500 mailboxes) before it starts. Warden never builds these. **If your host raised `WARDEN_SWEEP_MAX_MAILBOXES`
    above 500, it is now held to 500**: the scope page and the sweep gate refuse a sweep over 500 mailboxes up front
    (split it), and the drop-in value should be lowered to match.
  - **The key watch reconciles Warden's own key against the ledger** (*Settings → Key watch → Unledgered use of
    Warden's key*, default **measure**): every use of Warden's own service-account key from the district network must
    match a GAM run Warden recorded on that mailbox at that time (two minutes either side), and each run explains at
    most 2 uses per mailbox per hour it ran (GAM fetches one token per mailbox per run) — so the half-hourly report
    walk or the 5-minute Alert Center read cannot hide a stolen key's uses in their windows. In *measure* the uses no
    run explains are counted (*GAM runs*, top; *OAuth grants → District apps*, last column) and never alarmed. Once a
    day it runs `gam oauth info` (read-only, ledgered) to learn which account Alert Center runs act as; while the
    latest such read failed, Alert Center runs explain nothing (their uses show as unexplained, never the reverse).
    In alarm mode, unexplained uses that look systemic — most just outside a run's window (the box clock is off), or
    on more than 25 mailboxes or over 20% of one read — are ONE critical notice instead of an alarm per mailbox.
  - **By-hand GAM scripts now need the database** (they record their runs first). Every documented step already runs
    them after the install has set the database up.

  **By hand:**
  1. **Run GAM on the box through Warden** from now on: `npm run gam -- <GAM arguments>` (*Day to day*, below). Tell
     everyone who uses the warden account: a raw GAM command still works, but shows as a use no run explains.
  2. **Leave the mode on measure for at least 7 days.** Then open **Host posture → GAM run ledger**: when it says the
     last 7 full days were read in full, had uses, and had no unexplained one, switch *Settings → Key watch → Unledgered use of Warden's key* to
     **alarm** (recorded and emailed; moving it back down starts the bulk-close wait). Before that, explain each use
     *GAM runs* lists as unexplained — a GAM command typed by hand, `deploy/gam-setup.sh` run again, another tool on
     the box using Warden's key file, the box's clock — runbook
     [11. A use of Warden's own key that no GAM run explains](docs/RUNBOOK.md#11-a-use-of-wardens-own-key-that-no-gam-run-explains-gam-run-ledger).
  3. **Optional — lock the ledger like the audit table** (root, once): the recipe is in that runbook section. The
     ledger is a tripwire, not tamper-proof: code running as the warden user can still write a forged run.

  Changes:
  - **GAM runs** (`/gam-runs`, new, ADMIN only): every run, newest first, with its role, caller, job, person, target,
    whether it changes Google, how it ended and its arguments; filters for role, caller, mailbox (a full address, or
    part of a domain), changes only, failed and abandoned; the reconcile's daily counts, its last unexplained uses and
    (in measure mode) whether switching to alarm is safe. A job's page lists that job's newest 500 runs (and says when
    there are more). Linked from the Jobs page, Host posture and the navigation.
  - **Key-watch alarm `unledgered`** (alarm mode only): *Warden's own key used on the district network with no GAM run
    to explain it — …*, one per mailbox per read, emailed at once ("ALARM: …'s own key was used from the district
    network with no … GAM run to explain it"). Like a no-IP alarm it holds the bulk close and the backlog close on its
    mailbox whatever its state; the hold says it was a use from inside the district network (never "from outside").
    *Key watch notice `unledgered-systemic`* (critical, alarm mode): many unexplained uses at once, told once a day
    while it lasts, with no alarm per mailbox; the bulk close and the backlog close still hold every flag on each of
    those mailboxes signed in before the use (from the *No GAM run to explain* count on OAuth grants → District apps).
    Uses left over inside a run's own window (more than the run's allowance) are never read as the clock-skew signature.
  - **Host posture → GAM run ledger** (new check, database only): CRITICAL on an open unledgered alarm; WARN in measure
    mode (with the counts and whether switching is safe), off, the key watch off, a run of the last 24 hours with no
    context or abandoned, or the GAM admin account unknown. *Warden's own GAM key* now counts only the alarms about
    uses from outside the district network.
  - **New settings:** *Key watch → Unledgered use of Warden's key* (measure, alarm, off; watched) and *Data retention →
    Delete GAM run ledger rows older than* (90 days, 14–400; the rows hold mailbox lists and queries, so they are
    pruned with the other personal data).
  - **`npm run gam`** (`scripts/gam.ts`): the by-hand GAM wrapper above. A command that changes mail or accounts needs
    `--changes`, writes an audit row (`gam_by_hand`) before GAM starts and emails the notification recipients;
    `trash messages` needs `max_to_trash`. `--as` is recorded beside the real sudo account (`pat (sudo lee)`).
  - **Job timeout is 60–7200 seconds** (*Settings → Google Workspace*): every GAM run stops at two hours, so Settings
    now refuses a longer timeout (a stored one above 7200 is cut to 7200, and job messages name 7200). It also bounds
    the scheduled quarantine pull and the sign-in scan's login report.

  Also changed (behaviour you may notice):
  - **A removal on `/forwarding` or a job page is "already gone" only on GAM's own word.** Before, Warden's own error
    text (a database error, a refused GAM path) could match "not found" and a failed removal was reported as done.
  - **A report body that did not fetch in full is not stored**, and is fetched again next run (before, the part it
    printed was kept for good). A body fetch that cannot start (no ledger row) no longer stops the ingest.
  - **The mass-mail watch's reads** now have a 2-minute timeout and are retried twice on a transient Google error.
  - **`gam-check` and `preflight` now FAIL** on a GAM run that was killed, timed out or exited non-zero (`gam version`,
    `gam info domain`) — they used to pass some of those. Scripts that read their exit codes see the change.
  - **The quarantine pull and the sign-in log read have kill timers** (Job timeout). The one-time
    `scripts/backfill-logins.ts` read is stopped after 2 hours (it had none; a few months of sign-ins take far less).
  - **Account checks**: GAM gets no stdin, and an output over 400 MB is an INCONCLUSIVE check rather than a crash.
  - **Every by-hand script accepts `--as <name>`** (recorded in the ledger beside the sudo account).
  - **Readiness never counts a day the key watch could not read**: a failed token-log read is not "a day read in full",
    and seven days with no use at all is "not ready".
- **Upgrading to 0.1.38** ("judge like a person"): no migration — the new data lives in the existing scan-record column
  as optional fields, and records written before 0.1.38 read exactly as before. No new host gate, outbound host or Google
  scope. **After deploying, press _Re-check all open FOUND/HELD flags_ once** (Sign-in risk, ADMIN): nothing changes on
  its own — the new rules apply to an open flag only when its account is scanned again. What changes:
  - **An app authorized before the sign-in is not a finding for that flag** (P1). For each app a flag's scan would report
    (an app not on the client-ID allow-list holding a token or authorized since the sign-in, or a public allow-listed app
    the timing rule would hold), Warden reads Google's token log back the full 180 days it keeps: no authorization of it
    from 24 hours before the sign-in on — the token older than the log, or last authorized earlier, and any
    authorization in the 30 days before that from a known network — is *PROVEN-PRIOR*; every authorization since 24 hours
    before the sign-in from a **known network for the user** is *REAUTH-KNOWN*. A known network is the district network
    (Key watch's egress prefixes and the district IP prefix) or a /24 (IPv6 /48) the user signed in from successfully at
    least twice in the 30 days before the sign-in — never the flagged sign-in's own block or, when the flag says *New ASN*,
    that ASN. An authorization with no IP, from the flagged network, from a new network, or a read that did not complete
    (or came less than 24 hours after the sign-in) is still a finding, and so is every app on a flag whose sign-in is
    older than about 150 days (the 180-day log no longer reaches 30 days before it). A token with no authorization
    anywhere in the log clears only when Google logs that app somewhere in the domain (a deliberate deviation from the
    spec's wording, decision D1: otherwise "none in the log" proves nothing) — an app nobody in the domain authorized in
    180 days, often one an admin installed for everyone, stays a finding: class it service on `/grants` if IT installed
    it, or read the flags and use *Close selected as benign*. Such an app is a receipt in the flag's record and on
    `/risk`, the flag is clean (*basis prior*), and *prior* now closes like *service*: auto-close, a verification
    all-clear, the scanned-flag bulk close, *Acknowledge all* and the backlog close all take it, with every other gate
    unchanged (auto-close and a verification only once the read behind it is a day old; the bulk and backlog closes
    wait that day only for an app that passes on its receipt alone; *Acknowledge all*, where a person reads the rows,
    does not wait). The auto-close of *prior* also reads the account's OAuth grant rows: it closes only when the grant
    monitor (*Settings → OAuth grants → Watch for new OAuth apps*) has read the token log a day past the scan's read and
    every authorization on the account since the sign-in is one the scan judged — **with the grant monitor off,
    *prior* never auto-closes** (the bulk close, the backlog close or a person decides). A grant row passes the bulk
    and backlog closes' *granted since the sign-in* gate only when it is an authorization the scan record judged (same
    app, same second, same IP), never a row of an app held from before dated within a day of the sign-in or later:
    Google logs token events late, and a row just before the read may be one the read never saw.
    OAuth grants is unchanged: an unlisted app there is still a policy matter.
  - **A complete newer scan re-judges older findings** (P2). An earlier *FOUND* entry — the pre-0.1.28 *(N distinct —
    review the apps)* count, or an app list (per client ID), or account changes all read again and found remediation — no
    longer keeps a flag found when a complete version-3 scan covering the sign-in re-judged it from the token log (the
    old count only when every app authorized from 30 days before the sign-in on has a receipt); the scan record says
    *superseded by the v3 scan of …* and the note text is kept. **Putting an app on the allow-list or the service list
    never supersedes an entry**: a re-check may move the result as before, but the entry stands and no automatic or
    evidence-gated close takes the flag (a person does). Forwarding, filters, delegates, a district key and *could not
    check* are never re-judged. A re-checked FOUND flag stays FOUND only when an earlier entry genuinely cannot be
    re-judged, and its note names that entry and why. Each scan also judges the account's findings against its
    bulk-closed and person-dismissed flags (90-day reopen window) and reopens them on a finding for any of them.
  - **Account-security changes are attributed** (P3). A password, 2-Step or recovery change since the sign-in is IT
    remediation when the admin log shows an admin other than the user made it (one read-only `gam report admin user <mb>`
    per account with a change; turning 2-Step off or changing a recovery email or phone counts only from the district
    network; a change the report says the user made, or one from the flagged block, is never IT's; *change password at
    next sign-in* pairs with nothing), or user remediation when the user changed their password or added 2-Step from a
    known network (a recovery change only from the district network). Anything else — 2-Step turned off by the user, any
    change with no IP (even one beside an admin's reset), the flagged or a new network — is still a finding.
  - **The history reads start 180 days back** for every scanned account (Google's limit), so the token read returns more
    rows and has its own 5-minute timeout. After the first runs, check the slowest `report token` runs on **GAM runs**
    (`/gam-runs`): a read killed at the timeout is an incomplete scan (retried, never clean).
  - **Re-check all** also queues open clean flags on *basis prior*; a found flag read within a day of its sign-in whose
    only findings are apps queues its own re-check for a day later.
  - **Close selected as benign** (P4, Sign-in risk, ADMIN only): a checkbox on every open flag, *Select all on this
    page*, *Select old and clean* (sign-ins 14+ days old, no earlier entry still standing, clean or held, or found only
    for apps on the allow-list today — it only ticks boxes) and *Clear*. *Review* writes an unconfirmed batch (kind
    `risk-person-dismiss`, 15 minutes) and opens a confirm view: the count, the people, every selected flag that still
    carries something (found, held, could not check, retrying, never scanned, an earlier entry standing, a basis that
    no longer holds, a Google-suspicious or relayable-MFA sign-in — you tick that you read them) and every refusal.
    **Refused even for an ADMIN:** an account with a confirmed compromise ever, a key-watch alarm (unless closed Benign
    and now on the district network), a DENIED, HIDDEN or failed verification or one Warden closed ALARM or REVIEW, a
    flag another person owns. "Confirmed ever" includes a sign-in flag the audit log shows was ever confirmed. At most 250 per
    action (more is refused, never trimmed), a note of 10 to 500 characters, never on a region view; only the person
    who previewed confirms. One transaction re-reads each flag and closes it only if it is exactly as previewed. **Not
    held by the allow-list cool-off** — it is recorded instead: one batch with every id, a `risk:BENIGN:person-batch`
    audit row per flag and a `risk_person_dismiss` summary, and an email to the notification recipients (its own
    `risk_person_dismiss_notice` row says whether it went). Undo with *Reopen batch* or per flag; the automatic reopen
    and the 180-day bulk-close retention apply. Runbook: *Close selected flags as benign*.
  - **The cool-off holds only what the change affects** (P5). An app added to the client-ID allow-list or made a
    district service app no longer freezes every bulk and backlog close for 24 hours: only the flags whose scan saw
    that app wait (fail closed: a flag whose held list or record cannot be read counts; an app its record judged not a
    finding for the sign-in does not), and a grant row of that app after a flag's sign-in does not pass as a district
    service app until the wait is over; each preview names the app and when they are released, and the cards on Sign-in
    risk say how many each app holds. Key watch and network changes (district network, other district keys, the
    district IP prefix, the watch off, the run ledger's mode down), an app added to the admin audit's ignore list and
    any list change Warden cannot read app by app still hold the whole close, greyed out with *Available at* — and so
    do more than 5,000 list changes inside the wait (more than Warden reads: an earlier addition could be pushed out).
  - Code constants (documented, not settings): 24 hours (the margin around the sign-in), 180 days (the token log read),
    30 days (the known-network look-back), 250 flags per person dismiss, 10 characters for its note.
- **Change the port, networks or certificate:** re-run the installer; it offers your current
  answers as defaults. For TLS alone (only on a host with `/etc/warden/install.conf` — without it
  `setup-tls.sh` refuses, since it would replace a hand-made nginx site with the installer defaults;
  re-run the installer there):
  - `sudo ./deploy/setup-tls.sh selfsigned [name]`
  - `sudo ./deploy/setup-tls.sh custom fullchain.pem privkey.pem`

  Run both as root from your checkout, not from `/opt/warden` (the `warden` user can write that
  copy). Since 0.1.31 a deploy agent cannot run `setup-tls.sh`; **Host posture** (`/posture`) shows
  plain HTTP as critical and an expiring certificate as a warning.
- **Trusting a self-signed certificate:** browsers warn about the installer's self-signed
  certificate until each device trusts it — and people who click through it every day will click
  through the one an attacker's proxy shows. Send the other admins to **Trust certificate** (`/trust`)
  or the link under the sign-in form: the download, the fingerprint and the steps for Windows (one PC
  or Group Policy), macOS, managed Chromebooks and Firefox. Check the fingerprint against the host
  first, `sudo openssl x509 -noout -fingerprint -sha256 -in /etc/ssl/warden/warden.crt` (the path
  `ssl_certificate` names), and give it to them by another channel. After a renewal everyone repeats
  it. The installer's certificate is also a certificate authority, so a device that trusts it would
  accept any website certificate signed with the console's key: put it only on the devices of people
  who use Warden — never by Group Policy or the Admin console across the whole organization — or
  re-issue it as a non-CA certificate first. Runbook: [Trust the console's certificate](docs/RUNBOOK.md#trust-the-consoles-certificate-browser-warnings),
  which also covers the re-issue recipe, Safari's rules and Docker (Caddy's root certificate).
- **Logs:** `journalctl -u warden-web -f`. The scheduler is `journalctl -u warden-loginscan`.
  On Docker: `docker compose logs -f warden scheduler`.
- **Lost the setup code** (before the first account exists):
  `sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/setup-token.ts"`
  (Docker: `docker compose run --rm warden setup-token`)
- **Every admin locked out:**
  `sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/seed-admin.ts you@your-district.org"`
  (Docker: `docker compose run --rm warden seed-admin you@your-district.org`). Use an address
  that has no Warden account yet: an existing account is left unchanged. The new admin's
  password works for one sign-in; then reset the locked-out accounts from **Users**.
- **Back up / restore / rebuild:** see [Backup and recovery](#backup-and-recovery) below.
- **Running GAM by hand on the box** (0.1.37): through Warden, so the run is recorded and the key watch can explain
  it — `cd /opt/warden && sudo -u warden -H npm run gam -- [--as <your name>] [--changes] <GAM arguments>` (Docker:
  `docker compose run --rm warden shell -c "npx tsx scripts/gam.ts <GAM arguments>"`). It records you as the person
  (`--as`, recorded beside the sudo user; else the sudo user), prints GAM's output (its progress as it goes, the
  result when GAM finishes; `npm run -s gam -- …` keeps npm's banner out of stdout when you pipe it to a file), stops
  GAM after two hours, and runs only the command shapes Warden itself uses (`npm run gam -- --shapes` lists them;
  anything else is refused with the reason). A command that changes mail or accounts needs `--changes` and is audited
  and emailed first. Ctrl-C stops GAM and records the end of the run. Exit status: GAM's own, 124 stopped at two
  hours, 127 GAM could not start, 2 refused, 1 the run could not be recorded (GAM never started), 130/143/129 stopped
  by Ctrl-C/SIGTERM/a closed session. A GAM command typed any other way still works, but each use of Warden's key it
  makes shows as one no GAM run explains (an alarm in alarm mode). Every run is on **GAM runs** (`/gam-runs`).
- **Upgrading to 0.1.39:** nothing to do by hand — no migration, setting, host gate or Google scope. **Fixes a password
  that was never shown.** *Reset password* and *Add user* on **Users**, a Google password reset on a job page, and the
  forwarding-removal result hand their output to the page through a one-time token. A server action's redirect is
  rendered twice — once by Next on the server, then by the browser — and the first, invisible render used the token
  up, so the page the admin saw said the password *has already been shown*: every reset changed the password, signed
  the person out and emailed them, and nobody ever saw the new one. Now the token can be read again for 15 seconds
  after its first read, and only by the Warden user who made it (anyone else gets nothing and does not use it up). A
  refresh after that still shows nothing; the 5-minute limit is unchanged.
- **Upgrading to 0.1.40:** nothing to do by hand — no migration, setting, host gate or Google scope. **Security
  patch:** Next.js 15.5.29 → 15.5.31 (`package.json` now requires `^15.5.31`), which fixes the Next.js advisories of
  2026-12-15 — among them GHSA-4f2j-f7g9-g3gf (server-action redirect chains), GHSA-v7pf-f7p7-pj9g (XSS through a
  link `href`) and GHSA-88fg-wmqf-r2vf (denial of service from a HEAD request to a streaming route). Also in-range
  updates of nodemailer, React, tsx, autoprefixer and postcss. Still reported by `npm audit` and fixed by the next
  major upgrades rather than here: the copy of postcss bundled inside Next 15 (build time only, and only when
  processing untrusted CSS, which Warden never does; fixed by Next 16), the Prisma CLI's config loader (`effect`,
  `deepmerge-ts`; fixed by Prisma 7.10.1) and zod (unused; removed in a following release). The Dependabot configuration now
  ignores major versions of `@types/node`, which follows the Node that runs Warden (22).
- **Upgrading to 0.1.41:** nothing to do by hand. **bcryptjs 2.4.3 → 3.0.3** (it ships its own types, so
  `@types/bcryptjs` is gone). Passwords set from now on are stored with the `$2b$` prefix instead of `$2a$`; both
  verify, so every existing password keeps working, and rolling back to 0.1.40 still verifies the new ones. A test
  now pins a real `$2a$` hash, so a future library change cannot silently lock out accounts made before this one.
- **Upgrading to 0.1.42:** nothing to do by hand. **zod removed.** It was listed as a dependency but nothing in
  Warden imported it, so it was dead weight that still carried an advisory (GHSA-mrhx-c7xc-m3w5) and a pending
  major-version upgrade.
- **Upgrading to 0.1.43:** nothing to do by hand. **lucide-react 0.468 → 1.94** (the icon set). Every icon Warden
  uses still exists; a few are redrawn in the new set, so some navigation and status icons look slightly different.
- **Upgrading to 0.1.44:** nothing to do by hand; nothing changes at run time. **Build tools:** vitest 2 → 5 (with
  Vite 8 listed explicitly, which vitest 5 needs as a peer) and TypeScript 5.9 → 6.0. vitest 5 needs Node 22.12 or
  later to run the tests; the VM never runs them (`npm prune --omit=dev` removes vitest after the build). Under
  TypeScript 6, a side-effect import must resolve, so `src/types/css.d.ts` declares global stylesheets. One slow
  test (it parses every source file) has an explicit timeout. TypeScript 7 is not taken yet: it has no compiler
  API, which Next 15 and one of Warden's tests use.
- **Upgrading to 0.1.45:** **Next.js 15 → 16.5.3.** No migration, setting, host gate or Google scope. **By hand, once,
  only if your upgrade copies files over the old install** (the agent's `warden-deploy` does; a `git pull` or the
  Docker image does not): delete `src/middleware.ts` and `src/middleware.test.ts` from the install directory first.
  Next 16 renamed middleware to *proxy* (`src/proxy.ts`) and refuses to build when both files exist, and a failed
  build leaves nothing for `warden-web` to start after its next restart. What changes:
  - The sign-in backstop is now `src/proxy.ts` and runs in the Node.js process instead of the edge sandbox. It does
    the same thing: no session cookie means `/login` for a page and a JSON 401 for `/api`, and it stamps the path
    header the forced password change relies on.
  - `next build` uses Turbopack. The build is smaller (`.next` about 80 MB instead of 454 MB) and prints two
    harmless "Dynamic filesystem access" warnings. A date regex in the KnowBe4 code is written differently,
    because Tailwind read it as a class name and produced CSS that Turbopack refused.
  - `npm run lint` is gone (Next 16 removed `next lint`, and Warden has no ESLint configuration).
  - `tsconfig.json` carries the two changes `next build` makes (`"jsx": "react-jsx"`, `.next/dev/types`), so the
    first build on a host does not rewrite it.
  - Next 16 still renders a server action's redirect target on the server first, so the 15-second window for
    one-time passwords (0.1.39) stays.
  - It also clears the remaining Next advisory: the copy of postcss bundled inside Next 15.
- **Upgrading to 0.1.46:** nothing to do by hand. **Tailwind CSS 3 → 4.3.** The console should look the same except
  for one deliberate change: **the typeface.** The font setting named a CSS variable that was never defined, which
  made the whole declaration invalid, so the console has been drawn in the browser's default serif (Times New Roman)
  all along. It now uses the intended sans-serif stack (Inter if installed, otherwise the system UI font — Segoe UI
  on Windows). What else changed:
  - The theme moved from `tailwind.config.ts` (deleted) into `src/app/globals.css` (`@theme`). The component
    classes (`btn`, `pill`, `card`, …) are Tailwind v4 utilities; the base styles sit in `@layer base` so utilities
    still override them. Class names are scanned from `src/` only, as before.
  - `autoprefixer` is gone (Tailwind 4 adds vendor prefixes itself) and PostCSS uses `@tailwindcss/postcss`.
  - Kept as in v3 on purpose: placeholder text colour, the 6 px corner of a bare `rounded`, and the spacing under
    *Investigate all* on Sign-in risk and above *Continue* in the setup wizard.
  - Browsers: Tailwind 4 needs Chrome/Edge 111+, Safari 16.4+ or Firefox 128+. Managed Chrome, Edge and current
    ChromeOS are well past that; an old iPad below iOS 16.4 would render the console badly.
  - Components copied to or from Sentinel or CampusLink (still on Tailwind 3): `wrap-break-word`,
    `outline-hidden` and `shadow-sm` are v4 names (v3: `break-words`, `outline-none`, `shadow`).
- **Upgrading to 0.1.47:** nothing to do by hand on a VM or Docker install, and no schema change; the deploy runs
  `prisma generate` and `prisma migrate deploy` as before. **Prisma 6 → 7.10.1.**
  - Warden reaches PostgreSQL through node-postgres (`@prisma/adapter-pg`); Prisma's separate query engine is gone.
    The connection string moved out of `prisma/schema.prisma` into `prisma.config.ts` (the CLI) and
    `src/lib/prisma-client.ts` (the app). `DATABASE_URL` itself is unchanged, and its `?schema=` is still used.
  - Prisma no longer reads `.env` itself. The systemd units, `next start` and Docker set the environment as before. A
    script run by hand (`npx tsx scripts/…`) and `npx prisma …` load `/opt/warden/.env` only when `DATABASE_URL` is
    not already set, and never over a name that is. Nothing reads `prisma/.env` any more; a host gate written there
    still closes the gate.
  - Connections: at most 10 per process, and a query that waits more than 10 seconds for one fails instead of hanging
    (Prisma 6's `pool_timeout`). Prisma-only URL parameters (`connection_limit`, `pool_timeout`, `connect_timeout`)
    are ignored now; `sslmode` is read by node-postgres.
  - Error text: a database error reads the same in the scheduler as in the console, the reason only. The scheduler
    used to record Prisma's code frame and cut the reason off. A code the message does not show is added:
    `(code: ECONNREFUSED)` or `(code: P1001)` means PostgreSQL is not accepting connections.
  - `npm audit` is clean. Prisma 7 replaces the flagged `deepmerge-ts`, and `package.json` `overrides` lifts the
    `effect` that Prisma pins to a patched 3.x (see SECURITY.md).
  - A one-off script of your own that does `new PrismaClient()` must call `newPrisma()` from
    `src/lib/prisma-client.ts` instead: Prisma 7 refuses a client without an adapter.
  - `deploy/grant-deploy.sh` no longer passes `--skip-generate` to `prisma db push` (Prisma 7 removed it). That line
    runs only for a tree with no migrations, so the installed `warden-deploy` is unaffected until root next re-runs
    `grant-deploy.sh`.
  - TypeScript stays on 6.0 for now (a build tool; nothing changes at run time). TypeScript 7 type-checks Warden
    cleanly and about ten times faster, but it has no JavaScript API, and the GAM launch guard test parses source
    with it. The stopgap package for that API (`@typescript/typescript6`) brings its own TypeScript 6, which takes
    over `node_modules/.bin/tsc`, so `npx tsc` and CI would quietly keep checking with 6. Dependabot ignores
    TypeScript majors until the guard moves to TypeScript 7's own API.
- **Upgrading to 0.1.48:** nothing to do by hand on a VM or Docker install. The deploy applies three migrations that
  change nothing on a database that already has Warden's tables. **A fresh install works again.** Prisma applies
  migrations in the byte order of their directory names, and three written on 2026-09-23 sorted before the ones they
  need (`20260923_alert_states` altered "WardenAlert" before `20260923_alerts` created it). So from 0.1.0 to 0.1.47,
  `docker compose up` and `install.sh` on an empty database stopped at the first migrate. Installs upgraded release by
  release had applied them in the order they were written and never saw it.
  - Moved, statements unchanged: `20260923_reports` → `20260923_0_reports`, `20260923_alerts` → `20260923_1_alerts`,
    and `20260928_job_cancel` → `20260928_job_withdraw` (a fresh install listed the job states in a different order).
    Each new one creates only what is missing, so an existing install runs it as a no-op. The old directories stay,
    doing nothing, so the migration history still matches and 0.1.47 can still be rolled back to.
  - Checked against PostgreSQL 16 with Prisma 7.10.1: a fresh install, and a copy of a live install's history
    upgraded to 0.1.48, back to 0.1.47 and forward again, each ended with exactly the live database's tables, columns,
    indexes, constraints and enum values.
  - `src/lib/migration-order.test.ts` fails if a migration uses a table or type before the migration that creates it,
    in name order, or if a fresh install's enum values differ from `prisma/schema.prisma`'s.
  - A fresh install that already failed this way needs one type dropped before it can continue: RUNBOOK, *When
    something will not run*.
  - Dependabot no longer offers new Node majors for the Docker image (it offered Node 25, which is not a long-term
    release). The image runs the same Node as a VM install (22); move both together, by hand. Dev-only type
    definitions updated (Dependabot #25).
- **Upgrading to 0.1.49:** nothing to do by hand. **The quarantine email no longer quotes held mail.** It listed
  each held message's subject, sender, recipient and the words the rule matched. A content-compliance rule that also
  scans internal mail held that email for the same words (Warden's mail goes out through your relay like anyone's),
  the next quarantine read found the hold and emailed about it with the same words, and so on every read: no
  quarantine email reached an ADMIN, and the quarantine filled with Warden's own digests. The email now names each
  rule and how many messages it held, with a link; the subjects, senders and matched words are on the Quarantine
  page.
  - After the upgrade, the first read emails once about the last digest that was held, and that email arrives.
  - Deny the held Warden digests in the Admin console and mark them reviewed on the Quarantine page. If the rule is
    meant for outside mail, limit it to outside senders or add Warden's *Send as* address to its bypass list (RUNBOOK,
    *Warden's own email held in quarantine*).
  - Do not name a rule after the words it matches: the email names each rule.

## Backup and recovery

Three things make a Warden host, and a backup needs all three:

1. **`/opt/warden/.env`** (on Docker, the `.env` next to `docker-compose.yml`) — holds
   `WARDEN_MASTER_KEY`. Every credential in the database is
   encrypted with it; lose it and each one (GAM path, KnowBe4, CrowdStrike, SMTP) must be
   re-entered by hand. Back it up somewhere separate from the database.
2. **The database** — sign-in history, reports, alerts, audit log, settings.
   `sudo -u postgres pg_dump warden > warden.sql` (Docker:
   `docker compose exec -T db pg_dump -U warden warden > warden.sql`).
3. **The GAM credentials** — `/var/lib/warden/.gam` (service-account key, oauth). On a VM the
   installer can recreate these by re-running `deploy/gam-setup.sh`; backing them up saves that
   round trip. In **Docker** they live in the `warden-data` volume, which is **not** in the
   `pg_dump` — back the volume up separately. Compose names it `warden_warden-data` (the
   project name comes first; `docker volume ls` shows it), and a `-v` with any other name
   creates a new, empty volume and backs up nothing:
   `docker run --rm -v warden_warden-data:/d -v "$PWD":/b alpine tar czf /b/warden-data.tgz -C /d .`

A scheduled backup is a cron line writing (1) and (2) to off-host storage nightly; rotate it.

**Restore onto a fresh host:**
1. Install Warden (`deploy/install.sh`) but stop before the first-run wizard.
2. Restore `.env` (so the master key matches the encrypted rows), then
   `sudo -u postgres psql warden < warden.sql`.
3. Restore `/var/lib/warden/.gam`, or re-run `deploy/gam-setup.sh` to recreate it.
4. `sudo systemctl restart warden-web`. Your users, settings and history are back; sign in
   normally (the setup code is only for a brand-new, empty database).

**Rotating `WARDEN_MASTER_KEY`:** there is no in-place re-encrypt command yet. To rotate,
re-enter each secret in Settings after setting a new key — or keep the key in escrow (a sealed
copy with your other break-glass credentials) so a lost host is recoverable. Treat the key as
you would a domain admin password.

> **Single-tenant by design.** One host and database serve **one** district; there is no
> shared, cross-district console. Several districts means several isolated installs.

## Security model, briefly

- **Network:** intranet only. nginx (Caddy on Docker) only accepts the networks you list, and
  the app itself listens on loopback (on Docker, on the compose network, with no published port).
- **Configuration:**
  - `.env` holds three bootstrap secrets and nothing else: `DATABASE_URL`, `SESSION_SECRET`
    and `WARDEN_MASTER_KEY`.
  - All other configuration is in the database. Secrets are encrypted with AES-256-GCM.
- **Mail deletion:** gated by a root-owned systemd drop-in (on Docker, the `.env` on the Docker
  host), never by a console setting.
- **Sweep guard rails:**
  - Mail is trashed, never deleted, so it can be recovered and kept as evidence.
  - Every sweep is followed by an automatic verify.
  - Sweeps refuse sender-only queries, queries that returned zero results, ambiguous
    queries, and anything matching your own warnings.
  - Each sweep is held to [host limits](#sweep-limits): mailboxes, messages per mailbox, and
    how old its scope may be.
- **Account actions:** bound to an account check of a district account, typed confirmation,
  audited before GAM runs, and never against a Workspace super admin.
- **Sign-in:** rate-limited per client address; passwords an admin sets must be changed at the
  next sign-in; 12-hour idle timeout.
- **Without signing in:** only the sign-in and first-run setup pages, sign-out and — since 0.1.33 —
  a GET of the console's public TLS certificate (`/api/tls/certificate`): certificate blocks only,
  refused if the file holds a private key.
- **GAM:** the service-account key is created on the host and readable only by the `warden`
  user. Since 0.1.36 the key watch checks every use of it (and of any other key the district lists)
  against the district's network and alarms on a use from anywhere else. To know its own key ids, the
  scheduler opens `oauth2service.json` and `client_secrets.json` with a strict reader (regular files of at
  most 64 KB): the JSON is parsed in memory and everything but the client IDs and 16-hex hashes of the key
  id and account address is dropped — the private key is never logged, stored, returned or put in an
  error. The console and Host posture never open the file. By itself it cannot tell misuse from inside the district
  network; since 0.1.37 the GAM run ledger checks every on-network use of Warden's own key (next bullet). Code running
  as the warden user on the box remains out of reach (runbook §10, §11).
- **GAM run ledger** (0.1.37): every GAM launch goes through one function (`src/lib/gam-exec.ts`; a test fails on
  any other way to start a process), which records the run before GAM starts — no record, no run — gives GAM a
  minimal environment without the bootstrap secrets, and kills it at its timeout. The key watch matches each use of
  Warden's own key from inside the district network to a recorded run, so a copy of the key used from another
  district machine shows. Each run explains at most 2 uses per mailbox per hour it ran, so a long run's window is not a
  hiding place. It is a tripwire, not tamper-proof: code running as the `warden` user can write a run of its own
  (runbook §11 has an optional root lock).
- **Deploy agent** (optional): `deploy/grant-deploy.sh` grants code execution as the `warden`
  user, not root — since 0.1.31 the deploy script runs nothing from the agent's tree as root, and
  unit files, the nginx template and TLS change only when a person with root acts.
- **Host posture:** the ADMIN **Host posture** page checks the host's own setup (HTTPS, allow
  list, certificate, credential file modes, audit-table privileges, unencrypted secrets, host gates,
  the deploy key, what the key watch recorded about Warden's own GAM key, and the GAM run ledger) and says *could not
  check* rather than OK when it cannot look.
- **Claude** (optional): the CLI runs as the `warden` user under a root-owned rules file
  (`deploy/CLAUDE.box.md`). That file limits what it may do on the host.

`CLAUDE.md` records the operational rules this tool enforces and the incident that taught
each one. It's worth reading before changing any sweep or scoring logic.

## Development

```bash
npm ci
npm test          # vitest
npm run typecheck
```

The scripts in `scripts/` run as the `warden` user on the host, for example
`sudo -u warden -H npx tsx scripts/gam-check.ts`. Every GAM launch goes through `runGam` in `src/lib/gam-exec.ts`
(`src/lib/gam-launch-guard.test.ts` fails on any other child process that could start GAM). Keep anything specific to your district in
`private/`, which is gitignored. That includes incident records, known-good senders and
partner contacts. **Never commit domains, addresses, IP ranges, hostnames or people's names**;
tests use `example.org` and invented names.

On Windows, run the tests from a working directory whose drive letter is upper case (`C:\…`). An editor that
opens the folder as `c:\…` makes vitest load its own modules twice under the two spellings, and every test file
then fails before running with `Cannot read properties of undefined (reading 'config')`. Linux (CI, the VM, the
Docker build) is not affected.

## License

[PolyForm Noncommercial 1.0.0](LICENSE). In plain terms:

- **Schools, districts, government bodies and charities** may use, modify and share Warden
  freely. The license explicitly counts any educational institution or government body as
  permitted use, whatever its funding.
- **Individuals** may use it for any noncommercial purpose, including personal study and
  research.
- **Nobody may sell it**: commercial use is not permitted. That includes selling copies,
  bundling it into a paid product, or charging to host or run it for others.

If you change it and share your version, keep the `LICENSE` file and its `Required Notice`
line. This is source-available software, not "open source" in the OSI sense, because
open-source licenses must allow commercial use.
