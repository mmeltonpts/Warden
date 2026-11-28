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
  It flags sign-ins from outside your home countries.
- **Hunt.** Searches for indicators you learn about later (senders, lure text, payload hosts)
  across mail you already received. This is read-only.
- **Verify sign-ins.** After a risky VPN or foreign staff sign-in, optionally email the person to ask whether it was them. A reply of NO — or the email being deleted or filtered within minutes, the fingerprint of an attacker hiding warnings — raises an alarm. Warden never suspends anyone; it puts a human in the loop.
- **Student VPN notices.** Queue student VPN sign-ins for the right building administrator to review, then send a handbook notice or dismiss. Never auto-sent.
- **Quarantine.** Tracks messages held by your Gmail content-compliance rules. Visible to
  admins only.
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

## What you need

| | |
|---|---|
| A dedicated VM | Ubuntu 24.04 LTS, reachable from your **intranet only**, never the internet. Sizes below. |
| Google Workspace | A **super admin** account, used once during setup. |
| A phish-report mailbox | For example `phishing@your-district.org`, the address your Phish Alert Button forwards to. |
| Outbound mail | Google's SMTP relay, set up in the wizard. No password is needed. |
| Optional | KnowBe4 API tokens, a CrowdStrike API client, an abuse.ch key, a Claude subscription. |

### Server size

| | Minimum | Recommended |
|---|---|---|
| vCPU | 2 | 4 |
| RAM | 4 GB | 8 GB |
| Disk | 30 GB | 60 GB |
| OS | Ubuntu 24.04 LTS | Ubuntu 24.04 LTS |

Normal running is light. On a district with about 1,400 staff and 6,300 student mailboxes,
the console, scheduler and GAM together use under 2 GB of RAM. The peaks are:

- **Installs and upgrades.** Building the console (`npm run build`) needs about 2 GB on its
  own. On a 4 GB machine, upgrade outside an incident.
- **Large scans.** A sweep or hunt walks every mailbox in the domain. More CPU makes it no
  faster, because Google's API is the bottleneck. More RAM lets it run while the console
  stays responsive.
- **Disk growth.** The database (sign-in history, reports, alerts) and the job logs grow
  steadily. The recommended 60 GB covers years at that district size. Add more if you keep
  long sign-in history for a very large tenant.

For districts over about 20,000 mailboxes, start at 4 vCPU and 16 GB.

Why a dedicated host: the GAM service-account key that Warden uses can read and trash mail in
**every mailbox in your domain**. The installer creates that key on the host itself, and it
should never live anywhere else.

### Before you start — the Google side

Warden drives Google Workspace through GAM, so a few things must be true in your tenant. The
GAM setup step (`deploy/gam-setup.sh`) handles the project and API enabling for you, but it
cannot override an organisation policy, so check these first:

- **A super admin account** you can sign in with once, during setup.
- **Creating a Google Cloud project is allowed.** GAM creates a project and enables the APIs
  Warden needs (Admin SDK — Directory and Reports, Alert Center, Gmail). If your org blocks
  project creation, have a GCP org admin allow it or pre-create a project and point GAM at it.
- **Domain-wide delegation is permitted.** Setup authorises the service account for Gmail in
  every mailbox; an org policy that forbids DWD will block the last step.
- **Outbound HTTPS from the VM to Google.** The host needs egress on 443 to
  `*.googleapis.com` and `accounts.google.com`. It needs no inbound internet access and must
  not have any.
- **API access controls, if you use them.** If your tenant restricts third-party/app API
  access (Security → API controls), allow the service account's client ID for the scopes the
  delegation step lists.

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
- **Upgrading:** run `docker compose pull && docker compose up -d`. To stay on one release,
  set `WARDEN_TAG` in `.env` (for example `0.1.0`).

Caddy enforces the allow list using the client's real IP, which Docker preserves on a
normal Linux host. If every request in `docker compose logs caddy` comes from one internal
Docker address, your Docker setup is translating addresses, and the allow list cannot tell
clients apart. In that case, rely on the host firewall instead. The login throttle keys on the
same address, so only Caddy may reach the console's port 3006 — do not publish it.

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
| `WARDEN_SWEEP_MAX_MAILBOXES` | `500` | Mailboxes one sweep may act in. A wider scope is refused, not truncated: narrow it or split it by date. |
| `WARDEN_SWEEP_MAX_PER_MAILBOX` | `50` | Messages trashed per mailbox. Settings → "Max messages to trash per mailbox" can be set up to this. |
| `WARDEN_SWEEP_MAX_SCOPE_AGE_MIN` | `60` | Minutes after its scope finishes that a sweep may be confirmed (it may then wait up to 30 more minutes in the queue). Older: re-run the scope. |
| `WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS` | unset | `1` lets an ADMIN turn off "Never sweep internal senders", to remove a lure sent from a compromised staff or student account, and change the staff domain once it is set (the protection keys on it). Unset, internal senders are never swept and the staff domain is locked. |
| `WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS` | unset | `1` lets an ADMIN remove a built-in protected subject (`[Phish Alert]`, `DO NOT OPEN`, `Phishing Alert`, `Heads Up`) from Settings, to sweep a lure whose subject contains one. Unset, Settings can only add subjects. |

A sweep acts only in the mailboxes its scope found (all of them except mailboxes whose only
matches are from internal senders). A copy that arrives elsewhere afterwards is reported by the
automatic verify; scope again to pick it up. On a VM, add the line to the drop-in
above (`Environment=WARDEN_SWEEP_MAX_MAILBOXES=800`) and restart; new installs include them,
commented out. On Docker, put them in the `.env` and run `docker compose up -d`.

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
- **Using Claude:** the console has an advisory **Assistant** page — ask about an incident and
  it can draft a cleanup sweep that drops into the normal gated flow for you to run. Warden is
  also built to be operated and extended with VS Code + Claude Code; see
  [Running and extending Warden with Claude Code](docs/CLAUDE-CODE.md).
- **Checking for updates:** the **Updates** page shows when a newer Warden has shipped and the
  changelog *before* you upgrade. It is opt-in (Settings → Updates) — Warden makes no outbound
  calls you have not turned on, and it never updates itself.
- **Upgrade:** `cd Warden && git pull && sudo ./deploy/install.sh`. Your answers, secrets,
  data and settings are kept. Migrations are forward-only, so **snapshot first** outside an
  incident: `sudo -u postgres pg_dump warden > warden-preupgrade.sql` (and a VM snapshot if you
  have one). To roll back, restore that dump and `git checkout` the previous tag.
- **Upgrading to 0.1.24:** existing accounts are not asked to change their password. To make
  everyone who still has an admin-issued password choose their own at next sign-in:
  `sudo -u postgres psql warden -c 'UPDATE "WardenUser" SET "mustChangePassword" = true WHERE "passwordChangedAt" IS NULL;'`
  (it catches the first admin once too, which is harmless). Sessions idle for more than 12 hours
  are signed out once by the upgrade.
- **Change the port, networks or certificate:** re-run the installer; it offers your current
  answers as defaults. For TLS alone:
  - `sudo ./deploy/setup-tls.sh selfsigned [name]`
  - `sudo ./deploy/setup-tls.sh custom fullchain.pem privkey.pem`
- **Logs:** `journalctl -u warden-web -f`. The scheduler is `journalctl -u warden-loginscan`.
- **Lost the setup code** (before the first account exists):
  `sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/setup-token.ts"`
- **Every admin locked out:**
  `sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/seed-admin.ts you@your-district.org"`
- **Back up / restore / rebuild:** see [Backup and recovery](#backup-and-recovery) below.

## Backup and recovery

Three things make a Warden host, and a backup needs all three:

1. **`/opt/warden/.env`** — holds `WARDEN_MASTER_KEY`. Every credential in the database is
   encrypted with it; lose it and each one (GAM path, KnowBe4, CrowdStrike, SMTP) must be
   re-entered by hand. Back it up somewhere separate from the database.
2. **The database** — sign-in history, reports, alerts, audit log, settings.
   `sudo -u postgres pg_dump warden > warden.sql`.
3. **The GAM credentials** — `/var/lib/warden/.gam` (service-account key, oauth). On a VM the
   installer can recreate these by re-running `deploy/gam-setup.sh`; backing them up saves that
   round trip. In **Docker** they live in the `warden-data` volume, which is **not** in the
   `pg_dump` — back the volume up separately (`docker run --rm -v warden-data:/d -v "$PWD":/b
   alpine tar czf /b/warden-data.tgz -C /d .`).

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

- **Network:** intranet only. nginx only accepts the networks you list, and the app itself
  listens on loopback.
- **Configuration:**
  - `.env` holds three bootstrap secrets and nothing else: `DATABASE_URL`, `SESSION_SECRET`
    and `WARDEN_MASTER_KEY`.
  - All other configuration is in the database. Secrets are encrypted with AES-256-GCM.
- **Mail deletion:** gated by a root-owned systemd drop-in, never by a console setting.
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
- **GAM:** the service-account key is created on the host and readable only by the `warden`
  user.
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
`sudo -u warden -H npx tsx scripts/gam-check.ts`. Keep anything specific to your district in
`private/`, which is gitignored. That includes incident records, known-good senders and
partner contacts. **Never commit domains, addresses, IP ranges, hostnames or people's names**;
tests use `example.org` and invented names.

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
