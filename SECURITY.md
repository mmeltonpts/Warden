# Security

Warden is a phishing incident-response console for K-12 Google Workspace districts. It holds
a GAM service account with domain-wide delegation, so its security model is the point, not an
afterthought.

## Reporting a vulnerability
Email the maintainer (see the repo owner) rather than opening a public issue. Please don't
file district data, credentials, or live indicators in an issue or PR.

## Design posture
- **Intranet only.** The console must not be reachable from the internet. nginx/Caddy allow
  only the configured private ranges; the app listens on loopback behind the proxy (on Docker,
  on the compose network, with no published port).
- **Secrets:** three bootstraps in `.env` (`DATABASE_URL`, `SESSION_SECRET`,
  `WARDEN_MASTER_KEY`); everything else is in the database, encrypted at rest with AES-256-GCM
  (`src/lib/crypto.ts`). No credential is ever rendered to the browser in plaintext.
- **Mail deletion** is gated by a root-owned systemd drop-in (`WARDEN_ALLOW_DESTRUCTIVE`; on
  Docker, the compose `.env` on the host), not by any console setting — a stolen session cannot
  enable it.
- **A host gate found where the application can write it closes the gate.** Every unit loads
  `/opt/warden/.env` with `EnvironmentFile=`, which systemd lets override the drop-in's
  `Environment=`, `next start` also loads `.env.local`, `.env.production` and
  `.env.production.local` for any name the unit leaves unset, and a script run by hand loads `.env`
  the same way (Prisma Client did that itself, `prisma/.env` included, until Prisma 7 in 0.1.47;
  `prisma/.env` is still checked). Those files belong to the `warden` user — and so to anything that
  runs as it, the deploy agent included. So `WARDEN_ALLOW_DESTRUCTIVE` or any `WARDEN_SWEEP_*`
  assigned in any of them — `NAME=` or the `NAME: value` form dotenv also accepts — refuses every
  sweep, query or hand-picked, with a message saying to move it to the root-owned drop-in; a raised
  limit there is never used, and `WARDEN_SWEEP_ALLOW_*` there unlocks nothing (not the
  internal-sender toggle, the protected subjects or the staff domain). An auto-contain variable
  there closes automatic suspension. An env file that exists but cannot be read closes them all.
  **The files are not the whole check on a VM:** a process keeps what it loaded at start, so a line
  written before a restart and deleted after it would leave nothing to find. Each gate therefore
  also compares this process's environment with the units' root-owned drop-ins
  (`/etc/systemd/system/<unit>.d/*.conf`, read directly — the main unit file is not trusted: before
  0.1.31 the deploy agent could install it, and still can on a host where root has not re-run
  `grant-deploy.sh`): a host-gate variable the process has that no drop-in sets to
  exactly that value closes the gate until warden-web (or the next tick) starts without it. Gates
  must be set with `Environment=` in a drop-in; `EnvironmentFile=` there is not followed. One
  reader (`src/lib/app-env.ts`, cached a few seconds on `globalThis`) and one parser
  (`src/lib/host-gate.ts`) serve every gate; the console shows a red banner while any is closed
  this way. The Docker image has no such files and no drop-ins, so there this check has no effect.
- **Sweeps are bounded, and the bounds are host settings too.** One query sweep acts in at most
  500 mailboxes and trashes at most 50 messages per mailbox, and must run within 60 minutes of the
  scope it came from. Over a ceiling, too old, or a scope with no finish time is REFUSED before GAM
  runs — never truncated. GAM is given the scope's own mailboxes (`users a@x,b@x,…`), never
  `domains_ns <domain>`, so a sweep cannot reach mail its scope did not measure; a copy that lands
  elsewhere afterwards is reported by the verify, not swept. Overrides: `WARDEN_SWEEP_MAX_MAILBOXES`,
  `WARDEN_SWEEP_MAX_PER_MAILBOX`, `WARDEN_SWEEP_MAX_SCOPE_AGE_MIN` — same trust model as
  `WARDEN_ALLOW_DESTRUCTIVE` (the root-owned drop-in, or the compose `.env`); the mailbox ceiling can
  only be lowered past 500 (since 0.1.37 the GAM launcher refuses a longer mailbox list). "Max messages to
  trash per mailbox" in Settings is clamped to that ceiling, and 0 (GAM: no limit) becomes it.
  Hand-picked sweeps act on fixed ids (at most 500) and are exempt from the age window.
- **Sweep queries are read as Gmail reads them.** A narrowing term (a quoted phrase or `subject:`
  with three or more letters or digits, an `rfc822msgid:`, or a payload host) must be REQUIRED: a
  negated term (`-"x"`, `-subject:x`, `NOT`, inside `-( … )`) excludes mail and never narrows. The
  gate refuses ambiguity instead of guessing: any `OR` / `|` / `{ }` / `AROUND`, unbalanced
  parentheses or quotes, an operator with nothing straight after its colon (`subject: "x"`), a
  quote or parenthesis touching the text beside it (`-a"x"`, `-"x"y`), a trailing `-` / `+` /
  `NOT` (it would bind to the appended exclusions), invisible or control characters, quote
  look-alikes, and — outside a quoted phrase — any character NFKC changes or a dash/bar look-alike.
- **Responders are protected in code, not by a setting.** The four built-in protected subjects are
  always excluded (Settings can only add) unless the host sets
  `WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS=1` AND an ADMIN removes one — for a lure whose subject
  contains it. Internal senders are always excluded unless the host sets
  `WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1` AND an ADMIN turns "Never sweep internal senders" off —
  the one way to remove a lure sent FROM a compromised staff or student account. Every sweep run
  either way says "… NOT PROTECTED" in its audit row. The staff domain the protection keys on is
  locked once set unless that same internal-senders gate is open, so a stolen ADMIN session cannot
  point it elsewhere to unprotect internal mail. The staff and student domains must be plain host
  names when saved, and a sweep is refused if the exclusions built from Settings do not parse as
  pure exclusions (a staff domain of `example.org OR` once turned the internal-sender exclusion
  into an OR). A finding's sender is the address in the From header's angle brackets, never its
  display name, and a protected subject matches as a phrase, the way `-subject:"…"` does.
- **Account response actions are bound to an account check, never to the form.** Sign-out, revoke
  (deprovision), reset, suspend, un-suspend and persistence removal run only from a finished
  (DONE/INCOMPLETE) ACCOUNT_CHECK job, against the mailbox read from that job's record by id. The
  typed confirmation must equal that mailbox, and a removal's filter id or address must be one the
  check's own output lists. The mailbox must be in a configured staff/student domain, matched
  exactly on everything after the @ (never `includes` or a bare `endsWith`); /accounts, the risk
  page's Investigate buttons and a re-run of an old check apply the same rule.
  - **Roles:** password reset and un-suspend are ADMIN-only (a reset hands over a working
    password; an un-suspend can undo a containment while the attacker still knows the password).
    RESPONDER may sign out, revoke, suspend and remove persistence. ANALYST may run none of them.
  - **Never a Workspace admin.** Before any action Warden runs `gam info user <mailbox> quick` and
    reads both admin lines and the `User:` line. A super admin is refused everything, whatever the
    operator's role — handle it in the Google Admin console. A delegated admin (any admin role,
    however narrow) may be contained — sign-out, revoke, suspend, persistence removal — by a Warden
    ADMIN only, and is never reset or un-suspended from Warden. If the address is an alias (GAM
    describes a different primary account) the action is refused: run the check on the primary.
    The check fails closed: a GAM error (including exit 56, no such user), a timeout, an
    unrunnable GAM path, or a missing or unreadable line is a refusal. Known limit: Google's
    `isDelegatedAdmin` reflects roles assigned to the user; a role held only through a group
    assignment may not show there, so confirm with `gam print admins` whether your tenant
    assigns roles to groups.
  - **Audit first.** An ATTEMPTED audit row is written before GAM runs, and if it cannot be
    written the action is refused. The outcome is written into the same row afterwards; a row
    still reading "outcome not recorded" is an action whose result is unknown. Refusals are
    audited under the same action names.
- **The admin-rights audit is read-only.** `scripts/scan-admins.ts` (off by default) runs only
  `gam print …` and `gam report …`: it never creates, changes or removes a role, an assignment or
  a user. It records who holds which admin role and alerts on every change and on risky standing
  conditions. A read it cannot complete fails the run — it is never stored as an empty inventory,
  and a failed run is never used as the baseline changes are measured against.
- **The key watch reads Warden's own key file — only its ids (0.1.36).** Warden's GAM service
  account has domain-wide delegation: a stolen copy reads every mailbox with no sign-in. The key
  watch (`scripts/scan-keys.ts`, on by default, read-only toward Google: `gam report token` and
  `gam show sakeys`) checks every authorization of the district's keys against the district's
  network and alarms on any other address. To know which keys are Warden's own, the **scheduler**
  opens `oauth2service.json` and `client_secrets.json` with a strict reader — regular files of at
  most 64 KB, parsed in memory; only the client IDs and 16-hex hashes of the key id and account
  address are kept, and the private key is never logged, stored, returned or put in an error. The
  console and Host posture never open the file. Its limits: misuse from inside the district
  network, or by code on the Warden box itself, passes the address check (runbook §10); it never
  changes a key or a delegation.
- **Every GAM launch goes through one choke point, and is recorded first (0.1.37).**
  `src/lib/gam-exec.ts` `runGam` is the only code that starts GAM: it checks the path against the
  allow-list, classifies whose mail the arguments act on (`src/lib/gam-target.ts` — an argument
  shape it does not know, an `all users`/OU/group/file/CSV target, `batch`, `config`, `todrive`,
  `showsecret` or a password literal is refused before GAM starts), writes the run's start row to
  the GAM run ledger (if that write fails, GAM never runs), and starts GAM with stdin closed, stdout
  and stderr always drained, a SIGKILL timer, and a **minimal environment**: `PATH`, `HOME`, user,
  locale, `TZ`, `TMPDIR`, GAM's own variables and proxy/CA variables only — never
  `DATABASE_URL`, `SESSION_SECRET`, `WARDEN_MASTER_KEY`, SMTP or AI settings. Exactly one end row
  follows. `src/lib/gam-launch-guard.test.ts` fails on any other `child_process` use in `src/` or
  `scripts/` (only the AI CLI and `systemctl` are allowed, and neither may name GAM), on a new GAM
  line in the shell scripts that nobody reviewed, and on any update of a ledger row. The key watch
  then matches every use of Warden's own service-account key from the district network to a
  recorded run (*Settings → Key watch → Unledgered use*, measure by default, alarm when switched
  on); each run explains at most 2 uses per mailbox per hour it ran, so a long run's time window
  is not a hiding place. A run stopped early (Ctrl-C on `npm run gam`, systemd stopping the
  scheduler) still records its end, so it cannot leave a two-hour "explained" window behind. A
  by-hand command that changes mail or accounts needs `--changes`, is audited before GAM starts and
  is emailed to the team. **The ledger is a tripwire, not tamper-proof:** code running as the `warden` user (Warden,
  the deploy agent, anyone with that account) can insert a forged run or start GAM some other way.
  What it catches is a copy of the key used from another machine on the district network, and
  careless GAM use on the box outside `npm run gam`. Root can lock the tables to INSERT/SELECT/
  DELETE (runbook §11); isolating GAM's credentials in a directory only the launcher uses is
  documented there, not built.
- **The one automatic account action is behind a host gate and caps.** The data-export watch
  (`scripts/scan-exports.ts`, off by default) can sign out and suspend a staff account with no
  person in the loop, in its `suspend` mode. It does so only on volume (contacts exported within a
  window reach a threshold) or on an export corroborated by an open risk, OAuth-grant or
  external-forward flag (never a key-watch alarm, which is about a district key, not the account's
  own session). Choosing that mode is an ADMIN setting, but it acts only when the
  **scheduler's** environment has `WARDEN_ALLOW_AUTOCONTAIN=1`: a root-owned drop-in for
  `warden-loginscan.service`, or the compose `.env` on Docker. That is the same trust model as
  `WARDEN_ALLOW_DESTRUCTIVE`. The ceilings `WARDEN_AUTOCONTAIN_MAX_PER_HOUR` (default 2) and
  `WARDEN_AUTOCONTAIN_MAX_PER_DAY` (default 5) are host settings too. They count the
  `AUTO_SUSPEND_ATTEMPTED` audit rows (less any the admin check refused), re-read from the database
  before every attempt, so suspensions earlier in the same run count and a suspension whose outcome
  row was never written still counts. A ceiling a stolen ADMIN session could raise would not be a
  ceiling — and one a single run could step over would not be one either.
  Because `/opt/warden/.env` (and the `.env.*` files beside it) is writable by the `warden` user
  and loaded into the same unit, a gate variable found there **closes** the gate — and so does one
  in the scheduler's environment that the `warden-loginscan.service` drop-ins do not set to that
  value (it was in `.env` when the tick started). Without the gate, or past a cap, the decision is
  recorded as *would suspend* and alerted.

  Automatic containment is stricter than any operator:
  - It never acts on any Workspace admin, super or delegated. A Warden ADMIN may contain a
    delegated admin by hand, but the automatic path may not.
  - It never acts on an alias, a student, a Warden user, the exempt list, an event older than the
    age limit (measured on the events no earlier run decided) or an event name Warden does not
    recognise. With no separate student domain configured it acts on nobody, because a student
    could not be told apart.
  - It fails closed on a failed admin check.
  - It writes `AUTO_SUSPEND_ATTEMPTED` before GAM runs, and does nothing if that row cannot be
    written.
  - It reports *suspended* only when GAM reads the account back as suspended.
  - It never acts twice on the same audit-log event: the event is stored by a stable id first, and
    the insert is the claim. Events at or before an attempted suspension (confirmed or not), and
    the later events of a Takeout already acted on, never trigger another one. For 24 hours after
    a person un-suspends the account in Warden, only new export volume can.
  - Because the claim is permanent, a process that cannot see the scheduler's gate (a shell on a
    VM, which never has the unit's drop-in) refuses, in suspend mode, to record an account it
    would suspend. `scripts/scan-exports.ts` from the command line only measures (`--dry-run`).

  The known limit on `isDelegatedAdmin` described above applies here too.
- **No secret is ever bound into a rendered form.** Next.js serialises every value an inline
  `'use server'` action closes over into the page as an encrypted bound argument, so an action
  that referenced `s.domains[x]` shipped the whole decrypted settings object, secrets included, to
  every viewer. Actions read settings inside themselves (`getSettings`) and capture only ids.
- **Confirmed verdicts are incident records.** Moving a risk flag, alert, report, grant flag or
  forwarding item out of CONFIRMED_COMPROMISE / CONFIRMED_PHISH needs an ADMIN and a written
  reason, recorded in the audit row (`canTransition`, `src/lib/triage-guards.ts`); the default
  audit view lists those overrides. Bulk actions never reach a confirmed row, and bulk triage is
  RESPONDER+. The rule covers writes made one step away too — the report↔alert mirrors, id lists
  posted from a form, and the scheduled jobs (verify-signins, scan-flags, ingest-alerts) — via
  `spareConfirmed()`; a job passes no role and never moves a confirmed row. Why: retention
  deletes BENIGN risk flags and clears non-confirmed report bodies, so a one-click (or automatic)
  downgrade destroyed the evidence.
- **Triage writes are conditional on the state the page rendered** (`updateMany where {id,
  state: from}`). A stale page that loses a race with a scan, the verify job or a colleague changes
  nothing and says so. Closing a waiting sign-in verification needs it still SENT, and marking an
  alarm handled needs it DENIED or HIDDEN and not yet handled, so neither can suppress a fresh
  takeover alarm. Redirect targets taken from a form go through `safeBackPath()` (same-site path
  only, returned normalised; `//host`, `/\host`, `/.//host` and control characters fall back).
- **Closing many sign-in flags at once is id-bound, recorded and, after a loosening, slowed.** Every
  bulk close — the evidence-gated scanned-flag close, the one-time backlog close, Acknowledge all, the
  per-person review card and (0.1.38) an ADMIN's person dismiss of flags they ticked — names the ids it
  closes, writes each only if it is still as the operator saw it, keeps one batch with every id for
  *Reopen batch*, and keeps those flags at least 180 days. For 24 hours after a change that widens what
  Warden calls expected, the evidence-gated closes wait: a key watch, district network or GAM run ledger
  loosening, or a change Warden cannot read, refuses them outright; since 0.1.38 an app added to the
  client-ID allow-list or made a service app holds only the flags whose scan saw it. So a stolen ADMIN
  session cannot list an attacker's app and close the flags it touches in the same minute. The person
  dismiss is not delayed — it is a person's judgement — but it refuses any account with a confirmed
  compromise, a key-watch alarm or an alarming verification, and every use is emailed to the team.
- **GAM is invoked with argument arrays, never a shell**, so OS command injection is not
  reachable; sweep/hunt queries are additionally constrained (`assertSweepSafe`, `verifyQuery`).
- **Settings that name an executable are allow-listed.** `gamPath` and the AI CLI program
  (`ai.command`) are checked before every spawn by `src/lib/exec-path.ts`. The path must be
  absolute and already in canonical form (`..`, `.` and `//` are refused, not resolved); its
  file name must be `gam` (or `claude` / `codex` for the AI CLI, matching the selected engine)
  and never a shell; and it must sit inside an install directory — `/opt/`, `/usr/bin/`,
  `/usr/local/bin/` or `/usr/local/lib/` for GAM, plus `/app/node_modules/.bin/` and the CLI
  installer's `/var/lib/warden/.local/bin/` for the AI CLI. The AI CLI may also be a bare
  `claude` / `codex`, found through the service's `PATH` (set by the unit file, not a setting);
  GAM never may. The AI CLI's flags are fixed in code and cannot be set at all. So a stolen or
  malicious ADMIN session cannot point either setting at `/bin/bash`, a file under `/tmp`, or
  any other program. The check is lexical: it does not follow symlinks or check ownership, so
  it does not defend against someone who can already write inside those install directories
  (`/opt/gam7` belongs to the `warden` user so GAM can update its own config) — keeping them
  root-owned, or limited to the `warden` user, is the host's job. Settings refuses to save a
  path the check would refuse to run, so a bad value fails at the form, not at the next job.
- **AI prompts are not on the command line.** The AI CLI receives its prompt on stdin, so report
  bodies and the assistant's data snapshot are not readable by other local users through `ps`
  or `/proc/<pid>/cmdline` while it runs.
- **Login is rate-limited per client address.** 5 failures per email+address and 20 per address,
  each per 15 minutes, lock for 15 minutes — keyed on the EXACT address, so a guesser locks only
  themselves, never an admin at their own desk (an IPv4-mapped address counts as its IPv4). An IPv6
  /64 — a whole VLAN on an enterprise network — is not one host: it locks only at 40 failures
  across accounts in 15 minutes, and once one email has 5 failures from a /64, attempts for that
  email from there go one at a time — 30 seconds after the last failure, doubling with each further
  failure up to 15 minutes, remembered for 24 hours and cleared by a successful sign-in. That slows
  a guesser rotating privacy addresses without letting a neighbour lock a responder out. Docker caveat: see docker/Caddyfile if the audit log
  shows a bridge gateway as every client's address. The
  attempt is counted synchronously before the password is checked, so a burst of parallel POSTs
  gets 5 guesses, not one each. The address is the LAST `X-Forwarded-For` entry (what nginx or
  Caddy saw; nginx appends `$remote_addr`, Caddy replaces the header for untrusted peers), with
  `X-Real-IP` only when there is no `X-Forwarded-For`; Caddy also overwrites `X-Real-IP`. That
  holds only while the proxy is the only way in (the VM app binds 127.0.0.1; on Docker only Caddy
  publishes a port). Put another proxy or load balancer in front and the last entry becomes that
  hop, so `clientIp()` must change with it. Failed, locked-out and successful sign-ins are audited.
- **Admin-issued passwords are single-use.** A password set by someone other than its owner
  (Users page create, reset or re-invite; `scripts/seed-admin.ts`) must be changed at the next
  sign-in: until then every page and server action redirects to /password and `/api/*` answers
  401 — except the public certificate download, `GET /api/tls/certificate` (certificate blocks only;
  refused if the file holds a private key), which answers anyone, signed in or not. The change needs the current password; a wrong one counts against the login throttle. It
  signs out the user's other sessions and is audited (`password_change` /
  `password_change_failed`). An admin cannot reset or re-invite their own account from the Users
  page. Upgrading does NOT flag existing accounts; see the README.
- **Sessions:** a 7-day absolute cap plus a 12-hour idle timeout. The alert-sound poll does not
  count as activity, so an unattended console is signed out after 12 hours — and the alert-sound
  banner says so (the sound is off) rather than looking armed.
- **Outbound HTTP is allow-listed:** CrowdStrike calls accept only CrowdStrike API hosts;
  RDAP and threat feeds are fixed endpoints. The one exception is the outside heartbeat and the
  watchdog webhook (Settings → Health, 0.1.30): each goes only to the `https://` URL an ADMIN
  pastes there (both blank by default; no user name or password allowed in it) and **follows no
  redirect** — a 3xx is recorded as a failed ping or post, so a redirect cannot send the request (or
  the webhook's body) to `http://` or an internal address. Each carries no personal data (the ping is
  a bare GET; the webhook names only the product, the condition and the job), has a 10-second limit,
  and only its HTTP status (and, for the ping, which scheduler condition made it `/fail`) is ever
  shown back. Each URL is a credential (a ping URL
  can mark the check healthy), so it is encrypted at rest, masked to its host in Settings, scrubbed
  from every error Warden records, and never printed in the settings audit row.
- **The deploy agent is not root (0.1.31).** `deploy/grant-deploy.sh` (optional, VM only) lets a
  key-only `warden-agent` account run one root command, the root-owned `/usr/local/sbin/warden-deploy`.
  That grants code execution as the `warden` user — npm runs package scripts — and so the GAM
  credential; it is a trade only for a workstation that already holds equivalent access. It did
  more until 0.1.31, though the script's header said otherwise: its sudoers entry let the agent
  `install` unit files it had staged into `/etc/systemd/system` (a unit with `User=root` runs
  anything as root, and sets its own environment — host gates included) and run a staged
  `setup-tls.sh` as root, and the deploy script ran `$APP_DIR/deploy/render-nginx.sh`, from the tree
  the agent had just staged, as root. Each was root for whoever held the key. Now the deploy script
  carries its own copies of the unit files, the nginx template and the renderer — embedded when root
  runs `grant-deploy.sh`, checked byte for byte — installs and runs only those (saving any unit it
  replaces in `/var/backups/warden-units/`), has the agent's own account check and archive the staged
  tree and the `warden` user unpack it (never taking `.env` from it), and never runs or even reads the
  agent's tree as root — a symlink swapped into the staging directory after a check would otherwise
  have had root archive `/etc` or `/root` into `/opt/warden`; the sudoers entry is that one command,
  and the script takes no arguments. Changing a unit
  file, the template or TLS needs a person with root. A host keeps the old, root-capable script and
  sudoers entry until root re-runs `grant-deploy.sh` (README, *Upgrading to 0.1.31*); the old script
  still runs `deploy/render-nginx.sh` from the tree, which is kept, unchanged, for it. Run root
  scripts from a tree root got independently of the agent (your own checkout), never from
  `/opt/warden` or a copy of it — whoever holds the key wrote those files, and copying them as root
  does not change that. `grant-deploy.sh --check` prints the sha256 of itself and of the six files it
  embeds, and each unit's diff against the installed one, so root can compare them with a trusted copy
  before anything is installed. The installer now installs unit files from the checkout it runs
  from, and `setup-tls.sh` refuses on a host without `/etc/warden/install.conf` rather than replace a
  hand-made nginx site with the installer defaults. `src/lib/deploy-scripts.test.ts` reads the scripts as text and
  fails if the sudoers entry names anything but the deploy script or the deploy script runs the
  app tree.
- **Host posture is checked, read-only (0.1.31).** The ADMIN **Host posture** page
  (`src/lib/posture.ts`) reports, as the `warden` user: plain HTTP (critical), an nginx allow list
  wider than private networks, certificate expiry, `.env` and GAM credential files readable beyond
  the `warden` user (stat only, never opened), whether the app's database account can UPDATE,
  DELETE or TRUNCATE the audit table (on a standard install it can: it owns the tables it
  migrates), secret settings stored without encryption (names only), host gates from writable
  files, a pre-0.1.31 deploy script, what the key watch recorded about Warden's own GAM key
  (0.1.36) and the GAM run ledger's reconcile (0.1.37). A check that cannot look — an unreadable file, a failed
  query, a throw, over 5 seconds — is *could not check*, never OK. Sudo rights, sshd and the
  firewall are not visible to the `warden` user and are not checked.
- **No district data in the repo.** Domains, addresses, IP ranges, hostnames and people's
  names live in the database or the gitignored `private/` directory. Tests use `example.org`
  and invented names.
- **PII retention is configurable.** Sign-in history, reviewed-benign flags, forwarded report
  bodies, student VPN notices and (0.1.37) the GAM run ledger — whose rows hold mailbox lists and
  search queries; 90 days by default, never under 14 — can be time-boxed (Settings → Data retention); the prune
  preserves confirmed-incident evidence and never touches the audit log. It is **off by
  default** (0 = keep), so a district sets retention to match its own records policy. Student
  VPN notices are likely a FERPA education record — treat the database accordingly (intranet
  only, encrypted bootstraps, access limited to the `warden` user and your DBAs).

## Data sent to the AI vendor
AI triage and the assistant are **off by default** (Settings → Claude). When a district turns
them on, Warden runs the vendor's CLI on the host — Anthropic Claude Code or OpenAI Codex,
signed in with the district's own account — and the following leaves the network for that
vendor:
- **Report triage** (run on demand from a report's page): the reported message's sender,
  recipient and subject, who reported it and when, and its body — the links Warden extracted,
  then the visible text — up to 6,000 characters.
- **Assistant** (ADMIN only): the question, any context the operator attached, and at the
  `read` / `investigate` access levels a snapshot of Warden's own records — recent report
  senders, subjects and reporters, the top open sign-in risk flags with mailbox, location and
  reasons, and recent job summaries and queries.
- **Settings health check:** a fixed test prompt, no district data.

That includes staff and possibly student email addresses and message content. Before turning AI
on, confirm that the vendor's data-use and retention terms for your account type fit your
district's FERPA posture and data-sharing agreements. Everything the model returns is advisory:
it never gates a sweep.

## Dependency / CVE hygiene
- **CI gate:** every push runs `npm audit --omit=dev --audit-level=critical`, so a critical
  advisory in a production dependency fails the build. Dependabot (`.github/dependabot.yml`)
  opens weekly PRs for npm, Docker base images, and GitHub Actions.
- **Release provenance:** each release signs the published image keyless with cosign/Sigstore
  over its digest and attaches an SPDX SBOM to the GitHub Release; it also runs an advisory
  Trivy scan whose HIGH/CRITICAL findings are printed in the release log (base-image CVEs are
  bumped by Dependabot rather than blocking every app release). Verify a pulled image with:
  `cosign verify ghcr.io/<owner>/warden@<digest> --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity-regexp 'https://github.com/<owner>/Warden/.*'`
- **Production runtime** dependencies are kept current; `npm prune --omit=dev` removes
  build/test tooling from the deployed host and image, so dev-only advisories (test runner,
  bundler) are not present in the running app. The Prisma CLI is kept as a production
  dependency on purpose — `prisma migrate deploy` runs at container start and on every host
  deploy — but it is a command-line tool invoked at startup, never imported by the web server,
  so its advisories are not reachable from a request. Prisma 7.10.1 pins `effect` 3.20.0 exactly
  (a ReDoS advisory, fixed in 3.22.1); `package.json` `overrides` lifts it to a patched 3.x for the
  CLI's config loader only. Remove the override once Prisma ships the fix.
- `npm audit` reported no known advisories at 0.1.47. (The `postcss` Next.js bundled until
  Next 16 is gone with 0.1.45.)

## Supported versions
The latest tagged release. Older tags do not receive backports.
