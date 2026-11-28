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
- **Sweeps are bounded, and the bounds are host settings too.** One query sweep acts in at most
  500 mailboxes and trashes at most 50 messages per mailbox, and must run within 60 minutes of the
  scope it came from. Over a ceiling, too old, or a scope with no finish time is REFUSED before GAM
  runs — never truncated. GAM is given the scope's own mailboxes (`users a@x,b@x,…`), never
  `domains_ns <domain>`, so a sweep cannot reach mail its scope did not measure; a copy that lands
  elsewhere afterwards is reported by the verify, not swept. Overrides: `WARDEN_SWEEP_MAX_MAILBOXES`,
  `WARDEN_SWEEP_MAX_PER_MAILBOX`, `WARDEN_SWEEP_MAX_SCOPE_AGE_MIN` — same trust model as
  `WARDEN_ALLOW_DESTRUCTIVE` (the root-owned drop-in, or the compose `.env`). "Max messages to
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
  401. The change needs the current password; a wrong one counts against the login throttle. It
  signs out the user's other sessions and is audited (`password_change` /
  `password_change_failed`). An admin cannot reset or re-invite their own account from the Users
  page. Upgrading does NOT flag existing accounts; see the README.
- **Sessions:** a 7-day absolute cap plus a 12-hour idle timeout. The alert-sound poll does not
  count as activity, so an unattended console is signed out after 12 hours — and the alert-sound
  banner says so (the sound is off) rather than looking armed.
- **Outbound HTTP is allow-listed:** CrowdStrike calls accept only CrowdStrike API hosts;
  RDAP and threat feeds are fixed endpoints.
- **No district data in the repo.** Domains, addresses, IP ranges, hostnames and people's
  names live in the database or the gitignored `private/` directory. Tests use `example.org`
  and invented names.
- **PII retention is configurable.** Sign-in history, reviewed-benign flags, forwarded report
  bodies and student VPN notices can be time-boxed (Settings → Data retention); the prune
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
  so its advisories are not reachable from a request.
- Known accepted items: Next.js bundles a `postcss` flagged for build-time source-map/stringify
  issues; Warden processes only first-party CSS at build, so it is not attacker-reachable at
  runtime. It clears when Next ships the patched transitive version.

## Supported versions
The latest tagged release. Older tags do not receive backports.
