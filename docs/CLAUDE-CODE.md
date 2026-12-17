# Running and extending Warden with VS Code + Claude Code

Warden was built, and is run during real incidents, with [Claude Code](https://claude.com/claude-code)
in VS Code. You do not need that to use Warden — the console stands on its own — but if your team
already uses Claude, this is how to point it at Warden safely and get the most out of it.

There are **two different "Claudes"** around Warden. Keep them straight:

| | **In-app assistant** | **Claude Code in VS Code** |
|---|---|---|
| Where | The **Assistant** page inside the console, and AI triage on a report | Your editor / terminal, against this repository and (optionally) the host |
| Who | Any admin, in the browser | A developer or operator with repo + host access |
| Can do | Advisory answers; can *propose* a cleanup sweep that drops into the gated flow | Read and edit code, run scripts, deploy — with your own permissions |
| Runs as | The `warden` user on the host (your Claude subscription, no API key) | You |

This page is about both, starting with the in-app one because every admin has it.

---

## 1. The in-app assistant (no setup beyond enabling Claude)

The console has a built-in, **advisory** Claude:

- **Assistant page** — ask about an incident, a report, sign-in flags, or a campaign to clean
  up. It answers, and when the obvious next step is a mailbox cleanup it **proposes a sweep**:
  a pre-filled, *safe* Gmail scope with a **Load into Sweep** button. That button opens the
  normal **Scope → review → typed-confirm sweep** flow. Claude never runs the sweep; you do,
  after you see the dry-run. Admin only.
- **Report triage** — on a report, Claude can judge is-it-phish, pull payload hosts and lure
  strings, and suggest a safe scope query.

**Enable it:** Settings → **Claude**. Warden runs the Claude Code CLI on the host as the
`warden` user, using that user's own Claude session — there is no API key stored. On a headless
box, sign that session in once:

```bash
ssh -L 8765:localhost:8765 your-warden-host
sudo -u warden -H claude        # then follow the printed URL to log in
```

On a Docker install, run `docker compose run --rm warden claude` on the Docker host instead (not
`docker compose exec`, which skips the entrypoint and would sign the CLI in as root).

**Prefer OpenAI Codex?** It's the one other allowed program. Choose **Settings → Claude → AI
engine: codex** and sign in once with `sudo -u warden -H codex login` (or put `OPENAI_API_KEY` in
the warden-web service environment). Neither installer installs Codex: on a VM, install it
yourself where the allow-list accepts it (with the installer's Node, `sudo npm install -g
@openai/codex` puts it in `/usr/bin`); the Docker image ships only the Claude CLI. You do not
edit the CLI command: only its first line (the program's location, for an install outside
`PATH`) is ever used, and the flags are fixed in code.
Triage and the Assistant then run through Codex instead; everything else — the allow-listed
binary, the advisory-only posture, the gated sweep flow — is identical.

Everything the in-app assistant does is advisory. A model verdict never gates a sweep — the
guard rails (no sender-only scopes, responders protected, trash-not-delete, typed confirmation)
apply to a sweep Claude proposes exactly as to one you type. The only programs the AI setting may
launch are `claude` and `codex`, either bare (found on the service's `PATH`) or at an absolute
path inside an install directory; the flags are fixed in code and the prompt goes on stdin, so a
tampered setting can't become host code execution.

---

## 2. Claude Code in VS Code — operate an incident

This is the developer/operator tool the maintainers use. Install the **Claude Code** extension
in VS Code (or run the CLI), open this repository, and sign in to your Claude account.

Good uses during an incident, in rough order of how often they come up:

- **Scope a campaign.** "Find every staff mailbox that got mail from `example-lookalike.com` in
  the last 60 days, grouped by sender." Claude writes a small read-only GAM query, you run it,
  and you get the real footprint instead of a guess. On the Warden box, run it through Warden:
  `sudo -u warden -H npm run gam -- <arguments>` — a raw GAM command there uses Warden's own key with
  no record, and the key watch shows it as an unexplained use (an alarm in alarm mode).
- **Clean it up safely.** Once you've seen the scope, have Claude draft the **subject-scoped**
  sweep (never sender-only), run a **dry-run** that lists exactly what would move, confirm no
  legitimate mail is caught, then trash + label — recoverable, never hard-deleted.
- **Check an account.** Sign-in history, OAuth grants, forwarding/delegates, sent-mail blast —
  the same signals the console surfaces, pulled on demand for one mailbox.
- **Draft the write-up.** An incident report, a peer advisory, a notice to staff — from the
  facts you just gathered.

**The rules that keep this safe** (and that the maintainers follow):

1. **Read-only first.** Enumerate and count before you change anything. Every destructive step
   gets a dry-run you eyeball.
2. **Confirm before any mass change.** A sweep across mailboxes, a bulk label, a hold — you
   approve the exact scope and count first. Trash, never delete.
3. **The host stays least-privilege.** The web app runs unprivileged on purpose; mail deletion
   is gated behind a root-owned flag (`WARDEN_ALLOW_DESTRUCTIVE`). Don't wire around that.
4. **Nothing district-specific goes in the repo.** This repository is public. No real domains,
   IPs, hostnames, staff names, or incident identifiers in code, comments, tests, or docs —
   tests use `example.org` / `example.edu`, TEST-NET IPs, and invented names. Scrub before you
   push.

---

## 3. Claude Code in VS Code — extend Warden

Warden is deliberately uniform, so adding a feature is mostly "follow the nearest example." Point
Claude Code at these patterns:

- **A new setting** → add a field to `WardenSettings` and `DEFAULTS` in
  [`src/lib/settings.ts`](../src/lib/settings.ts), then a descriptor in the `FIELDS` array — the
  Settings form renders itself from that array. Secrets get `sensitive: true` (encrypted at
  rest, masked in the browser). The descriptor needs a `help:` string: what it does, its safe
  default, and what goes wrong if it is set badly. It is the "?" beside the field and the setting's
  entry in the Help guide.
- **A new detector** → put the pure logic in `src/lib/<thing>.ts` with a `src/lib/<thing>.test.ts`
  beside it (vitest), add a table to `prisma/schema.prisma` + a migration under
  `prisma/migrations/`, and a page under `src/app/<thing>/`. Add the page to the nav list in
  [`src/lib/nav.ts`](../src/lib/nav.ts) (and an icon to `ICONS` in `src/components/Nav.tsx` — never
  an `href:` entry in Nav.tsx itself), a `page.<name>` entry in [`src/lib/help.ts`](../src/lib/help.ts),
  and `<HelpTip id="page.<name>" />` in the page's heading.
- **A new finding, state or action** → give it an entry in `src/lib/help.ts`: a finding says why it
  fired and what "clear" looks like; an action that changes Google says what it changes, who may use
  it and how to undo it. Add a `docs/RUNBOOK.md` entry for a new detector.
  [`src/lib/help.test.ts`](../src/lib/help.test.ts) fails on any of the above that is missing, and
  on district data in help text — that is what CLAUDE.md's Documentation rule is held to.
- **A scheduled job** → add one entry to `SCHEDULED_JOBS` in
  [`src/lib/schedule.ts`](../src/lib/schedule.ts) (key, label, the settings path of its interval and
  any on/off switch, and `every(settings)`), and its runner to `RUNNERS` in
  [`scripts/tick.ts`](../scripts/tick.ts) — tsc fails until both exist. One systemd timer runs
  whatever is due, and the cadence is a Settings field so an admin can change it mid-incident without
  a shell. That one table is also what the failed/overdue banner, the queue pages' freshness lines and
  the watchdog read, so the job is watched (stuck, overdue, failing) without further wiring; a job
  must throw when it could not do its work, so the run is recorded as failed and counted. The outside
  heartbeat (`src/lib/heartbeat.ts`) pings between jobs and says `/fail` from STORED state (a job
  failing or stuck, the console's watchdog stale, the worker not taking jobs) — never from one pass —
  so do not add a per-pass "a job failed" signal to it.
- **An on-demand read job** (a button that queues a job and shows a report) → add a value to
  `WardenJobKind` with an `ALTER TYPE … ADD VALUE IF NOT EXISTS` migration, a `case` in `runOne`
  ([`src/lib/worker.ts`](../src/lib/worker.ts)) that returns `completed: false` when any read did
  not complete (that is what makes the job INCOMPLETE rather than DONE), a `jobkind.<KIND>` help
  entry, and its panel on the job page. Store a structured result in `WardenJob.resultJson` and
  render the verdict from it on every page load, so a missing or unreadable result shows as
  unknown, never as empty. Put the GAM argv builder and parsers in a pure `src/lib/<thing>.ts`
  and the GAM/database glue in `src/lib/<thing>-run.ts` with an injectable reader for tests;
  every read goes through `gamRead` (`src/lib/gam-read.ts`) with a `maxBytes` cap — the worker
  runs inside the web server, so an unbounded read can exhaust its memory or exceed V8's largest
  string and take the console down; over the cap the read FAILS. Since 0.1.37 every GAM launch goes
  through `runGam` ([`src/lib/gam-exec.ts`](../src/lib/gam-exec.ts)): a GAM argument shape that
  [`src/lib/gam-target.ts`](../src/lib/gam-target.ts) does not know is REFUSED at run time
  (`GamShapeRefused`), so a new command gets its entry and a test there, or the job passes its mocked
  unit tests and fails in production. A new entry point sets its context — `withGamContext` in a
  server action or the worker, `runByHand` (`scripts/cli-context.ts`) in a script — or its runs are
  recorded as *unattributed* (a Host posture warning). The worked example is the dependency
  check: [`src/lib/admin-dependency.ts`](../src/lib/admin-dependency.ts) and
  [`src/lib/admin-dependency-run.ts`](../src/lib/admin-dependency-run.ts).
- **A team email from a detector** → use the one rule in [`src/lib/notice.ts`](../src/lib/notice.ts):
  `sendUnnotified` when the item's table has a `notifiedAt`/`notified` column, otherwise
  `sendWithPending` with a `<job>_notice_pending` settings row — never both for one item. An item is
  marked emailed only after `sendMail` returned `'sent'`; `sendMail` never rejects, so a `.catch()` on
  it is dead code — read the status. Record everything else first, then make the job THROW with the
  returned `error` so a send that did not go fails the run and is retried by the next one. A scheduled
  job whose new items may be zero still calls it, so a carried email is not stuck waiting for new work.
  Write a pending list with `writePending` (never a hand-rolled `slice`): it keeps the oldest ids,
  logs and counts an overflow, and the error and the next email must say so (`droppedSentence`,
  `withDroppedNote`). Save the list even when the run throws (a `finally`, or `addPendingIds` on the
  catch path) — items already stored must not lose their email to a later database error.
- **A row a detector reopens** (a forward back after removal, a finding that cleared and returned)
  → the reopening write also clears `owner`/`ownedAt`: a new episode is nobody's until taken.
- **Something a person must act on** → make it a source of the needs-a-human queue in
  [`src/lib/open-work.ts`](../src/lib/open-work.ts): a where clause, a pure `isOpen` predicate (the
  tests run the queue with the where clauses ignored, so the predicate must hold on its own), a
  mapper to `OpenWorkItem` (its age starts when it first needed a person; `href` is its own page,
  where it is decided), an SLA field under `openWork` in Settings, an `openwork.<source>` help entry,
  and `owner`/`ownedAt` columns so *Take it* works (a conditional write; `system:` owners are jobs,
  not people). A source whose query fails must come back unreadable, never empty.
- **A host-posture check** (something about the host itself, on the ADMIN **Host posture** page) →
  add its kind to `POSTURE_KINDS` in [`src/lib/posture.ts`](../src/lib/posture.ts) with a pure
  `assess…()` that returns ok / warn / critical / unknown, read the host through an injected
  `PostureDeps` function (the real one goes in [`src/lib/posture-host.ts`](../src/lib/posture-host.ts)),
  and run it under `guard()` in `runPostureChecks` so a throw or a hang is *unknown*. "Could not
  check" is always unknown, never ok. Stat credential files; never open them, and never return a
  value, file contents or an environment value. The fix command goes in `HOST_CMD` in
  [`src/lib/runtime.ts`](../src/lib/runtime.ts) (VM and Docker), never in the page. Add a
  `posture.<kind>` help entry; `help.test.ts` fails without it.
- **A host command or path the console shows** → `HOST_CMD` / `HOST_PATHS` in `src/lib/runtime.ts`,
  for both the VM and Docker. A root step runs from a tree root got independently of the deploy
  agent (its own checkout), never from `/opt/warden` or a copy of it, which the `warden` user — and
  so the deploy key — can write.
- **A change to a systemd unit file or the nginx template** → the release notes must say so: since
  0.1.31 the agent's deploy script carries root-approved copies of them, so a host that deploys with
  `deploy/grant-deploy.sh` picks the change up only when root re-runs it. Never make the deploy script
  run anything from the staged or installed tree as root, or read the staging directory as root
  (`src/lib/deploy-scripts.test.ts` fails if it does), and keep `deploy/render-nginx.sh` rendering the
  same site for deploy scripts installed before 0.1.31 — without spelling the app tree's path to it in
  a comment (the Host posture check reads the deploy script's code for that path, and this file is
  embedded in it).
- **Anything that mutates mail** → it goes through the existing gated flow (scope → sweep), with
  `assertSweepSafe` refusing unsafe scopes. Don't add a second path.

Ask Claude to write the test first, run `npx vitest` and `npx tsc --noEmit`, and show you the
diff before you commit.

---

## 4. Deploying

The repository ships two install paths (a VM via `deploy/install.sh`, or Docker). The **Updates**
page in the console tells you when a newer Warden has shipped and shows the changelog *before* you
upgrade — Warden never updates itself, because upgrading is a deliberate root action on the host.
Whichever path you use, back up the database before a major upgrade and read the release notes
first.

**Letting Claude Code deploy (VM only, optional).** `deploy/agent-access.sh` creates a key-only
`warden-agent` account for a workstation's Claude Code sessions, and `deploy/grant-deploy.sh` lets
it run one root command: `sudo /usr/local/sbin/warden-deploy`, after copying a tree to
`/home/warden-agent/staging` (exclude `node_modules`, `.next`, `.git`, `private` and `.env`). That
grants code execution as the `warden` user — and so the GAM credential — and, since 0.1.31, not
root: the deploy script runs nothing from the staged tree as root and installs only the unit files
and nginx config root approved when it ran `grant-deploy.sh`. So a release that changes a unit file
or the nginx template needs a person to re-run `grant-deploy.sh` as root — from a copy of the
release root got independently of the agent, never `/opt/warden`, with `--check` first to compare the
seven files' hashes and read each unit's diff — and TLS is a person's job (`setup-tls.sh`). Never ask an agent to work around that; the README's *Optional: let an agent
deploy* and the runbook's *Host posture and the deploy key* have the root steps. Check for queued or
running jobs before deploying: the deploy restarts the console, and its job worker with it.

---

## What *not* to do

- Don't give the **in-app** assistant the ability to execute — it is advisory by design, and
  making an ADMIN browser session able to run host commands as `warden` (which holds the GAM
  service-account key) is exactly the attack surface that design avoids.
- Don't commit anything from your district. If in doubt, grep your diff for your domain, your IP
  ranges, and staff names before pushing.
- Don't bypass the sweep guard rails, in code or by hand. They exist because a real incident
  showed what a sender-only sweep deletes.
