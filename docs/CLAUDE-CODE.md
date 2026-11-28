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
  and you get the real footprint instead of a guess.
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
  rest, masked in the browser).
- **A new detector** → put the pure logic in `src/lib/<thing>.ts` with a `src/lib/<thing>.test.ts`
  beside it (vitest), add a table to `prisma/schema.prisma` + a migration under
  `prisma/migrations/`, and a page under `src/app/<thing>/` plus a `Nav.tsx` entry.
- **A scheduled job** → add a `JobKey` and an entry to the `jobs` array in
  [`scripts/tick.ts`](../scripts/tick.ts); one systemd timer runs whatever is due, and the
  cadence is a Settings field so an admin can change it mid-incident without a shell.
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

---

## What *not* to do

- Don't give the **in-app** assistant the ability to execute — it is advisory by design, and
  making an ADMIN browser session able to run host commands as `warden` (which holds the GAM
  service-account key) is exactly the attack surface that design avoids.
- Don't commit anything from your district. If in doubt, grep your diff for your domain, your IP
  ranges, and staff names before pushing.
- Don't bypass the sweep guard rails, in code or by hand. They exist because a real incident
  showed what a sender-only sweep deletes.
