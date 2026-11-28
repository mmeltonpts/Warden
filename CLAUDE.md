# Warden — read this first

Phishing incident response for a K-12 district: ~1,360 staff mailboxes, ~6,300 student
mailboxes, one GAM service account with domain-wide delegation. A mistake here deletes a
partner district's IEP casework, or quarantines a student self-harm alert.

## Configuration rules (apply to every project, not just this one)

**Every configurable thing lives in the database and the Settings UI.** Not `.env`, not a
constant, not a flag someone has to SSH in to change. If an operator could plausibly want
it different, it is a setting with a form field.

**Secrets in the database are encrypted at rest.** AES-256-GCM via `src/lib/crypto.ts`.
Encrypted values are stored as `enc:v1:<iv>:<tag>:<ciphertext>` so an unencrypted legacy
value is obvious on sight and can be migrated in place. Never store a credential, API key,
or service-account path as plaintext in a settings row.

**`.env` carries bootstraps only** — the three secrets that must exist before the database
can be read at all:

    DATABASE_URL          where the settings live
    SESSION_SECRET        session signing
    WARDEN_MASTER_KEY     unwraps the encrypted settings

Anything else in `.env` is a bug. (Cookie `Secure` follows the protocol nginx reports, and
the theme is a setting — neither belongs here.)

**Docker is the same rule in a different place.** The compose `.env` beside
`docker-compose.yml` lives on the Docker host and carries the bootstraps, the host answers
(port, sites, allow list), `WARDEN_ALLOW_DESTRUCTIVE` and the sweep limits below — the container
cannot write it, which is what makes it an acceptable home for the gates. Host-side commands shown in the
console come from `src/lib/runtime.ts`, never hard-coded.

### The one deliberate exception

**`WARDEN_ALLOW_DESTRUCTIVE` is NOT a UI setting and must never become one.**

It lives in a root-owned systemd drop-in at
`/etc/systemd/system/warden-web.service.d/10-destructive.conf`. It is the gate on
district-wide mail deletion. A setting in the UI can be flipped by anyone who steals a
session cookie or finds an XSS; this one requires root on the host and a service restart.

It previously lived in `.env` — which the deploy agent can write, since it executes code as
the `warden` user. That made the gate decorative. If you find yourself moving it back for
convenience, you are removing the only thing standing between a stolen session and 7,697
mailboxes.

The per-sweep limits are the same class of host gate, in the same drop-in (or compose `.env`),
and never a UI setting — a ceiling a stolen ADMIN session can raise is not a ceiling:
`WARDEN_SWEEP_MAX_MAILBOXES` (default 500), `WARDEN_SWEEP_MAX_PER_MAILBOX` (default 50),
`WARDEN_SWEEP_MAX_SCOPE_AGE_MIN` (default 60), `WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS` (unset =
internal senders locked protected, and the staff domain they key on locked once set) and
`WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS` (unset = the four built-in subjects cannot be removed).

## Operational rules, each paid for in September 2026

**Gmail search cannot reliably match a bare domain inside a URL.** A scan for
`downloaddocc.com` returned ZERO hits for a domain provably present in message bodies.
Scope on LURE TEXT; confirm payloads by fetching bodies. Content-compliance rules are
different — they substring-match the body and *will* match the URL.

**Never sweep on `from:` alone.** A sender-scoped sweep of a compromised partner-district account would
have destroyed 51 live IEP and case-conference messages. `assertSweepSafe()` refuses it.

**A negated term excludes; it never narrows.** `-"zzqx"`, `""`, a bare `subject:` and
`subject:x OR newer_than:7d` all passed the old substring check as "narrowed" (S3) — each matches
nearly everything. `sweepQueryReason()` reads the query as Gmail does, and refuses anything it
would have to guess about: any OR, AROUND, a `-` that might bind to the wrong term, a trailing
`-`/`NOT` (which would bind to the appended exclusions), look-alike or invisible characters. A
guard that has to guess what Gmail will match must not guess in favour of deleting.

**A sweep reaches only the mailboxes its scope measured** (`users a@x,…`, never `domains_ns`), and
only within the scope-age window. A ceiling measured on one set and enforced on another is not a
ceiling: scope `subject:the after:<today>` at 00:05 found 3 mailboxes, and the same query swept
domain-wide at 17:00.

**Never HUNT on `from:` alone either.** The same fact bites without deleting anything. An
unscoped sender indicator returned 1,981 findings in one 45-day dry run — mostly a partner
district's athletic director sending "Cross Country" and "Weather Protocol", because that
account was compromised for a few days and is a real colleague the rest of the time. Every
sender term carries a date window around `firstSeen` (`hunt.senderWindowDays`, defaulting
to 5); `huntTerms()` has no branch that emits a bare `from:`. A hunt nobody reads fails the
same way a hunt that finds nothing does.

**Never attribute a hit to an indicator you cannot show matched.** Gmail matches lure
strings against the BODY, which `print messages` does not return, so subject-matching is
the only attribution available and it often finds nothing. The first version fell back to
"the first lure string in the list" and labelled every unrelated message with an indicator
from a different campaign. Unattributed is a fact; a wrong attribution sends an analyst
after the wrong attack.

**Always verify after acting.** A bulk sweep reported success while one copy survived
unlabelled outside the Inbox in one mailbox. Every SWEEP auto-queues its VERIFY.

**An empty result and a failed result are not the same thing.** This is the most repeated
bug in this codebase, and it always reads as good news. `readIfExists` returns `''` on any
error and the CSV parser returns `[]` for anything under two lines, so a GAM killed at the
scan timeout produces exactly the same zero rows as a genuinely clean domain. `doVerify`
said `clean = rows.length === 0` and printed **"Verified clean"** in green while writing
`verified: true` to the audit log — the founding incident rebuilt inside the check that
exists to catch it. Same shape in `doAccountCheck` ("clean — no persistence indicators"
over a GAM that never ran) and in `runOne`, which set `status: 'DONE'` unconditionally
while `exitCode` was stored and read by nothing — `grep -rn "exitCode|timedOut" src/app`
returned zero hits.

Every job now carries `exitCode` and `timedOut`, `DONE` requires both to be good, and
anything else is `INCOMPLETE`, which closes the sweep gate and never renders green.
**Silence must mean "checked and clear", never "could not check"** — an inconclusive verify
emails, exactly as survivors do.

Two more shapes of the same bug, closed 2026-10-14. `run()` resolved before the stdout write
stream had flushed (only stderr was awaited), so a verify could parse a CSV missing its tail —
`captureToFiles` now awaits both streams and rejects on a stream error. And an output file that
was empty or unreadable parsed as zero rows: `readOutput` throws, and `messagesOutputReason`
makes an empty or header-less file from a completed run INCONCLUSIVE (GAM 7 prints the header
row even for zero results — a clean verify on the box is a 49-byte file). Same day: the worker's
job claim is a conditional `updateMany` where QUEUED, so a cancel that lands first stays
cancelled; a SWEEP re-checks its operator (still enabled, still RESPONDER/ADMIN) at execution;
the hand-picked path refuses protected findings and reads each trashed id back from Trash; the
scheduler's lock is a conditional claim; and the AI CLI runs with fixed flags (no tools), an
empty working directory and a minimal environment.

**A verify must measure the set the sweep actually touched.** `runVerify` omitted
`protectiveSuffix`, so every responder copy the sweep deliberately spared came back as a
"survivor" and alerted every time staff used the Phish Alert Button — a verify that cries
wolf by construction is as useless as one that always says clean. It also inherited the
operator's scope query, which may lack `in:anywhere`, and the surviving copy in the
founding incident was unlabelled and *outside the Inbox*: exactly where a default-scope
query cannot look. `verifyQuery()` forces both, with tests.

**A zero-result scope is a reason to re-read the query, never a reason to sweep.** The gate
requires at least one finding, because a scan for a domain provably present in message
bodies returned zero.

**Extract every link and decode redirect wrappers.** A payload behind
`google.com/url?q=` was invisible to a filter that excluded "google", and a `head -2`
truncated another. Both let real phish through a verification that reported clean.

**Never sweep responders.** `[Phish Alert]`, `DO NOT OPEN`, `Phishing Alert`, `Heads Up`
and internal senders are excluded from every sweep. Those messages are the record of who
caught the attack. Enforced in code (`enforceSweepProtections`, in getSettings and again in the
worker), not by a setting: Settings can only add subjects. Internal senders become sweepable only
when the host sets `WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1` AND an ADMIN turns the toggle off — for a
lure sent FROM a compromised internal account. Turn it back on afterwards. A built-in subject is
removable only when the host sets `WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS=1` — for a lure whose own
subject contains one. **Protection read from sender-written fields must not shrink what a sweep
can reach:** a finding counts as an internal sender only when its From names exactly one bare
address in the staff domain (`findingSender()`); any From with a display-name address, a comment,
a stray quote or a second mailbox is stored whole as `From: <raw>` and is never internal, because a
sender who writes the header can make a single "parsed" address say anything; rows that look like
Warden's own mail are stored (flagged `ownTraffic`), not dropped; and a query sweep's mailbox list
leaves out only mailboxes whose every match is an internal sender, which `-from:<staff>` excludes
anyway. A lock on a protection covers the setting it keys on: the staff domain is locked once set.

**Trash, never delete.** Recoverable, and it stays available as evidence.

**Measure a content rule against live mail before enabling it.** A superintendent-
impersonation rule quarantined 164 legitimate replies in one day, and a later version
caught student-safety alerts because two unrelated staff shared the impersonated
superintendent's first and last names between them. Name matching on independent tokens
does not work in a district with 16 Amandas.

**SPF/DKIM/DMARC passing means nothing.** Every confirmed attack came from a genuinely
compromised, fully authenticated partner-district account.

## Detection rules

**Score against the baseline as it was BEFORE the scan window.** Otherwise an intrusion
teaches the baseline that the intruder is normal.

**A network seen once is not normal.** `buildBaseline` requires two sightings. Once is what
a first intrusion looks like.

**A consumer VPN is one fact, not three.** A privacy relay presents a new network, a new
ASN and a new region simultaneously, because that is the product. Scoring all three as
independent signals counts one fact three times and reliably reaches the threshold — which
is how ~90 Cloudflare WARP sign-ins became flags in a single backfill with none of them
suspicious. When RDAP classifies the netblock as an anonymizer, the novelty of the exit
node scores once and lightly. Everything the VPN does not explain — Google's own verdict,
a relayable MFA challenge passed, a filter created — still scores in full, which is what
stops a VPN being a hiding place. **ASN alone cannot decide this:** AS13335 is Cloudflare,
which carries both WARP and attacker proxying. RDAP names the registered owner; the ASN
list is only the fallback for when it cannot.

**On the district network lowers risk, like a passkey.** A sign-in from `districtIpPrefix`
is somebody in a building behind the firewall, and a new /24 inside that range is a new
VLAN, not an intrusion — so the novelty trio is suppressed and the score drops 25. It is
not a free pass: Google's suspicious verdict and sensitive Gmail actions still score in
full, because a compromised district machine or a malicious insider is exactly the case
where "it came from inside" is the wrong conclusion.

**Passkeys lower risk, they do not raise it.** Two staff were both flagged suspicious by
Google and both used passkeys, which cannot be relayed. Score
−60.

**Carrier geolocation is not travel.** AT&T Mobility IPv6 (AS7018) geolocates to Texas
wherever the handset is, and consumer ISPs geolocate to the nearest metro hub, often in the
next state. Surface these for a phone call; never auto-remediate on them.

**`Allowing an app access to Google data` is routine OAuth consent** — 30 of 31 risky-action
events. Only `Access sensitive Gmail action (…filters…)` mattered, and it fired exactly once,
on the one account genuinely taken over. **The consent is not the signal; what it grants is.**
The scanner resolves the app from the token log (`resolveGrant`) and passes it to
`assessRisk` as `grant`: an identity-only app ("sign in with Google") is surfaced as benign
so a flag raised for other reasons shows plainly the grant was not the problem, while a
grant that can read or change mail scores like filter creation (+45, review-framed — a
native mail client like Outlook legitimately holds a mail scope, so it corroborates, it
does not flag alone). This is also why a mail-focused sweep can read clean over a real
token takeover: the persistence is the OAuth grant, not anything in the mailbox.

## Codebase rules

- **Cross-instance state pins to `globalThis`.** `instrumentation.ts` and route handlers do
  not reliably share a module instance. A second worker runs every job twice — for a SWEEP
  that means trashing mail twice and racing its own verify.
- **Write files in binary mode.** `io.open(p,'w')` in Python is text mode on Windows and
  silently converts LF to CRLF. A CRLF shebang fails as `bash\r: command not found`, and
  CRLF on `set -euo pipefail` makes it an invalid option name — the script then runs on
  **without** strict mode. `.gitattributes` pins `eol=lf`.
- **Never trust a piped exit code.** `cmd | tail` reports tail's status.
- **An error handler must not be able to throw.** `catch (e) { ... (e as Error).message.slice(0, 300) }`
  looks fine and is a trap: `catch` receives `unknown`, and when the thrown value has no
  `message` the `.slice` throws from inside the handler. The new TypeError then replaces
  the original failure and propagates out of the function that existed to report it. The
  KnowBe4 sync failed ten consecutive scheduled runs recording
  `Cannot read properties of undefined (reading 'slice')` — which names no system, no host
  and no cause, because the real error was destroyed by the code describing it. Use
  `errText()` from `src/lib/errors.ts`. Reading a property is also code: a getter can
  throw, so `errText` guards every access and wraps its own body.
- **Never leave a child process's stderr as an unread pipe.** GAM writes one progress line
  per mailbox to stderr. Across 1,363 mailboxes that overflows the 64KB pipe buffer and GAM
  blocks forever on the write, while the parent waits on stdout that never arrives. It does
  not look like a deadlock — it looks like a slow scan. Diagnose with CPU time vs elapsed:
  8 seconds of CPU across 21 minutes of wall-clock, state `S`, is a blocked write. Either
  drain it (`child.stderr.on('data', …)`), pipe it to a file as `gam.ts` does, or pass
  `stdio: ['ignore', 'pipe', 'inherit']`. Bare `spawn(cmd, args)` pipes stderr by default,
  so omitting `stdio` is the bug.
- **No district data or credentials in tracked files.** This repository is public. Domains,
addresses, IP ranges, hostnames and people's names belong in the database (entered through
the setup wizard) or in the gitignored `private/` directory — never in code, comments,
tests or docs. Tests use `example.org` / `example.edu` and invented names. **Encoded values
count:** check base64, URL-encoded and tracking parameters in captured lure fixtures (`me56=`,
`?e=`, `?u=`) — a 2026-09-30 eSign fixture carried a real staff address as base64 in a
click-tracking fragment while every visible name in it was invented.
- **An inline `'use server'` action never references settings from the component's scope.** Next
  serialises every captured value into the rendered form as an encrypted bound argument, so
  `s.domains[x]` inside an action shipped the whole decrypted settings object, secrets included,
  to every viewer (S2). Call `getSettings(prisma)` inside the action and capture only non-secret
  ids. After `next build`, `encryptActionBoundArgs(` in `.next/server/app/**/page.js` shows what
  each page binds.
- **A state change is a conditional write on the state the operator saw**
  (`updateMany where {id, state: from}`); count 0 means someone else got there first, so say so
  instead of overwriting. Validate a posted state with `parseState(v, Object.values(<Prisma
  enum>))`, never `as never`. A write that copies a verdict onto another row — a twin mirror, a
  job, a bulk id list — adds `...spareConfirmed(Object.values(<that table's enum>), role, note)`
  (role `null` in a script). Never hand-write a `notIn` list of confirmed states:
  WardenReportState has no CONFIRMED_COMPROMISE, Prisma rejects it at runtime, and a swallowed
  rejection stops the mirror without anyone being told.
- **An account action takes its target from the job, never the form.** `bindResponseTarget`
  reads the mailbox from the ACCOUNT_CHECK row, and `workspaceAdminRefusal(gamPath, mailbox,
  action, role)` runs before GAM — pass the real action and role. Anything that creates an
  ACCOUNT_CHECK runs `checkTarget(mailbox, settings.domains)` first.
- **A setting that names a program is allow-listed, never deny-listed.** gamPath's old prefix
  denylist passed `/bin/bash`, `/opt/../tmp/x` and `//tmp/x`; the AI CLI's basename check passed
  `/tmp/claude`. `exec-path.ts` decides: absolute, canonical (normalising must not change it),
  the right file name, inside an install directory. Every spawn of gamPath calls
  `assertGamPath()` first, and Settings refuses to save a path it would refuse to run. The AI
  prompt goes on the CLI's stdin, never in argv, because argv is world-readable.
- **`currentUser()` can throw Next's redirect** (an account that must change its password).
  Never call it, `requireUser` or `requireRole` inside a try/catch that swallows errors. A new
  non-`/api` route handler that such an account must reach goes in `mustChangeGate`. The
  middleware stamps `x-warden-path` on every request and overwrites a client-sent one; do not add
  matcher exclusions for page paths, or that page accepts a forged header.
- **Any new code path that checks a password uses `beginLoginAttempt()`** before its first
  await, and settles it with `loginAttemptFailed()` / `loginAttemptSucceeded()`. Never
  `loginLockRemainingMs()`, then an await, then `recordLoginFailure()`: 40 parallel POSTs got 40
  guesses that way.
