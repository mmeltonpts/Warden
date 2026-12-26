# Incident runbook

What to do, in order, for the six things Warden is built to handle, (section 7) the check to run
before you suspend an admin or service account, (section 8) an app granted access to mail, Drive
or admin data, (section 9) an external forward — personal, partner or other, and how much mail it
could have sent out, (section 10) a district Google key used from outside the district network (the key
watch), and (section 11) a use of Warden's own key from inside the network that no GAM run explains (the GAM run
ledger). What the location of a sign-in does and does not tell you, and the home-region
label, are [Where a sign-in came from](#where-a-sign-in-came-from-ip-location-and-home-regions); working
down a large sign-in queue safely — the backlog scan, the evidence-gated bulk close and (0.1.38) an ADMIN's
person dismiss of flags they have read — is
[Clear the sign-in backlog](#clear-the-sign-in-backlog-backlog-scan-and-bulk-close). How the host itself is set up — plain HTTP, who can reach the console, the
certificate, credential file modes, the audit table, the deploy key — is
[Host posture and the deploy key](#host-posture-and-the-deploy-key); stopping the browser's certificate warning on
every admin's device is [Trust the console's certificate](#trust-the-consoles-certificate-browser-warnings). If Warden itself goes quiet — the scheduler
stopped, a job stuck, overdue or failing run after run — see
[Warden went quiet](#warden-went-quiet-watchdog-and-outside-heartbeat). Everything here goes through the console
and is audited. One thing can be automatic, and only when root on the host turns it on: the
data-export watch suspending a staff account (section 4). To see everything waiting for a person
across all of these at once, and who has it, see
[Work the needs-a-human queue](#work-the-needs-a-human-queue-and-the-daily-digest).

Roles: **ANALYST** reads, **RESPONDER** can sweep and run account actions (except password reset
and un-suspend), **ADMIN** can do everything plus reset, un-suspend, manage users and quarantine.

**In the console:** the **Help** page (`/help`, every role) explains every page, finding, triage
state, action and setting in a few lines, and the small "?" beside each one opens the same entry.
Use it for "what does this pill mean" and "can this be undone"; use this runbook for what to do, in
order. Each Help entry that has a procedure names the runbook section below.

---

## 1. A reported phish (Phish Alert Button / forwarded mail)

1. **Read the report** on `/reports`. If Claude triage is on, it suggests a lure phrase and a
   scope query — a suggestion, never an action.
2. **Scope** (`/scope`): search on a distinctive **lure phrase**, with `in:anywhere`. Do **not**
   scope on the sender alone — a compromised partner account sends real mail too. The scope is
   read-only and shows how many mailboxes hold copies.
3. **Contain:**
   - For a campaign, **Sweep** from the scope result (type SWEEP). It trashes matching mail
     (recoverable), labels it, spares responder copies, and auto-queues a VERIFY.
   - For a handful of exact messages, use **Pick exact messages to label & Trash** on the scope
     result — ticks the messages and trashes them by id, no query needed.
4. **Verify.** Every sweep auto-runs a VERIFY. Read it: `CLEAN` means nothing survived outside
   Trash; `INCONCLUSIVE` means GAM did not finish — treat it as "not clean" and re-run.
5. **Reassure the reporter.** They did the right thing; the Phish Alert copy is the record.

> A zero-result scope is a reason to re-read the query, never a reason to sweep. Gmail cannot
> reliably match a bare domain inside a URL — scope on lure text, confirm payloads by body.

## 2. A compromised account (confirmed takeover)

Order matters — evict the session before resetting, or the attacker's live session keeps going.

1. **Account check** (`/accounts` → the mailbox, or from a sign-in flag): enumerates filters,
   forwarding, forwarding addresses, delegates, app passwords, and OAuth grants — the things
   that **survive a password reset**.
2. **Evict**, from the account-check job page (typed-mailbox confirm; every click is audited
   before it runs):
   1. **Force sign-out** — revokes active sessions (the attacker is logged out now). RESPONDER.
   2. **Reset password** — new random password, shown once here (readable for a few seconds, only by you — note it
      before reloading). **ADMIN only.** At night a
      RESPONDER contains with sign-out + revoke + **suspend**, and an ADMIN resets in the morning.
   3. **Revoke app passwords & OAuth tokens** (deprovision) — the token persistence a reset
      alone leaves behind. RESPONDER.

   Warden refuses all of these on a Google Workspace super admin, and only a Warden ADMIN may
   contain a delegated admin (never reset or un-suspend one) — use the Google Admin console.
   Run the check on the account's primary address; an alias is refused.
3. **Remove persistence the check flagged** — the one-click **Remove** beside each hostile
   **filter**, **forwarding** address, **delegate**, or forwarding itself (RESPONDER, with a
   reason). Re-run the account check to confirm it is clean.

   A forward, forwarding address or delegate the **forwarding watch** found can be removed straight
   from **Forwarding** (`/forwarding`) instead, and that path checks its own work (see
   [Removing from the Forwarding page](#removing-from-the-forwarding-page) below).
4. **Sweep any mail the attacker sent** (scope → sweep, as in §1) if they sent from the mailbox.
   Internal senders are protected from every sweep, so this needs the host to allow it
   (`WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1`, see the README's sweep limits) and an ADMIN to turn
   off Settings → "Never sweep internal senders" for the sweep — then turn it back on. The
   hand-picked list on the scope page follows the same switch. A lure whose subject contains a
   built-in protected subject ("Heads up: payroll change") is the same shape: the host sets
   `WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS=1`, an ADMIN removes that subject from Settings for the
   sweep, then puts it back.
5. **Hand the account back.** Give the one-time password to the real user over a trusted channel.
6. **Suspend** instead of reset only if you need the account frozen (e.g. during HR/legal review).
   Un-suspending is ADMIN only.

### Removing from the Forwarding page

The forwarding watch lists every auto-forward, registered forwarding address and delegate it finds
(**Forwarding**, `/forwarding`). An external one is the mail-exfiltration shape and is emailed; an
internal one is usually an assistant or a shared role mailbox.

**Routine or real?** Call the person. A forward to their own personal address that they set up, or a
delegate who is their assistant, is routine: mark it Benign (and tell them district policy, if it
forbids forwarding out). A destination they do not recognise, a forward set up around a risky
sign-in, or a delegate outside the district is real: treat the account as taken over (§2) and remove
it. Each item is sorted personal, partner or other, and can have its exposure measured — see
[§9](#9-an-external-forward-personal-vs-partner-vs-other).

**To remove one** (RESPONDER or ADMIN; Warden never acts on a super admin, a delegated admin only for
an ADMIN, and never on an alias):

1. Press **Remove** beside the active item, type the mailbox and a reason (it goes in the audit log).
   For an auto-forward, leave **Also delete the saved forwarding address** ticked unless the person
   needs it: a saved, accepted address lets forwarding be switched back on with one click.
2. Warden reads the mailbox live first. If that read fails, nothing is changed. If the item is
   already gone, Warden records that (verified by the read) and closes the item without writing to
   Google — but if the mailbox now auto-forwards to a **different** address, the result is red (that
   address is outside the district) or amber (inside), names the address, and says Warden did not
   touch it: it is a different forward. An attacker who moved the forward between scans looks
   exactly like this. If nobody can account for it, turn forwarding off from the account check
   (Accounts → run a check → *Turn off forwarding*) and contain the account; the forwarding watch
   lists it as its own item at its next run. The same warning follows a removal whose read-back
   shows forwarding on to another address.
3. Warden writes an ATTEMPTED audit row, then runs the GAM removal. Removing a forwarding address
   that auto-forwarding points at turns forwarding off first; forwarding to a **different** address is
   a different forward and is left alone.
4. Warden reads the mailbox back. Only when the item is gone (for a forward: forwarding is off or
   points elsewhere) does it say so in green, write a verified read-back audit row and close the item
   (filed Benign, or kept Confirmed; the **Removed** tab shows who removed it and when).
5. **INCOMPLETE in red** means the read-back still shows the item, or could not read the mailbox. The
   item stays active. Read GAM's output in the message, check the mailbox in the Google Admin
   console, and try again; a forward that will not stay off means someone still holds the account.

**If it comes back.** A removed item that the watch sees again is marked "Back after removal" and
set **New** (a **Confirmed** item stays Confirmed — a scheduled scan never moves a confirmed verdict,
so look for it under *All active*, not only *New*), internal or not: someone put it back. When the
forwarding watch's email is on (Settings → Forwarding watch, and email notifications) it is in the
watch's digest email; an email that does not go is sent again every run, and the forwarding watch
shows as a failed scan (red banner) until it does. With the watch's email off nobody is emailed —
check the Forwarding page. Contain the account (§2: sign-out, revoke tokens, reset), check its OAuth
grants and sign-ins, then remove it again.

**Undo.** Forwarding can be switched back on by the person in Gmail settings. A deleted forwarding
address comes back only when the person adds it again and confirms it from that address. A removed
delegate can be re-added by an admin with GAM, or by the mailbox owner in Gmail settings.

## 3. A risky sign-in (sign-in risk queue)

1. **Triage** on `/risk`. The score and reasons say why it flagged (new network, foreign,
   passed MFA challenge, sensitive Gmail action). Carrier geolocation and VPNs are for a phone
   call, not auto-remediation. The region in the Network column is where the network comes out,
   not where the person is, and a *home* tag is a label, never evidence — see
   [Where a sign-in came from](#where-a-sign-in-came-from-ip-location-and-home-regions). *Group by
   account* puts one person's flags side by side, with a review card under each account that closes
   all of that person's open flags in one recorded step after you have read them — see
   [Review one person](#review-one-person-the-per-person-review-card-0134); clicking the account shows
   only that account's flags. *Sort* orders the view by highest score (the default), oldest first (the
   order Needs a human reads them in) or newest first; past 200 flags, *Next* and *Previous* page
   through the rest, and every page's buttons act only on the flags it lists.
2. **Read the auto-scan line** under the reasons (Settings → Sign-in risk → auto-scan, off by
   default). Within one scan interval of the flag, Warden reads the account, read-only, for the
   persistence that survives a password reset: forwarding, forwarding addresses, delegates,
   mail-capable OAuth grants and mail filters. Since 0.1.32 (scan version 2) it also reads what
   **changed** on the account from the oldest open sign-in to now — 2-Step, recovery and password
   changes (`gam report user_accounts`) and the apps authorized (`gam report token … event
   authorize`) — scans each account once per run and writes the result to all its open flags, and
   reaches the open Investigating flags that were never scanned (see
   [the backlog scan](#the-backlog-scan-flag-auto-scan-version-2)). A found, held or could-not-check
   result is never written over by a later scan — except that a found or held flag queued for a
   **re-check** (0.1.35, [Re-check found and held flags](#re-check-found-and-held-flags-0135)) is scanned again and judged
   again for its own sign-in. Under the line, *Scanned … · v2 (or v3) · account history read from …* says
   what the scan covered. What each line means:
   - **Auto-scan FOUND: …** — something to act on. The flag was moved to INVESTIGATING and the team
     was emailed. `FILTER HIDES SECURITY MAIL` is a filter that trashes, archives, marks read or
     labels mail about passwords, sign-ins or security, or mail from `accounts.google.com` — the
     trick that hid Google's warnings in the September takeovers. `FILTER FORWARDS OUTSIDE THE
     DISTRICT` copies mail to an address outside your staff and student domains. `OAUTH MAIL SCOPES`
     names an app that can read or change mail and whose client ID is **not** on Settings → OAuth
     grants → Allowed OAuth client IDs. Routine looks like a filter the person made for a
     newsletter, or their own phone's mail app; real looks like a rule they do not recognise or an
     app name they have never heard of. Go to step 4.
     Two findings come from the 0.1.32 history reads. `ACCOUNT SECURITY CHANGED SINCE <date>` lists
     each 2-Step, recovery email or phone, recovery question, password or Advanced Protection change
     since the sign-in, with its time — an intruder adds their own phone or turns 2-Step off to keep
     access, and a person who changed their own password after a scare looks exactly the same, so ask
     them about each change on its date. `APP AUTHORIZED SINCE <date>, not on the client-ID allow-list`
     names an app given mail or admin access (or a class Settings flags) since the sign-in; the token
     survives a password reset. An app that is only "Sign in with Google", or Drive or contacts while
     those are not flagged, is listed in the clean line as a receipt, never as a finding, and Warden's
     own GAM client is ignored. Since 0.1.36, with a district network set, every district key's authorizations
     are checked first (§10): from the district network they are set aside, counted in a receipt; from outside it,
     or with no IP address, they are `DISTRICT KEY USED FROM OUTSIDE THE DISTRICT NETWORK SINCE <date>` — a
     finding whatever the key's class or the ignore list says.
   - **Earlier auto-scan (before 0.1.28) found: …** (danger colour) — a finding an older auto-scan
     wrote on a flag this version has not scanned yet. Before 0.1.32 `/risk` did not show it at all.
     Treat it exactly as a FOUND: run the account check and read it. A later scan does not erase it by
     itself: once this version has scanned the flag, its line (clean, held, retrying or could not check)
     ends with *An earlier auto-scan entry on this flag says "FOUND: …"* — still a finding to read. Since
     0.1.38 a **complete** version-3 scan that covers the sign-in re-judges such an entry (the old app count,
     an app list per client ID, account changes it found all remediation) and the line shows *superseded by
     the v3 scan of …* instead: that entry no longer holds the flag
     ([Receipts, supersession and remediation](#receipts-supersession-and-remediation-0138)). An app is
     re-judged only from the token log — never by being put on the allow-list or the service list. No
     automatic or evidence-gated close (auto-close, a verification, the scanned-flag or backlog close,
     *Acknowledge all*) takes a flag that carries a found entry no scan superseded, or any could-not-check
     entry; a person who has read it closes it on its own buttons, the per-person review card or
     [Close selected as benign](#close-selected-flags-as-benign-person-dismiss-0138), whose confirm view lists it.
     *Earlier auto-scan (before 0.1.28) did not complete* is not clean either.
   - **Account check <date> by …: … A receipt, not a clean scan** — an account check someone ran
     after the sign-in, before this version scanned the flag. Read it, but it does not make the flag
     closable: it predates the filter, app-class and history reads.
   - **Auto-scan clean — …** lists what it read ("3 filters, none hiding or forwarding out; 2 OAuth
     apps, none with mail or admin access, 1 that can read every Drive file (recorded, not a
     finding)"). That is clear for persistence — it does **not** clear the sign-in itself: a takeover
     that has not set anything up yet scans clean. `OAUTH ADMIN OR DATA SCOPES` is an app with admin
     or cloud access (or a class Settings → OAuth grants flags) not on the client-ID allow-list; an
     allowed app *name* is never enough. What each class means is in
     [§8](#8-an-app-granted-access-to-mail-drive-or-admin-data-oauth-grant-watch).
   - **Auto-scan complete, nothing found — … Held for a person: *app* can read this mailbox** — the
     scan found nothing, but a mail app whose client ID **is** on the allow-list (iOS Mail, Outlook,
     Thunderbird) holds mail access. That is not a finding, but Warden never closes the flag on its
     own: those clients are public, and an attacker who signed in can add the account to the same
     app on their own device — a token that survives a password reset. Since 0.1.35 a version-3 scan
     judges each app for this flag's own sign-in: a **district service app** never holds it (the flag is
     clean, *basis service*), and a **public** app stops holding it only when Google's token log shows it
     was not authorized from 30 days before the sign-in (or the oldest open flag on the account) to a read at
     least 24 hours after it, and that the domain logs that app at all (clean, *basis prior*:
     [the timing test](#re-check-found-and-held-flags-0135)) — or, since 0.1.38, when every authorization of it since
     24 hours before the sign-in came from a known network for the person
     ([receipts](#receipts-supersession-and-remediation-0138)). A NEW flag is scanned minutes
     after its sign-in, so its first scan cannot pass the test: a flag held by a read less than 24 hours after
     its sign-in queues its own re-check, which runs once the 24 hours have passed. An app that can only add
     mail reads *can add mail, cannot read it*. Ask the person whether the
     app is on their own phone or computer and when they set it up. Routine: "yes, my iPhone, for
     months". Real: they do not use that app, or set it up never. Then the app's access must go:
     **Revoke app passwords & OAuth tokens** from the account check (it cannot be undone; the person
     re-adds their own devices), and run §2.
   - **The app lines under the auto-scan line (0.1.34; from the scan record since 0.1.35)** — one per client
     ID the scan named, against *today's* lists. For a **version-3** scan they come from the scan's record,
     not its note: the class today; whether the scan saw the app **holding a token now** or **authorized**
     (first and last time relative to the sign-in, how many, and the networks — receipts, never evidence;
     the token log keeps an authorization after the token is revoked); and its standing for this flag —
     *never holds a flag (basis "service")*, *its token predates this sign-in: Google's token log shows no
     authorization of it since … (clean basis "prior")*, *not a finding for this sign-in: … (PROVEN-PRIOR / REAUTH-KNOWN)*
     (0.1.38), or *holds: …*
     (authorized inside the 30 days before the sign-in or since the oldest open flag, in the danger colour;
     read under 24 hours after the sign-in; the app not proved logged in the domain; or *found by this scan
     when it was not on the client-ID allow-list*). *Clean because: …* says what a clean result rests on:
     *none* (no app on the client-ID allow-list with mail or admin access, now or earlier on the flag),
     *service* (only district service apps) or *prior* (a public app's token predates the sign-in).
     For a flag scanned before version 3 they are read from the note: *on the client-ID allow-list since …
     — after this scan, so the scan read it as not listed; only a re-check judges it again* (it was
     allow-listed after the scan: the flag still reads as the scan wrote it — queue a re-check, or decide it
     as written), *NOT on the client-ID allow-list*
     (still a finding; if it adds *the name in allowed names never allows an app*, the app's **name** is on
     *Allowed app names* but its client ID is not — add the ID only if it really is that app), or
     *district app (service)* (an app IT installed for the domain, §8). *On the list now* means the change
     history does not go back far enough to say when. Display only: the lines decide nothing.
   - **not a finding for this sign-in: … (PROVEN-PRIOR / REAUTH-KNOWN)**, **account change, not a finding: …** and
     **… superseded by the v3 scan of …** (0.1.38) — receipts: what the scan judged and why it does not hold this flag.
     See [Receipts, supersession and remediation](#receipts-supersession-and-remediation-0138) for how to read them and
     when to doubt one.
   - **re-check queued … / re-checking …** (0.1.35) — a fresh scan of this found or held flag was asked
     for (an allow-list click, a class change, or *Re-check all*). *Queued* waits until 24 hours after the
     sign-in; *re-checking* means the auto-scan reads the account after new flags, with any incomplete
     attempts so far. See [Re-check found and held flags](#re-check-found-and-held-flags-0135).
   - **Auto-scan incomplete, attempt N of 3 — will retry** — a GAM read failed. It is not clean. The
     next runs retry it.
   - **Auto-scan could not check this account after 3 attempts — needs a person** — nothing is
     known about this account; the team was emailed. Press **Investigate** to run the full account
     check. If that fails too, test GAM from the setup wizard (`/setup`, linked from Settings) →
     Google Workspace → *Save & test GAM*.
3. **Ask the person.** If staff verification is on, Warden emails "was this you?" — a NO, the
   email being deleted/filtered within minutes, a hiding filter or a scan finding is an alarm; a
   YES lowers suspicion but never proves it (an attacker reading the mailbox can reply YES too).
4. **If compromised,** run §2. **If benign,** mark it so the queue stays readable. Student VPN
   noise has *Clear the N student flags shown* on the Students view; many flags you have read and judged
   benign, across accounts, an ADMIN can tick and close in one recorded, emailed step
   ([Close selected flags as benign](#close-selected-flags-as-benign-person-dismiss-0138), 0.1.38); a queue
   of hundreds is [Clear the sign-in backlog](#clear-the-sign-in-backlog-backlog-scan-and-bulk-close).

**What auto-close closes, and what it leaves for you.** With Settings → Sign-in risk → *Auto-close
flags whose scan is clean* on, a NEW flag is closed Benign (`system:flagscan`, or `system:verify`
after a verification all-clear) only when **all** of these hold: its account scan was clean and
complete — the auto-scan for a `system:flagscan` close; for a `system:verify` close, the
verification's own closing account scan (Settings → Verify → *Scan the account when a verification
resolves* must be on), with every other check of that verification completed and the flag's
auto-scan not *found*, *could not check* or *held*; no public mail app on the client-ID allow-list can
read the mailbox (since 0.1.35 a district service app does not stop it, and a clean auto-scan must rest on
*basis none, service or prior* — since 0.1.38 *prior* closes too, on the receipts in its scan record and once the
read behind it is a day old, the OAuth grant watch has read the token log a day past it, and every app authorized on
the account since the sign-in is one that scan judged (review of 0.1.38; grant watch off: *prior* is never auto-closed); a *service* basis is checked against today's classes first, as are the apps older note
entries on the flag named; a flag whose notes recorded a found or could-not-check entry is never auto-closed, even
after a re-check turned it clean — unless a complete newer scan superseded that found entry, 0.1.38); every reason on it is low-severity — a new network, ASN or region, a
consumer VPN, or a note that lowers risk (district network, passkey, no baseline yet, sign-ins
collapsed into one flag); and its score is below *Auto-close only flags scoring below* (default
80). An app granted only "Sign in with Google" counts as low-severity when the reason lists its
scopes and every one is a known sign-in scope (0.1.31); a flag from before 0.1.31 that says "no mail
access" instead was judged by a check that missed read-only mail and Drive, and stays for you. A
filter created, a sensitive Gmail action, any other app granted access, Google calling the sign-in
suspicious, a foreign sign-in, a relayable MFA challenge, hosting infrastructure, a mass-mail flag,
a score of 80 or more, or a reason Warden does not recognise always stays for a person. So does a
YES reply whose closing scan was off or failed: the verdict is all-clear, but nothing read the
account. The audit log records each close, and a verification all-clear that was **not** allowed to
close its flag as `flag_autoclose_held` with the reason. To undo a close, open the **Benign** tab on
`/risk` and move the flag back to Investigating. Auto-close acts only on NEW flags, by itself; the
person-confirmed bulk close of older, scanned flags is a separate path with a stricter rule — see
[Clear the sign-in backlog](#clear-the-sign-in-backlog-backlog-scan-and-bulk-close).

## 4. A data export (contacts exported, or Google Takeout)

An attacker who takes over a staff account exports the contact list to phish everyone the
victim knows, or runs Takeout. Google's own "Contacts exported" activity rule can only alert.
The data-export watch reads the same logs (`gam report contacts` and `gam report takeout`) and
records each export on **Data exports** (`/exports`).

**Turning it on**

1. **Measure first.** Run a dry run on the host. It reads up to 180 days and prints what the
   watch would decide. It writes nothing, emails nobody and suspends nobody:

   `sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/scan-exports.ts --dry-run --days 30"`

   The output shows two decisions for each account. *Now* applies the age limit. *At the time*
   is the decision if the watch had read the export as it happened. The host-gate line is the
   **scheduler's** gate, read from the unit with `systemctl show` (your shell never has the
   drop-in); *unknown* means that could not be read, not that the gate is closed.

   `scan-exports.ts` only measures. A typo such as `--dryrun` is a usage error, not a live run.
   To run the watch now, start the scheduler unit, which holds the job lock and the gate:
   `sudo systemctl start warden-loginscan.service` (it runs whatever is due).
2. **Alert mode.** Settings → Data-export watch → mode **alert** (ADMIN). Every 15 minutes
   (Settings → Schedule), exports are recorded and emailed. Accounts that would have been
   suspended show as **would suspend**. Run it like this for a few weeks.
3. **Suspend mode.** Set the mode to **suspend**. Then, as root, add the host gate to the
   **scheduler** unit:

   ```bash
   sudo install -d -m 0755 /etc/systemd/system/warden-loginscan.service.d
   printf '[Service]\nEnvironment=WARDEN_ALLOW_AUTOCONTAIN=1\n' | \
     sudo tee /etc/systemd/system/warden-loginscan.service.d/20-autocontain.conf
   sudo systemctl daemon-reload
   ```

   The next tick picks it up. You do not need to restart the timer. Optional ceilings go in the
   same drop-in: `Environment=WARDEN_AUTOCONTAIN_MAX_PER_HOUR=2` and
   `Environment=WARDEN_AUTOCONTAIN_MAX_PER_DAY=5`. Do **not** put any of these in
   `/opt/warden/.env`. The `warden` user can write that file, so a gate variable there keeps the
   gate closed.

   On Docker, set `WARDEN_ALLOW_AUTOCONTAIN=1` (and the ceilings, if you want them) in the `.env`
   next to `docker-compose.yml`, then run `docker compose up -d`.

   To turn it off, delete the drop-in and run `daemon-reload`, or set the mode back to alert.

**What qualifies for suspension (suspend mode)**

- The contacts exported or printed by one staff account within the window add up to the
  threshold (default 300 in 60 minutes). Several small exports count together.
- Or the account exported anything while it had an open sign-in risk flag, OAuth-grant flag or
  external-forward flag from the last 24 hours. A *Recorded only* grant never counts, and neither does
  a grant flagged only because its app's NAME matches *Allowed app names* (0.1.31): that is a likely
  mail client whose client ID nobody has pinned yet, not evidence. Nor does a **key-watch alarm** (0.1.36, §10;
  0.1.37, §11): it says a district key was used on the mailbox from outside the district network (or with no IP),
  or that Warden's own key was used on it from inside the network with no GAM run to explain it — nothing about the
  person's own session or export (a delegation key cannot start a Takeout) — and a wrong district network
  raises one on nearly every mailbox at once.
- Or the account ran a Takeout of the products that matter, and *Suspend on Takeout* is on.

Warden never suspends a student, a Warden user, an exempt account, any Google Workspace admin
(super or delegated) or an alias. It suspends nobody while staff and students share one domain
(no separate student domain is set), because a student could not be told apart. It never acts
on an event older than the age limit (default 180 minutes) — counting only events no earlier run
already decided — or on an event name it does not recognise. It never suspends more than the
host caps allow; they count every attempt, including earlier ones in the same run. In each of
these cases it alerts instead.

**When Warden suspends an account**

The run follows these steps in order. Each step is in the audit log, and the email names the
outcome.

1. Writes an `AUTO_SUSPEND_ATTEMPTED` audit row.
2. Checks the account is not an admin. If the check fails, Warden refuses.
3. Signs the account out.
4. Suspends the account.
5. Reads the account back. The row says **suspended** only if Google reports the account as
   suspended. Otherwise it says **suspend failed**. Check that account by hand **now**.
6. Writes an `AUTO_SUSPEND` audit row with the verified flag.
7. Queues an account check, owned by the first enabled ADMIN.

**Reviewing and un-suspending**

1. Open the account check, linked from the row on `/exports` and from the email. Read the
   forwarding, delegates, filters and OAuth grants. Some reads may fail on a suspended account.
   An INCOMPLETE check is not clean, so re-run it after un-suspending if it matters.
2. **Call the person.** Many exports are the person exporting their own address book.
3. **If it was not them**, follow section 2: reset the password (ADMIN), revoke tokens and
   remove persistence before you un-suspend.
4. **Un-suspend** (ADMIN) from the account-check job page, with the typed confirmation. You can
   also use the Google Admin console: Users → the user → Reactivate.
5. Mark the rows **reviewed** on `/exports`. RESPONDER or ADMIN can review rows where Warden
   acted. Warden does not suspend the account again for the same events: events at or before
   an automatic suspension (confirmed or not), and the later COMPLETED and DOWNLOADED events of
   a Takeout already acted on, never trigger another one. For 24 hours after an Un-suspend in
   Warden, the open flags you weighed no longer count either: only a new export over the volume
   threshold suspends the account again. An un-suspend done in the Google Admin console is not
   seen, so prefer the job page.

---

## 5. A change to admin rights (or an admin-rights finding)

Granting yourself, or an accomplice, a Workspace admin role is how an attacker keeps access after
a password reset. The admin-rights audit (Settings → Admin-rights audit, off by default) reads
every role, who holds it — directly, through a group, as a service account or as an unknown id —
and each admin account's 2-Step, suspension and last sign-in, once a day. It lists them on
**Admin rights** (`/admins`). It is **read-only**: Warden never creates, changes or removes a
role. Removing one is done in the Admin console (Account → Admin roles).

**Turning it on**

1. **Measure first:** `sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/scan-admins.ts --dry-run"`
   prints the inventory and every finding. It writes nothing and emails nobody, and it works with
   the audit off.
2. Turn it on (ADMIN). The first run is the **baseline**: it records the standing findings and
   emails them once. From then on every **change** is emailed — and every standing finding once,
   when first seen.
3. Fill in **Dedicated admin accounts** when you know which accounts exist only to administer the
   tenant. Until then the "admin rights on a daily-use account" finding stays off.

**A change email ("NEW super admin", "role assigned", "new role holder through a group", "role
privileges changed", "moved to a higher tier")**

1. Ask the team whether someone made it. Check the Admin console's admin audit log (Reporting →
   Audit → Admin) for who and when.
2. **If nobody did, treat it as a takeover of the account that made the change** (section 2): the
   role is the attacker's persistence. Remove the role in the Admin console, then contain the
   account that granted it.
3. Mark the finding **reviewed** on `/admins` (RESPONDER or ADMIN). That records that someone
   looked; it changes nothing in Google.

**Standing findings, and what to do**

- **Too many super admins / admin rights on a daily-use account** — move people to a narrower
  role, or to a separate admin account used only for administration.
- **Admin without 2-Step** — enrol it now; enforce 2-Step for the admins' org unit.
- **Dormant admin** — no sign-in for the configured days. Remove the role, or suspend the account
  if nothing needs it — **run Check dependencies first** (section 7). **Dormant admin used by an
  app** is the important variant: the token log (the last *Token-log window* days, default 30)
  shows an app acting as the account (often through domain-wide delegation, which leaves no
  sign-in). Find the app's owner before removing anything, then give the integration its own
  narrow role. When the token log cannot be read, app use is shown as *unknown*, never as none.
- **Suspended user still holds a role** — remove the role; un-suspending restores it at once.
- **Role held by a service account or an unknown id** — confirm what uses the credential and
  narrow its role to what that needs.
- **Assignment set to expire / role privileges unreadable / admin not in the Directory** — read
  the detail; these are usually housekeeping, but say so on the finding.

A standing finding is resolved automatically when a run no longer sees it. If it comes back, it
is new again and is emailed again.

**A tenant-admin alert from Google ("TENANT-ADMIN ALERT — User granted Admin privilege", "Super
admin password reset", "SSO profile added/updated/deleted", "Primary admin changed", "Domain data
export initiated", "Customer takeout initiated", "Suspended user made active", "Email/Calendar/
Drive/Mobile settings changed", "Government-backed attacks", "Suspicious programmatic login")**

These come from Google's Alert Center, not from the admin-rights audit, so they arrive within
minutes (the Alert Center job, Settings → Schedule) even when the audit is off. Every type on
Settings → Alerts → **Always email these alert types** is emailed whatever severity Google gives
it, and listed on `/admins` under *Google's tenant-admin alerts* with Google's severity, the
account and a link to the stored alert. Warden changes nothing in Google.

1. **Open the alert** (the link on `/admins`, or `/alerts`), and from there Google's own copy
   (*Open in Google's security investigation tool*, or Security → Alert center in the Admin
   console) for who did what. The account column is often blank for these types — Google's detail
   is in the Alert Center.
2. **Routine or real?** Routine: a colleague on the team made the change and can say so — a new
   admin they were asked to add, a settings change in a planned window, a Takeout someone
   requested. Real: nobody on the team made it, it happened out of hours, it came soon after a
   suspicious sign-in or a leaked-password alert for the acting account, or it is a super admin
   password reset or an SSO change nobody asked for. Check the Admin console's audit log
   (Reporting → Audit → Admin) for the acting account and time.
3. **If nobody made it, treat it as a takeover of the account that did** (section 2). An SSO
   profile change can redirect every sign-in to the attacker; a new admin or a re-activated
   suspended user is persistence that survives a password reset. Undo it in the Admin console
   (remove the role, restore the SSO profile, re-suspend the user), then contain the acting account.
4. Mark the alert's state on `/alerts` so the next person knows it was handled.

If the alert email itself failed (the relay was down), `/admins` says so in red and the Alert
Center job shows as failed; the email is retried every run until it goes. To stop emailing a type,
remove it from the list (it is then mailed only if its severity passes *Email only these alert
severities*); a blank list emails none of them by type.

---

## 6. A change in the Admin console (admin activity watch)

An attacker who gets a super admin session has until the daily admin-rights audit (section 5) to
add a domain-wide delegation client, a mail route to an outside host, a trusted app or an
accomplice's role — and each of those stays after the role is removed. The **admin activity
watch** (Settings → Admin activity watch, off by default) reads the Admin console audit log every
10 minutes (`gam report admin`), the password/recovery/2-Step changes people make to their own
accounts (`gam report user_accounts`), and the sign-ins and token log of the **break-glass
accounts** listed under Settings → Admin-rights audit (`gam report login user …`,
`gam report token user …`). It is **read-only**: Warden never changes anything in Google here.
Events land on **Admin activity** (`/admin-activity`). If that page says in red that the watch is
on but its **schedule is 0**, nothing is being read: set Settings → Schedule → *Read the Admin
console audit log every (minutes)* back (default 10).

**Turning it on**

1. **Measure first:** `sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/scan-adminlog.ts --dry-run --days 30"`
   reads 30 days and prints how many events would be critical, high and unknown, by event name,
   and how many emails per month the grouping would send. It stores nothing and emails nobody, and
   it works with the watch off. A saved report can be measured without Google:
   `npx tsx scripts/scan-adminlog.ts --dry-run --csv adminlog.csv --admins admins.csv`
   (`admins.csv` is any file holding the role holders' addresses, such as `gam print admins`
   output). On one district's 180 days (130,916 events) it kept 190 critical, 275 high and 9
   unknown events — about 9 critical emails and 16 emails in all a month, most of them in the
   month of a phishing incident, when the team was editing compliance rules.
2. Turn on the **admin-rights audit** too (section 5): the watch takes "who is an admin" from its
   snapshots (anyone holding a role now or in the last 30 days, and the groups that hold one). Without
   a snapshot under 48 hours old it asks the Directory for super and delegated admins instead, and
   role groups are then unknown.
3. List your **break-glass accounts** (Settings → Admin-rights audit), if you have them.
4. Turn the watch on (ADMIN). The first run reads only the last hour (the overlap); there is no
   backfill of old events.

**Every email is one admin's session:** one email per acting account per ten minutes, listing every
event in it, so a 50-rule bulk edit is one email. Ask the team **who made it** before anything else.

**Critical — what each one means, and when it is real**

- **A role assigned / created, a role's privileges changed, super admin granted, someone added to a
  group that holds a role.** The persistence an attacker wants most. Routine: a planned change by a
  named colleague. Real: nobody on the team made it, or the acting account had a risky sign-in
  first. When the admin-rights audit is on, it is run at once after a role event, so its "role
  assigned" email follows within minutes (section 5); when it is off, the job's detail says so and
  no inventory email follows — turn the audit on.
- **Domain-wide delegation granted with mail, admin, Drive or cloud-platform scopes**
  (`AUTHORIZE_API_CLIENT_ACCESS`). The client can act as any user — read every mailbox, every file
  — with no sign-in and no consent screen. Routine: the team installing a known tool (a backup
  product, GAM) the same day. Real: an unknown client id, or nobody installed anything. Remove it in
  the Admin console (Security → API controls → Domain-wide delegation) at once.
- **Warden's own GAM client lost its delegation** (`REMOVE_API_CLIENT_ACCESS` of a client id on
  Settings → Admin-rights audit → *App client ids to ignore*). Every Warden scan will now fail —
  that is how an attacker blinds the console. Re-authorise it (on a VM, `sudo deploy/gam-setup.sh`
  step 4 prints a link that pre-fills the client id and scopes) and treat the acting account as
  taken over unless the team did it.
- **Single sign-on changed.** Every sign-in can be sent to the attacker's identity provider.
  Restore the SSO profile and contain the acting account.
- **A domain added, removed or renamed; a trusted domain added.** Mail for a new domain can be
  received, accounts made in it, and Drive shared to a trusted domain as if internal.
- **Gmail routing, gateway, relay, compliance rule or restrict-delivery change** (an
  `EMAIL_SETTINGS` or Gmail `APPLICATION_SETTINGS` event whose setting is routing, relay, gateway,
  compliance or forwarding). Routine: your own content-compliance work — the measured district
  edited these most during phishing incidents, and each edit appears twice (an Email settings event
  and an Application settings event), grouped into one email. Real: a route or relay to an outside
  host, or a compliance rule that quarantines or forwards security mail. Check Apps → Gmail →
  Routing / Compliance.
- **A mail-routing destination added to a mailbox** (`MAIL_ROUTING_DESTINATION_ADDED`, on any
  account). Set on the user's page in the Admin console, it delivers a copy of every message to
  another address — and Gmail's own forwarding settings, which the forwarding watch reads, do not
  show it. Real unless the team set it up for a named reason: remove it on the user's page (Email
  routing) and treat the acting admin account as taken over. Any other routing, forwarding or relay
  event Warden has no entry for is critical too, for the same reason.
- **2-Step Verification or session-control policy changed; less secure app access changed.**
  Weakening these lets a stolen password sign in alone. Confirm the change was planned.
- **An app marked trusted, or an app's access changed.** A trusted app reaches Google data even
  where third-party access is restricted.
- **An export from the security investigation tool; the full user list downloaded.** The data an
  attacker needs for the next wave. Routine: a responder exporting results during an incident.
- **Anything a break-glass account does, any sign-in by one, and any app or API acting as one**
  (its token log: a domain-wide delegation client impersonating it leaves no sign-in). These
  accounts should never be used. If nobody on the team did, reset its password, sign it out and
  check who has its recovery options; for an app, find the client id under Security → API controls
  → Domain-wide delegation and remove it. Warden's own GAM client (on *App client ids to ignore*, or read
  from its key file) touches every mailbox in its scans and is routine — since 0.1.36, with a district
  network set, only from the district network: from outside it, or with no IP address in the token log, it
  is **critical** (a copy of Warden's key in use elsewhere — §10), as is any other district key used that way.
  With no district network set it is routine as before. A failed sign-in attempt on one is **high**:
  someone is trying its password.

**High** — a role removed, a rule or Gmail setting edited, an address list changed, a delegation
grant without mail/admin/Drive scopes, a Marketplace app installed for the domain, a built-in alert
rule changed, context-aware access changed — and a password, change-at-next-sign-in, recovery,
2-Step, backup-code, suspend, delete, archive, un-suspend, rename, alias, org-unit move, sign-out or
token change **on an admin or break-glass account** (an org-unit move can put an admin where 2-Step
is not enforced). On anyone else those per-user changes are routine help-desk work (1,800 password
changes and 8,500 org-unit moves in the measured 180 days) and are not kept. Confirm who made the
change; for an admin's password or 2-Step change, call the admin.

**A burst of user suspends, deletes or archives (high).** One at a time these are routine. When one
account suspends, deletes or archives *Flag a burst of user suspends or deletes at* users (default
50) within about ten minutes, Warden keeps one high event, *Many users suspended or deleted*, with
the count, the breakdown and some of the accounts. On the measured district, 50 was crossed on 5
days in 180 — all planned year-end or licence clean-ups. Routine: a clean-up the team ran that day.
Real: nobody planned it — a taken-over admin locking staff out, or sabotage. Contain the acting
account first, then restore the accounts (un-suspend, or restore a deleted user within 20 days in
the Admin console). Measure the threshold for your tenant with `--dry-run --days 180 --bulk N`.

**Unknown** — an event in a security category (domain, security, email, roles, application
settings) that Warden has no entry for, or a user change Warden has no entry for on an admin or
break-glass account (a new 2-Step or recovery event Google adds, a profile field). Kept rather than
dropped. Read its parameters on the page; if it is new to you, look it up in Google's Admin console
audit-log documentation.

**Then:** mark the event **reviewed** on `/admin-activity` (RESPONDER or ADMIN). That records that
someone looked; it changes nothing in Google, and stops an email that has not gone yet.

**Emails that do not go.** A failed send leaves the events *pending*; the job fails (red banner)
and sends them again every run until they go. Turning email notifications off — or *Email high and
unknown events too* off, for those — stops the retries; such events are marked "not emailed" and
never sent later.

**After an outage** the next run reads back to where the last good run stopped, up to *After an
outage, catch up at most* (default 72 hours). Older than that, it reads from that limit, and the
stretch it skipped is recorded: an audit row (`adminlog_gap`) and a red **"Part of the Admin console
log was NOT read"** box on `/admin-activity`, which stays until an ADMIN acknowledges it. For each
stretch the box shows the dry-run that reads it, e.g.
`sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/scan-adminlog.ts --dry-run --days 5 --list"`
— it lists what the watch would have kept, stores nothing and emails nobody. Read each kept event as
above, then press **Acknowledge** (ADMIN; it only clears the box and is audited). If the gap cannot
be recorded, that source is not read and the run fails, so nothing is skipped in silence. A quiet
source (a break-glass account nobody uses) no longer looks like a gap: the read-through time moves
with each good run even when there is nothing new.

---

## 7. Before you suspend an admin or service account

A dormant admin is not an unused one. An integration that impersonates an account through
domain-wide delegation leaves no sign-in, only token-log activity; a password-sync tool, a
vendor's API user or a copier sending mail as the account leaves less. Suspending such an account
breaks whatever depends on it, often days later and far from the console. **Check dependencies**
answers "what still uses this?" with the evidence. It is **read-only**: it changes nothing in
Google, and Warden never suspends the account — a person does that in the Admin console.

1. **Queue the check.** On **Admin rights** (`/admins`), press **Check dependencies** beside the
   account in *Who holds admin rights* (any role; user accounts only — the address must be in the
   latest good inventory). It opens the job page. One check per account runs at a time; pressing
   it again opens the one already queued.
2. **Wait for the reads** (usually seconds; at most *Job timeout*). Over *Dependency check looks
   back* days (Settings → Admin-rights audit, default 180 — what Google keeps), it reads:
   - `gam report token user <u> start -Nd` — every app or API that acted as the account, by client
     id, with event counts and first/last seen. Activity by a client on *App client ids to ignore*
     (Warden's own GAM project) is listed as ignored, not as a dependency;
   - `gam report admin user <u> userisactor start -Nd` — Admin console actions the account took (a
     sync tool creating users shows here). `userisactor` is what makes it the account's own
     actions: without it, Google's per-user admin report lists the changes made TO the account (its
     suspension, licence changes, role assignments) and none of what it did;
   - `gam report login user <u> start -Nd` — its sign-ins, including failed attempts (a device
     still trying an old password shows here);
   - `gam user <u> print tokens` — the OAuth grants it holds now;
   - `gam print groups showownedby <u>` — the groups it owns;
   - and Warden's own settings: the sender, the report and reply mailboxes, the extra recipients,
     building-admin routing, and whether Warden's notification emails go to it. Being on a list that
     only describes accounts (dedicated admins, break-glass, never auto-suspend) is noted, not
     counted: suspending the account breaks nothing there, but update the list afterwards.

   The page lists each command and whether it completed. A read that did not complete makes the
   job **INCOMPLETE** and the verdict **UNKNOWN**; re-run it (*Try again* on the job page).
   If it keeps failing, the error says why — a GAM that cannot read the token or login report, or a
   `print groups showownedby` or `userisactor` this GAM version does not know (update GAM 7). An
   Admin console read that comes back holding an event the account did not take — done TO it
   (*"events done TO the account … GAM may be missing userisactor"*: a suspension by another admin,
   a licence change by a `KEY` caller with no actor address), or by another account — is failed,
   never counted as the account's action and never dropped; check the command the page shows ends
   in `userisactor start -Nd` and that GAM is current. A check stored before Warden added
   `userisactor` shows its Admin console read as *from before the userisactor fix — run again* and
   is UNKNOWN, whether that read completed or failed then (its old error, often about a rename, no
   longer applies): it read the changes made to the account, not what the account did, so run it
   again. Such a check keeps the status (DONE or INCOMPLETE) and summary it was recorded with, so
   it is also marked **STALE — run again** beside its status on the job page, on **Jobs** (with
   its old summary replaced) and on **Admin rights** (in place of its *last check* status); find
   them there rather than opening every check.
   A read that prints more than 100 MB
   (180 days of a very busy sync account's token log) is stopped rather than held in the console's
   memory, and is UNKNOWN: such an account is in heavy use by definition, so treat it as having
   dependencies, and if you need the list, run the command shown on the host and redirect it to a
   file (`… > token.csv`). An account **renamed** inside the window is matched by its account id:
   its older events, under the old address, count as its own. If the window holds only events under
   the old address, the read fails and says the account may have been renamed — read the old
   address's reports by hand on the host (the commands shown, with the old address), or shorten
   *Dependency check looks back* to after the rename and re-run.
3. **Record the manual checks** (RESPONDER or ADMIN). No API shows these; for each, look, then
   press *Checked — not used there* or *It is used there*:
   - **SAML sign-in and auto-provisioning** — third-party apps whose Google sign-in or account
     creation this account authorised or owns;
   - **Alert Center and rule recipients** — alert rules, reporting rules and Gmail compliance or
     routing rules that mail this address;
   - **On-premises sync tools** — directory sync and password sync on a district server, and the
     account each signs in with;
   - **Third-party apps that use it as their API user** — roster, SIS, backup, device-management,
     filtering and help-desk consoles; the token log only shows what ran inside the window, so a
     termly or yearly job can be missing from it;
   - **Mail sent as this account** — copiers, scanners, scripts and building systems sending as the
     address through the SMTP relay or with its password.

   Who recorded each item and when is shown and audited. *Undo* puts an item back to not checked.
   Manual checks belong to one run: a re-run starts them again.
4. **Read the verdict:**
   - **CLEAR** — every read completed, there was **no activity in N days** (no app or API token use,
     no Admin console actions, no sign-ins), no OAuth grants, no owned groups, Warden does not use
     it, and every manual check is recorded as not used there. Suspend it in the Admin console (do
     not delete it yet), note the job in the ticket, and keep it suspended for a few weeks before
     deleting: "no activity in 180 days" is not "unused", and a yearly job can be quieter than that.
   - **DEPENDENCIES** — each thing that uses it is listed with counts and last-seen dates. An app
     shows Google's name and client id, and the name from *Known integrations* when you have added
     it there. Move each one to its own account with its own narrow role (or retire it), remove the
     address from Warden's settings if listed, transfer owned groups, then re-run the check.
   - **UNKNOWN** — a read did not complete (re-run it), or the reads found nothing but a manual check
     is not recorded yet (record it). Never suspend on UNKNOWN.
5. **Name what you found.** For a client id you identified, add a line to Settings → Admin-rights
   audit → **Known integrations** (`client id = name`), so the next report — and the next person —
   reads the name instead of a 21-digit number. Naming an app never hides it; it is still a
   dependency.

Routine vs real: almost every dependency found here is routine — the integration someone set up
years ago. An app or a sign-in nobody can account for is not routine: treat the account as
possibly taken over (section 2) before deciding anything else.

## 8. An app granted access to mail, Drive or admin data (OAuth grant watch)

The grant watch (Settings → OAuth grants, off by default) reads the Admin token log every hour for
apps people authorise, and sorts each grant by what its scopes let it do. An OAuth grant keeps
working after a password reset, so it is the persistence a takeover leaves when the mailbox itself
looks clean. Each app on **OAuth grants** (`/grants`) carries chips in plain words:

| Chip | Scopes (exact) | What it means | Routine looks like | Real looks like |
|---|---|---|---|---|
| **can read every email** | `gmail.readonly`, `gmail.metadata`, full access (`https://mail.google.com/`, `gmail.modify`), and the Gmail add-on scopes `gmail.addons.current.message.readonly` / `.metadata` / `.action` | The app can read every message (metadata: every sender, recipient and subject; an add-on scope, the message open when the person uses it) | Outlook, Apple Mail, Thunderbird; an archiving or e-discovery tool IT set up | A single-mailbox grant to a name nobody recognises, made around a risky sign-in — the token-takeover shape |
| **can send and change mail** | `https://mail.google.com/`, `gmail.modify`, `gmail.compose`, `gmail.send`, `gmail.insert`, `gmail.labels`, `gmail.settings.basic`, `gmail.settings.sharing`, and two not named `gmail.*`: Apps Script's `script.send_mail` ("Send email as you") and the add-on scope `gmail.addons.current.action.compose` | It can send as the person, delete or file mail, or create filters and forwarding | A mail client; a mail-merge add-on the person uses | An unknown app with `gmail.settings.*` (it can create a hiding filter or a forward); an Apps Script web app nobody wrote asking for `script.send_mail` — the business-email-compromise send path |
| **can read every Drive file** | `drive`, `drive.readonly` (not `drive.file`, which reaches only files the app made or was handed) | It can download everything the person can open in Drive | A backup tool, a document-signing or classroom app the person uses | A single-mailbox grant to an unknown app, especially from a teacher with student records in Drive |
| **can read contacts / the directory** | `contacts`, `contacts.readonly`, `contacts.other.readonly`, `directory.readonly` | It can read the address book or the staff directory — a phishing list | A calendar or scheduling app | An unknown app: the contact list is how the next wave is aimed |
| **has admin or cloud access** | any `admin.*` or `apps.*` scope, `cloud-platform`, `ediscovery` | It can act on the tenant, or on cloud projects, as the person | An IT tool on an IT account | Anything on an ordinary staff account |
| **sign-in only** | `openid`, `email`, `profile`, `userinfo.email`, `userinfo.profile` only | "Sign in with Google" — nothing else | Almost every ed-tech app | — (never flagged) |

**What is flagged, recorded and emailed.** *Flag these classes* (default: read mail, send or change
mail, admin) decides what becomes a flag: on `/grants`, on **Needs a human** and, for the flag
auto-scan and the verification's closing scan, a finding. **Mail and admin are always flagged** — the
setting can only add Drive or contacts, and Settings refuses a list without mail read, mail write and
admin — because those same takeover checks (and the rule that a flag on an account holding a mail
app is never closed automatically — since 0.1.38 unless the token log shows that app came before the sign-in or only
from a known network: [Receipts, supersession and remediation](#receipts-supersession-and-remediation-0138)) read it. *Email these classes* (default the same) decides what is
in the grant-watch email. Drive and contacts are **recorded only** by default: kept on the *Recorded
only* tab with their classes, never on the queue, never emailed, never counted by the mass-mail or
data-export watch as an open flag. Adding Drive or contacts to *Flag these classes* flags grants
**recorded from then on**; the ones already on *Recorded only* stay there, so the backlog you
measured does not flood the queue. To work one of those, mark it **Investigating** or **Confirmed**
on that tab: it moves to the flags (and then counts for the other watches); **Benign** leaves it
recorded. An app whose **name** matches *Allowed app names* but whose client ID is not allow-listed
is flagged with a "name matches" chip and is on the queue, but is not emailed on its own — any app
can call itself "Outlook" — and it never counts as corroboration for an automatic suspension by the
data-export watch (§4).

**One app authorized twice in a run's window is one flag.** A token keeps everything it was given, so
when an app is authorized on a mailbox for mail at 10:00 and for Drive at 10:05, the flag carries both
(reason: *Authorized 2 times in this window*), and it is flagged because one part is.

**One open flag per mailbox and app.** While a flag is **New** or **Investigating**, a later
authorization of the same app (client ID) on the same mailbox that asks for nothing new is not
recorded or emailed again; the run's summary counts it as a *repeat of a flag still open*. Service
integrations re-authorize all day — live, Google's auto-provisioning service did so about 1,300 times a
day — and each time was a new flag and a new email until 0.1.31 stopped it. It **is** flagged again
when it asks for a class the open flag lacks (new access), when the open row is recorded only and the
class is now flagged, and after a person closes the flag (Benign or Confirmed): a cleared app signed in
again later is seen again. So an app that is yours and re-authorizes constantly — a provisioning or
SSO service, an MDM connector, your own service accounts — belongs on **Allowed OAuth client IDs**,
classed **service** (below); marking it Benign only quiets it until its next authorization.

**Public or service: every allow-listed app has a class (0.1.34).** The *Client-ID allow-list* card at the
foot of `/grants` lists every allowed client ID with its class and when it was added:

- **Public** (the default) — anyone can add an account to it: iPhone or Mac Mail, Outlook, Thunderbird, Aqua
  Mail, Samsung Email, OpenAI, Claude. An intruder who holds a stolen session adds the account to the same
  app, and it shows up under the same client ID as the owner's own phone. So its new authorizations are
  still recorded (the *Listed apps* tab, below), and it still holds a sign-in flag for a person — unless a
  version-3 scan shows from the token log that its token predates the sign-in (0.1.35, the timing test in
  [Re-check found and held flags](#re-check-found-and-held-flags-0135)), or (0.1.38) that it was re-authorized only
  from a known network for the person. Such a flag is clean on *basis prior*; before 0.1.38 only a person closed it,
  since 0.1.38 it closes like *service* (auto-close, a verification, the bulk and backlog closes, each with its other
  gates — [Receipts, supersession and remediation](#receipts-supersession-and-remediation-0138)).
- **District app (service)** — IT installed it for the whole domain and its data goes only to the district's
  own vendor account; nobody can point it at an account of their choosing: a Phish Alert add-on, a
  district-wide add-on that only inserts mail, your own GAM project. Its authorizations are never flags:
  since 0.1.36 they are kept as traces on the *District apps* tab (one row per app, mailbox and day — §10).
  Sign-in risk shows it as *district app (service)*, and since 0.1.35 it never holds a sign-in flag. A GAM
  key the district runs belongs under *Settings → Key watch* too, where every use is checked against the
  district network.

An ADMIN switches a class with **Make service** / **Make public** on that card (or *Settings → OAuth grants →
Service client IDs*, which must be a subset of *Allowed OAuth client IDs*); the switch on the card also queues
re-checks (0.1.35) of the open found or held flags that named the app and of every held flag. Service is
**refused** for the
public vendor clients Warden knows (Apple Mail on iOS and macOS, Microsoft/Outlook, Thunderbird, Aqua Mail,
Samsung Email, OpenAI, Claude) and for any app Google has reported as installed on a device (GAM's
`nativeApp: True`, or a token-log client type `NATIVE_*`, which the grant watch and the flag scan record as they
see them). Never class a mail app a person adds themselves as service.
If Google reports an app as installed on a device AFTER it was classed service, the backlog close and Sign-in
risk read it as public again (make it public on the card to match); if that record cannot be read, they read
every app as public. Never mark
an app service because of its name, its vendor or how many mailboxes it is on: confirm in the Admin console
(*Security → Access and data control → API controls*, or *Apps → Google Workspace Marketplace apps*) that IT
installed or configured it for the domain. Both lists are watched
settings: every change is in the audit log as the IDs added and removed, and the notification recipients are
emailed. **Adding an app to either list stops the bulk close for 24 hours** (see *Clear the sign-in backlog*);
removing one, or making an app public, has no wait. The same goes for *Settings → Admin-rights audit → App
client ids to ignore in the token log*: the flag auto-scan leaves those apps' authorizations out of its history
read, so it is watched too, an addition starts the wait, and a public vendor app, an app allow-listed as
public or one installed on a device cannot be added there (the flag scan never ignores a public app, whatever
is stored). Put only Warden's own GAM project there.

**Listed apps (watched), 0.1.34.** Before 0.1.34 the watch dropped every authorization by an allow-listed
client ID, so once iOS Mail was allow-listed, an intruder adding a stolen account to iPhone Mail anywhere in
the district left no trace. Now each authorization by a **public** allow-listed app is kept on the *Listed
apps (watched)* tab with its time and address: never on Needs a human, never emailed, never counted as an
open grant flag by the mass-mail or data-export watch, and not changed from the page. It counts as *an app
granted access since the sign-in* for the bulk close, and it reopens the account's bulk-closed flags (with
the usual email). Every authorization is kept — none is skipped as a repeat — so an app that re-authorizes
all day fills the tab: class it service if it is a district app. How to read it: routine is a person's own
phone or computer, authorized when they set it up (months ago, or after a new phone). Real is one on an
account with a risky sign-in, minutes to days after it, from an address the person does not recognise — ask
them "did you add your mail to an iPhone or Mac on <date>?", and if not, treat it as §2 (revoke the tokens
from the account check). Listed rows carry an address, so *Settings → Data retention → Delete sign-in history
older than* prunes them too — never one from the last 90 days, and never one at or after the oldest open
sign-in flag's sign-in (the bulk close and the backlog close read them). If an app is taken off the
allow-list within 3 hours of one of its authorizations, the next run turns that listed row into a flag (queued
and emailed), not a duplicate.

**District apps and key-watch alarms (0.1.36).** The *District apps* tab lists the uses of district keys from
the district network and of district service apps — a record, never flags, no buttons. A district key (Warden's
own GAM keys, or one under *Settings → Key watch*) used from **outside** the district network, or with no IP
address, is a **key-watch alarm**: a flag on the flags tabs, marked so, emailed at once, never cleared by
allow-listing. What to do with one: §10. The allow-list card shows when each app was last used, and which entry
is Warden's own key.

**Before you flag Drive or contacts, measure.** On the host:

    sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/scan-oauth-grants.ts --dry-run --days 30"

(on Docker: `docker compose run --rm warden shell -c "npx tsx scripts/scan-oauth-grants.ts --dry-run --days 30"`;
add `--all` to list every app, not only those with a mail, Drive, contacts or admin class). It reads the token log a day at a time with the scan's own GAM call and prints, for the window: counts
per class, per app (client ID and name, with how many mailboxes) and per class combination, and how
many grants the current settings would flag, record and email. It writes nothing, moves no cursor and
emails nobody. If any day cannot be read it prints **INCOMPLETE** and no counts — run it again; a
partial count is not a result. Allow-list the rollouts it shows (by client ID) first, then add
`driveFull` or `contacts` to both class settings if what is left is a number a person can read.

**What to do with a flag:**

1. Look at the chips and the mailbox count. One mailbox, an unfamiliar name, mail or admin access:
   treat it as urgent. Many mailboxes: usually a rollout.
2. Ask the person (or the team that rolled it out) whether they recognise the app and when they
   authorised it. Check `/risk` for a sign-in near the grant's time.
3. **Routine:** an ADMIN presses **Allow-list this app** (it pins the client ID as a **public** app; its
   NEW flags and recorded rows close — the banner says how many — and its later authorizations are kept
   on the *Listed apps* tab, never flagged; if it is a district app IT installed, **Make service** on the
   allow-list card). It closes **no sign-in flag**: since 0.1.35 it queues a fresh check of the open found
   or held flags whose scan named this client ID, and of every held flag
   ([Re-check found and held flags](#re-check-found-and-held-flags-0135)); the banner says how many, and *none closed*. For a
   one-off the person uses, mark it **Benign**. Never allow-list by name.
4. **Real:** mark it **Confirmed**, then remove the app's access. Either run an account check on the
   mailbox and use **Revoke app passwords & OAuth tokens** (removes every app and app password; the
   person re-adds their own), or remove only this app with GAM —
   `gam user <mailbox> delete token clientid <client ID>` — or in the Admin console (the user →
   Security → Connected applications). Then follow §2: a token takeover usually came with a
   password.
5. Re-run the account check to confirm the app is gone.

**Cursor and late events.** Each run reads from three hours before the previous run started,
because Google writes token events to the log late; a grant read twice is recorded and emailed
once. A failed read fails the run (red banner) and the next run reads the same window again. The
three ways it fails loudly, and what to do about each, are under *When something will not run*
(*The OAuth grant watch shows as a failed scan*).

## 9. An external forward: personal vs partner vs other

The forwarding watch (Settings → Forwarding watch) sorts every forward, forwarding address and delegate
by where it points, on every run, and says so on **Forwarding** (`/forwarding`, the *Destination* tabs),
in its digest email and on **Needs a human**:

| Class | What it is | Raised as | Routine looks like | Real looks like |
|---|---|---|---|---|
| **Other outside** | Outside the district, not a partner, not a personal-mail provider — or an address Warden cannot read | critical | A forward the person can name and explain (their own domain, a vendor portal) | A domain nobody recognises, set around a risky sign-in or a new app grant — the takeover shape |
| **Personal** | A personal-mail provider (*Personal-mail providers*; by default the large freemail services and consumer ISP mail) | high | A teacher forwarding everything to their own personal account for convenience | An address that is not the person's, or one they deny setting up |
| **Partner** | A domain on *Partner agency domains* (blank until you fill it) | medium; its own, longer time limit on Needs a human (*Forwards to a partner agency need a person within*, default 72 hours) | Staff forwarding casework to a cooperative or partner agency you have an agreement with | A forward set up by an account that was taken over; a partner mailbox that was itself compromised |
| **Other district domain** | Another of your own domains than the mailbox's: a staff mailbox forwarding into the student domain, or a student mailbox into the staff domain (whether or not student mailboxes are scanned) | high | A teacher's own test account in the student domain, set up knowingly | A teacher's mail going to a student account — a phished student account is the easiest place for an attacker to collect it. Check both accounts |
| **Internal** | The mailbox's own domain (staff to staff, student to student), or a subdomain of it | filed benign | A shared role mailbox, an assistant | — |

Rows recorded before 0.1.31 show **Not sorted yet** until the next forwarding-watch run sorts them;
until then they are raised as before (outside = critical). Changing either list re-sorts every row at
the next run. An **active** row that was filed internal (BENIGN) and now sorts outside — a staff
forward into the student domain that an older version called internal, or an address the old parser
could not read — is moved to **NEW** at that run, audited (`forward_now_external`) and put in the
digest once; one a person had put in another state keeps it, and is still in the digest. Matching is
exact or a subdomain on a dot boundary: `mail.partner.example.org` is under `partner.example.org`;
`evilpartner.example.org` and `partner.example.org.example.net` are not. Because a partner entry covers
its subdomains, a registry suffix many organisations share (a state's k12 suffix, a country's school
or company suffix) is refused on the partner list — it would make every district under it a partner —
and one already stored is ignored. List each agency's own domain.

**What to do with one:**

1. **Call the person** (not by email to the mailbox that forwards). Ask whether they set it up, when,
   and why. A forward they deny, or one that appeared around a risky sign-in or a new app grant, is a
   takeover: follow §2, then remove it ([Removing from the Forwarding page](#removing-from-the-forwarding-page)).
2. **Personal email they set up themselves:** this is a policy matter, not an intrusion — but district
   mail, which can include student records, is going to an account the district does not control. If
   policy forbids it, remove it and tell them; if it is allowed, mark it **Benign** with a note.
3. **Partner agency:** confirm with the program owner that the arrangement is current and covered by an
   agreement, then mark it **Benign** with that note. If nobody owns it any more, remove it.
4. **Other outside:** if the person cannot name the destination and a reason, treat it as real.
5. **Measure exposure** when you need to know how much mail could have gone out: for any real one (a
   breach notice may depend on it), for a personal forward that carried student records, and before
   deciding about a long-standing partner forward. Press **Measure exposure** on the row (RESPONDER or
   ADMIN; a forward or forwarding address outside the district, not a delegate). It queues a read-only
   job and opens it; each count takes a few seconds.

**What the exposure figures mean.** For the item's mailbox, Warden runs one count of mail
**received** over *Measure exposure over* days (default 30) — ending now, or at the moment Warden removed
the forward; for one that went on its own, from that many days before a scan last saw it up to now — and
one count per *Sensitive term* (for example `IEP`), each as a quoted Gmail phrase:

    gam user <mailbox> print messages query "after:<date> -in:sent -in:drafts -in:chats -in:spam" includespamtrash countsonly
    gam user <mailbox> print messages query "after:<date> -in:sent -in:drafts -in:chats -in:spam \"IEP\"" includespamtrash countsonly

- **"Up to N messages could have been forwarded"** is an **upper bound**. It counts every message the
  mailbox received in the window, whether a forward copied it or not. Trash is included (a message
  deleted after it arrived was forwarded when it arrived); Spam is not (Gmail does not forward Spam);
  what the person sent, drafted or chatted is not. Mail deleted for good (emptied from Trash) is no
  longer in the mailbox and is **not** counted, so the true figure can be higher only by that.
  For a **forwarding address** with auto-forwarding off, mail could leave only through a filter that
  forwards to it (check the account's filters), so the bound is looser still.
- **"Up to M mention "IEP""** is the same, for messages Gmail's search finds the phrase in (subject,
  body, and attachment text Gmail can read — not a scan or a picture). Treat it as "this kind of mail
  was going out", not as an exact count of records.
- The window is never shortened to the forward's *first seen*: that is when the watch first noticed it
  (it runs daily, and anything already set up when the watch was turned on was "first seen" that day),
  not when it was turned on. The dates are widened (a day earlier at the start, two days later at a
  removal) so a time zone can only add mail. For the exact searches, open the job and expand *The Gmail
  searches*.
- **UNKNOWN** (in red) means that count could not be read — GAM failed, timed out, or printed something
  that was not a count. It is never 0, and the job is **INCOMPLETE** (on Needs a human until someone
  marks it handled). Run it again before quoting any figure.
- **0 is a real answer.** GAM ends a search that matched nothing with exit code 60 ("nothing found")
  instead of 0. Warden accepts that only when GAM also printed the count row for the mailbox with 0;
  any other output with exit 60 is UNKNOWN.
- Counts only: GAM returns numbers. No subject, sender or body is fetched, nothing in the mailbox
  changes, and every measurement is in the audit log (`forward_exposure`) with who asked.

## 10. A district Google key used from outside the district network (key watch)

The **key watch** (*Settings → Key watch*, **on by default**, every 15 minutes, read-only toward Google) reads
Google's token log for every **district key**: Warden's own GAM keys — which it reads from its GAM key file in the
scheduler: the service account's `client_id` (`oauth2service.json`) and GAM's admin OAuth client
(`client_secrets.json`), keeping only those two ids and hashes of the key id and the account address, **never the
private key** — and the keys you list under *Other district keys* (an admin workstation's GAM service account, say).
A **service account** with domain-wide delegation is the danger: whoever holds a copy of its key file reads and
changes every mailbox **without signing in**, so no sign-in flag, password reset or 2-Step change ever shows it, and
the key's scopes are the same for Warden's work and for misuse. GAM's **admin OAuth client** is different: it acts
only as an account that went through its consent screen — and because its `client_secrets.json` is not secret,
anyone can put any account through that screen, so its uses from the district network are still judged by the OAuth
grant watch and hold sign-in flags as before; only its uses from outside the network alarm here. What does show a
stolen key: every authorization in the token log carries the address it came from, and Warden's key is used only
from the Warden box, inside the district's network.

Each authorization by a district key is judged against the **district network** (*Settings → Key watch →
District network*, or *Settings → Sign-in risk → District egress IP prefix* while that list is empty), matched as
**address ranges**: `203.0.113.` is the /24, `2001:db8:0:` the IPv6 /48 (Google's short form `2001:db8::5` is inside
it), and a whole address is that one address only:

| Use | What happens | Routine looks like | Real looks like |
|---|---|---|---|
| **From the district network** | A trace on *OAuth grants → District apps* (one row per key, mailbox and day). Never a flag. (An OAuth client's use is also judged by the OAuth grant watch, as any app's.) | Every use of Warden's own key. | An intruder on the district network, or code on the Warden box — the egress check cannot tell (*Limits*, below). |
| **From outside it** | **ALARM**: an open grant flag on that mailbox (*District key used from outside the district network — …*), emailed at once with "ALARM:" in the subject, whatever the OAuth grant watch's email setting says. | A new or second district internet line nobody listed here yet. | Any other address: a copy of the key in use somewhere else. |
| **With no IP address** in the log | **ALARM**, the same way (*District key used with no IP address in the token log — …*). | Rare: Google normally logs an address for a key's authorizations. | Treat it as outside until shown otherwise. |
| **Unchecked** (no district network set) | A trace marked *not checked*; Host posture warns and the key watch job **fails** (nothing can alarm). | A fresh install before the district network is set. | Nothing can tell — set the district network. |
| **Unchecked** (egress mismatch) | While *Key watch* lists no prefix and **none** of Warden's own uses came from the sign-in prefix: Warden's own keys' uses are traces marked *not checked*, **one** critical *egress mismatch* notice names the networks they came from, and the job fails until it is fixed. | A cloud or Docker host, or a box on another line. | The networks named are not the district's: a stolen key in use while Warden's own uses stopped — act as for an alarm. |

An alarm is an ordinary open grant flag: it is on **Needs a human**, it holds the bulk close and the backlog close
on that mailbox (*bl-district-key*, which names the key), and no close passes it over because its app is classed
service — the one exception: a service account's alarm that a person closed **Benign** and whose address has since
been added to the district network (it was the district's after all). **Allow-listing never clears one**
(*Allow-list this app* and an account check's *Allow* leave alarms alone). It is never corroboration for the
data-export watch's automatic suspension, and the mass-mail watch reads alarmed mailboxes in a share of its slots
of their own. Every further use from outside is recorded and emailed again: there is no repeat suppression.

**What a district network that misses a way out does** (a new line, the box's IPv6, a wrong *Key watch* list):
every run adds one alarm row per mailbox Warden touched since the last run — on ~1,400 staff mailboxes about 350 a
run — each emailed, never pruned; each new alarm **reopens its mailbox's bulk-closed sign-in flags** to
Investigating. The *Networks Warden's own key was seen from* card does not show the missing network (it lists only
networks already inside the district network, or every one when none is set). Recover: confirm the address with
your network team, add its prefix under *Settings → Key watch → District network*, then press **Benign all** for
that key on *OAuth grants* (the per-app state buttons; the audit log records who) — those alarms then stop holding the closes —
and use *Reopen batch* / the backlog close again as needed.

**Also watched, and each audited (`key_watch_notice`) and emailed:**

- **Warden's key file itself.** A different service-account client ID or address, or a different GAM OAuth client,
  than last time is **critical** ("belongs to a different Google project or service account"); only the private
  key changing is **high** ("rotated"). A key file Warden cannot read keeps the ids it read last; with none ever
  read, every run fails loudly — and once the file can be read, its key's token log is read back from the first
  failed run (up to 7 days), so that stretch is checked, not skipped. The key watch looks where GAM does:
  `$GAMCFGDIR`, else `~/.gam`, then the installers' `/var/lib/warden/.gam`.
- **The service account's keys, once a day** (`gam show sakeys`, read-only; at once after the key file changed). A
  **user-managed** key that appears and is not the one Warden uses is **critical** — whoever created it holds a
  private key with the account's delegation; the key in use changing is **high**; a key that disappears is in the
  run's summary only. Google's own *system-managed* keys never leave Google and are only counted. A key already
  there at the very first inventory is not "new": Host posture warns about extra user-managed keys instead. The key
  GAM used for the inventory not being the key in the file the key watch read is **high** (*key-file mismatch*: an
  old key file in another GAM directory?). An inventory with no good read for 48 hours fails the run.
- **The egress mismatch** (above): **critical**, sent again only for another prefix or a network not named before.
- **Alert on every use** (*Settings → Key watch*): every use of a key on that list is emailed (one line per key,
  mailbox and day, and again when a day shows a new address), even from the district network — for a key nobody
  should use unannounced. Warden's own keys cannot be listed there: every use of them is checked anyway.
- **A gap.** If a key was not read for more than 7 days (the watch off or failing, or that key's reads failing) it
  reads only the last 7, and the notice names the key and the stretch it did not read (*Read a gap by hand*, below).

Every notice is audited (`key_watch_notice`) and queued for its email before anything else moves, so a failure
later in the same run cannot lose one: an email that did not go is sent with the next run's.

**The flag auto-scan and the admin activity watch make the same check.** In a flag's history read (§3), a district
**service account's** authorizations from the district network are set aside, counted in a receipt, and never hold
the flag (an OAuth client's are judged like any app's); any district key's authorizations from outside it, or with
no IP, are the FOUND finding *DISTRICT KEY USED FROM OUTSIDE THE DISTRICT NETWORK SINCE …* — even for a key on *App
client ids to ignore*. On a break-glass account (§6), the ignore list and Warden's own service account are routine
only from the district network; from outside it, or an *authorize* with no IP, it is **critical**, as is any other
district key used that way and GAM's admin OAuth client from anywhere. With no district network set, both behave as
before 0.1.36. The OAuth grant watch leaves only the service-account keys' uses to the key watch.

**What to do with an alarm:**

1. **Read it.** The alarm names the key by its app name **and** client ID (whoever makes a project picks its name),
   the times, the addresses and the district network it was checked against. The email groups every mailbox per key.
2. **Is the address the district's?** Ask your network team, or search "what is my IP" from a district PC. A new
   provider, a backup line or a changed address is the routine cause. If it is the district's, add its prefix under
   *Settings → Key watch → District network* (an alarm's address is never listed on that tab's suggestion card;
   enter its prefix from the alarm once your network team confirms it) and close the alarms **Benign** — *Benign
   all* for that key on *OAuth grants* when there are many — saying so. Adding a prefix starts the bulk-close wait.
3. **If it is not the district's, act now — the key is in someone else's hands:**
   - **Rotate or delete the key.** For Warden's own key, list the keys as the warden user
     (`sudo -u warden -H /opt/gam7/gam show sakeys`; the one Warden uses says `usedToAuthenticateThisRequest: True`),
     then use GAM's *rotate sakey* and *delete sakeys* commands — see GAM's documentation for your version for their
     options, and try them on a non-production project first. Delete every key Warden is not using, then run the
     setup wizard's *Google Workspace → Save & test GAM*. For another district key, do the same on the machine that
     holds it, or in the Google Cloud console (its project → IAM → Service accounts → Keys).
   - **Check domain-wide delegation:** Admin console → Security → Access and data control → API controls →
     Domain-wide delegation. Only the clients you expect, each with only the scopes you expect; a client you do not
     know, or extra scopes, is the attacker's — delete it.
   - **Check the Warden box** — the key lives there: who has signed in to it (`last -a`, the SSH log), the deploy
     agent's recent deploys, *Host posture* (credential file permissions, host gates, deploy key) and the audit log.
     If the box is suspect, take it off the network, rebuild it from a backup you trust (README, *Backup and
     recovery*) and rotate the key again.
   - **What did it touch?** The alarms name every mailbox. Treat each as a token takeover (§2): what changed in it
     (filters, forwarding, delegates) and what was read. Then press *Re-check all open FOUND/HELD flags* on Sign-in
     risk.
4. **Mark the alarms** Confirmed (an incident record) or Benign with what you found. Closed or not, an alarm after a
   sign-in keeps holding that account's flags from the bulk close and the backlog close — unless it is Benign and
   its address is now inside the district network (step 2).

**District apps** (`/grants?view=apps`). One line per client ID: its name and ID, *district key* or *district
service app* and what it is now, last used, distinct mailboxes over 1, 7 and 30 days, uses ("at least": Google logs
some late), the networks it came from (each mailbox-day's last address, as a /24 or /48), and whether a district
key's uses were checked against the district network. Click an app for its mailboxes (100 a page, up to 20
addresses per mailbox-day), or search a mailbox. Read-only, with no buttons: nothing on it is a flag, holds a sign-in flag, or is
counted by any close, queue or watch. Rows are kept for *Settings → Data retention → Delete district-app traces
older than* (180 days by default, never fewer than 30; an alert-on-use row whose email has not gone is kept).
Every authorization by a district **service app** (*Service client IDs*) is kept here too: before 0.1.36 the OAuth
grant watch dropped them.

**On a new install.** Measure first: as the warden user, from the app directory,
`npx tsx scripts/scan-keys.ts --dry-run` reads the last day of every district key and prints, per key, how many uses
were on the district network, outside it or without an address, and every network seen — it writes, emails and
reopens nothing. Then set the district network (*Settings → Key watch*, or *Sign-in risk → District egress IP
prefix*): until one is set every use is *unchecked*, Host posture warns and the key watch job fails. The Key watch
tab's *Networks Warden's own key was seen from* is a suggestion from the traces of the last 24 hours — only networks
already inside the district network, or every network when none is set or during an egress mismatch — never
applied by Warden; confirm each network with your network team before you enter it, and never enter a network from
an open alarm until it is confirmed as the district's. List every way out the Warden box and the district's GAM
machines have (a second provider, a backup line, the box's IPv6 /48 on a dual-stack host), or their routine work
alarms.

**Read a gap by hand.** For a stretch the watch did not read (the catch-up notice names it), as the warden user,
for each district key (an OAuth client both with and without `.apps.googleusercontent.com`):

    gam report token start <ISO start> end <ISO end> event authorize filter client_id==<client ID>

and read the `ipAddress` column against the district network. Google keeps the token log for about 180 days. (For
the last day, `scripts/scan-keys.ts --dry-run` does this for every key at once.)

**Limits — what the egress check cannot see:**

- **An intruder on the district network, or code running on the Warden box**, uses the key from the district's own
  address and passes. The check catches a copy used anywhere else, not misuse from inside. Since 0.1.37 the GAM run
  ledger narrows the first: every use of Warden's own key from inside the network must match a GAM run Warden
  recorded (§11).
- **A district network set too wide** lets a stolen key used from a neighbouring network pass. Settings refuses
  anything wider than a /16 (a /48 for IPv6), CIDR notation and private ranges.
- **A district network that misses a way out** alarms on Warden's own routine work, one row per mailbox per run,
  and reopens bulk-closed flags (*What a district network that misses a way out does*, above). The egress-mismatch
  guard covers only the case where none of Warden's uses match the sign-in prefix and no *Key watch* list is set.
- **Off, nothing alarms on a district key's use.** Only a flagged account's auto-scan (the FOUND finding) and the
  admin activity watch (break-glass accounts) still check where a district key was used, and the OAuth grant watch
  keeps the uses as service traces. Turning it off is audited, emailed and starts the bulk-close wait. **Failing**, a
  key whose reads fail is not checked meanwhile (the others are): the job turns red and the watchdog emails, Host
  posture warns after three missed intervals, and the key's stretch is read once it works again (up to 7 days).
- **GAM's admin OAuth client and refresh tokens.** Whether Google writes an *authorize* event each time GAM's OAuth
  client uses a refresh token has not been verified on a live box. If it does not, a stolen `oauth2.txt` (GAM's admin
  OAuth token) used elsewhere is not seen by the key watch. The service-account key, which every Warden job uses,
  writes one for every token it mints.
- Warden only reads and alerts: it never deletes a key, changes a delegation or revokes anything in Google.

## 11. A use of Warden's own key that no GAM run explains (GAM run ledger)

**What changed in 0.1.37.** Every GAM command Warden runs goes through one launcher (`src/lib/gam-exec.ts`) that
writes it to the **GAM run ledger** *before* GAM starts — when, on which host and process, the role (`web` for a
button, `worker` for a job, `scheduler` for a scheduled job, `cli` for a by-hand script), the job, page or script, the
person behind it, the arguments, and **whose mail it acts on** — and again when it ends (exit code, killed, timed out,
output over its cap, could not start). A run whose start cannot be recorded is **not started**: no record, no GAM.
GAM gets a minimal environment (never `DATABASE_URL`, `SESSION_SECRET`, `WARDEN_MASTER_KEY`, mail or AI settings) and
a kill timer on every run. A run whose process died with no end (a restart mid-run) is marked **abandoned** at the
first scheduler pass (or worker start) after its kill timer plus 10 minutes; until then *GAM runs* shows it as running,
and the reconcile counts it as running to its kill timer. A scheduler stopped by systemd, or `npm run gam` stopped by
Ctrl-C or a closed session, stops GAM and records the end before it exits, so that window closes at once.

**The reconcile.** The key watch (§10) matches every use of Warden's own **service-account** key **from the district
network** to a ledgered run: the run acted on that mailbox (a one-mailbox or list run naming it, a domain run on its
domain, an Alert Center run on the GAM admin account), and the use falls between the run's start and its end, two
minutes either side (to its kill timer for a run still going or abandoned; an end row is never believed more than 5
minutes past the kill timer, and a run whose GAM never started explains nothing). **Each run explains a limited number
of uses:** at most 2 per mailbox it covers, per hour it ran (GAM fetches one token per mailbox per run, refreshed
hourly). Without that limit the half-hourly report walk would explain every use on every staff mailbox for its whole
length, and the 5-minute Alert Center read most uses on the GAM admin account all day. Uses are given to runs in time
order, each to the covering run that ends first; what is left over is unledgered. The allowance is a measured guess:
measure mode shows whether it fits your district before alarm mode relies on it (if Warden's own scans show as
unledgered in steady numbers, report it). A use no run explains is **unledgered**.
Uses before the ledger began (plus five minutes) are not judged. Not judged here: uses from outside the district
network (§10's alarms), GAM's admin OAuth client (Reports and Directory calls leave no per-mailbox event), and the
district's other keys (the machines they run on have no Warden ledger).

*Settings → Key watch → Unledgered use of Warden's key*:

| Mode | What an unledgered use does |
|---|---|
| **measure** (the default) | Counted per day (*GAM runs*, top panel; *OAuth grants → District apps*, last column) and sampled (the last 50). Never an alarm, never emailed. Host posture warns, with the last days' counts and whether switching is safe. |
| **alarm** | Also an **ALARM**: an open grant flag on that mailbox (*Warden's own key used on the district network with no GAM run to explain it — …*), one per mailbox per read, emailed at once with "ALARM:" in the subject. It is on Needs a human and holds the bulk close and the backlog close on that mailbox (*bl-district-key*) **whatever its state** — like a no-IP alarm, closing it does not release them. **Unless it is systemic** (below): then ONE critical notice instead. |
| **off** | Not checked. Host posture warns. |

Moving the mode down (alarm → measure or off, measure → off) is recorded, emailed and starts the bulk-close
cool-off; moving it up is recorded and emailed with no wait.

**Systemic unledgered uses (alarm mode).** When one read's unledgered uses are most of them within 15 minutes of a run
on the same mailbox (the **clock-skew signature**: the box's clock is off Google's), or cover more than 25 mailboxes,
or more than 20% of the read's judged uses (a raw `gam all users …` on the box, a ledger that stopped recording, or
a copy of the key used widely), the key watch sends ONE critical notice (*key_watch_notice*
`unledgered-systemic`, told again once a day while it lasts), fails the job, and does **not** raise an alarm per
mailbox (each would reopen that mailbox's bulk-closed flags). The bulk close and the backlog close still hold every
flag on each of those mailboxes signed in before the use, read from the same evidence: the samples on *GAM runs*,
the *No GAM run to explain* column on *OAuth grants → District apps* (in alarm mode only). Only uses OUTSIDE every
covering run's window count toward the clock-skew signature: extra uses inside a run's window (beyond its allowance —
what a copied key used while Warden's own run is going looks like) never make a read 'skew'. Clock: run `timedatectl`
on the box (NTP synchronized: yes) and check the database server's clock. Many mailboxes: find who ran GAM over many
mailboxes on the box (the sudo log); if nobody did, follow step 4 below — treat the key as stolen.

**Routine vs real.**

| Routine (find it, then fix the habit) | Real |
|---|---|
| GAM run by hand on the box outside `npm run gam`: a raw `/opt/gam7/gam` command, a script someone wrote, `deploy/gam-setup.sh` run again (its *check serviceaccount* acts as the admin you name). | A copy of Warden's key used from **another machine on the district network**: it leaves through the district's own egress, so §10's check passes it. |
| The box's clock off by more than two minutes (a run a few minutes away from the use, on the same mailbox). | Code running as the `warden` user on the box starting GAM outside Warden (the ledger is a tripwire for that, not a wall — see *What the ledger is not*). |
| The GAM admin account unknown (`gam oauth info` failing — while the LATEST read failed, the last address is not used — or never read; Host posture says so), or `gam.cfg` setting an `admin_email` other than the account in `oauth2.txt`: Alert Center runs then act as an account the reconcile does not know, and their uses show as unledgered on that mailbox at alert-ingest times. | |

**What to do with an unledgered use (or alarm):**

1. **Read it.** The alarm (or the sample on *GAM runs*) names the mailbox, the time and the address.
2. **Open GAM runs** (`/gam-runs`, ADMIN) with that mailbox's FULL address in *Mailbox (full address) or domain part*
   (part of an address finds no one-mailbox or list run), and look at the time (each
   sample has a link that does this). A run on that mailbox a few minutes off: a clock problem — check
   `timedatectl` on the box. A run whose caller is *unattributed*: a Warden code path that sets no context — report it.
   Nothing at all: GAM was not started by Warden then.
3. **Ask who ran GAM on the box by hand.** The box's sudo log says who used the warden account
   (`sudo journalctl _COMM=sudo --since "<time>"`, or `/var/log/auth.log`). If it was a person: from now on they run
   GAM with `npm run gam` (below); close the alarm **Benign** with what you found.
4. **If nobody did, treat the key as stolen** — someone on the district network holds a copy:
   - **Rotate the key** now, and delete every key Warden is not using (§10, step 3: GAM's *rotate sakey* and
     *delete sakeys* for your version; then the setup wizard's *Save & test GAM*).
   - **Check domain-wide delegation** (Admin console → Security → Access and data control → API controls →
     Domain-wide delegation): only the clients and scopes you expect.
   - **Find the machine.** The address in the token log is the district's own way out, so the copy is behind it:
     who could ever read `oauth2service.json` (backups of the box, an old admin workstation that once ran GAM with
     this key, a copy left in a home directory), and your endpoint tools for GAM run anywhere else.
   - **Check the Warden box** as in §10 (who signed in, the deploy agent's deploys, Host posture).
   - **What did it touch?** Each alarm names a mailbox: treat each as a token takeover (§2).
5. **The holds.** An unledgered alarm keeps holding the bulk close and the backlog close on its mailbox even after it
   is closed (a use from inside the network has no address that could later prove it harmless). Close that
   mailbox's sign-in flags one by one, or with its review card.

**Switching to alarm.** After the upgrade the mode is *measure*. **Host posture → GAM run ledger** says when switching
is safe: the ledger at least 7 full days old, the last 7 full days (UTC) read in full by the reconcile (a token-log
read that failed is not "read"), some uses explained in them (seven days with no use at all means the reads found
nothing to judge, not that all was well), and none of them with an unledgered use. Before that, explain each unledgered use the top panel of *GAM runs* lists — usually a
hand-run habit, a re-run of `gam-setup.sh`, or another tool on the box using Warden's key file. A day the reconcile
did not read in full (the key watch off or failing, the mode off, the ledger unreadable then) is **not** a day with
nothing unexplained: it restarts the count.

**Running GAM by hand on the box.** Run it through Warden, so the run is ledgered like Warden's own (role `cli`, the
person from `--as <name>`, else the sudo user):

    cd /opt/warden && sudo -u warden -H npm run gam -- [--as <your name>] [--changes] <GAM arguments>
    # Docker: docker compose run --rm warden shell -c "npx tsx scripts/gam.ts <GAM arguments>"

Its output is GAM's own (progress as it goes, the result when GAM finishes; `npm run -s gam -- …` keeps npm's banner
out of stdout when you pipe it to a file); it stops GAM after two hours. `--as` is recorded beside the real sudo
account (`pat (sudo lee)`), never instead of it. A command that **changes** mail or accounts (trash, modify, forward
off, sign-out, update user, …) runs only with `--changes`, writes an audit row (`gam_by_hand`) before GAM starts — no
audit row, no run — and emails the notification recipients; `trash messages` also needs `max_to_trash`. None of
Warden's sweep checks apply to it. Ctrl-C (or a closed session) stops GAM and records the end of the run. Exit status:
GAM's own, 124 stopped at two hours, 127 GAM could not start, 2 refused, 1 the run could not be recorded (GAM never
started), 130/143/129 stopped by Ctrl-C / SIGTERM / a closed session. It runs only
the command shapes Warden itself uses (`npm run gam -- --shapes` lists them: a mailbox's mail, filters, forwarding and
delegates; reports; directory reads; the account actions) and refuses the rest with the reason — `all users`, an OU, group, file or CSV target, `batch`, `config`,
`todrive`, `showsecret`, a password typed into `update user`. For a command it refuses, use GAM directly, tell the
team first, and expect the uses to show as unledgered (an alarm in alarm mode). The by-hand scripts
(`scripts/scan-keys.ts`, `gam-check`, the dry runs) are ledgered the same way.

**Reading GAM runs** (`/gam-runs`, ADMIN only — the arguments hold search queries and mailbox lists). Newest first:
*Started*, *Took*, *Role · caller* (the scheduled job's key, the job kind, the page or the script; *unattributed* means
no context was set), *Job* (a link to the job), *Operator*, *Acts on* (`ONE` a mailbox, `LIST` n mailboxes — open for
the list, `DOMAIN` a domain, `ADMIN` the GAM admin account, `SA` the service account itself, `NONE` a report or
directory call, with the user it reads), *Changes Google*, *Ended* (exit 0, or 60 — "nothing matched" — is fine; any
other code, killed, timed out, over its cap, could not start, abandoned are failures) and the arguments (click). The
filters: role, caller, mailbox (a FULL address matches the one-mailbox and list runs naming it, Directory calls on it
and domain runs on its domain; part of an address or a domain matches only Directory targets and domains), changes
Google only, failed only, abandoned only. A job's page lists that job's newest 500 runs (and says when there are more);
the Jobs page links here. Rows are kept for *Settings → Data retention → Delete GAM run ledger rows older than* (90 days by default,
14 to 400: never shorter than the key watch's 7-day catch-up plus Google's log delay), and pruned with the other
personal data.

**What the ledger is not.** A tripwire, not tamper-proof: code running as the `warden` user — Warden itself, the
deploy agent, anyone who has that account — can write a forged run, and run GAM outside Warden. What it catches is a
copy of the key used from **another** machine, and careless use of GAM on the box. Two optional hardenings:

- **Root lock on the ledger tables** (as for the audit table, Host posture's *Audit log protection*). On a VM, as root:

      sudo -u postgres psql warden -c 'ALTER TABLE "WardenGamRun" OWNER TO postgres; ALTER TABLE "WardenGamRunEnd" OWNER TO postgres; GRANT SELECT, INSERT, DELETE ON "WardenGamRun", "WardenGamRunEnd" TO warden;'

  The app can then add and read runs and the retention prune can still delete old ones, but nothing running as
  `warden` can rewrite a run. Warden never updates a ledger row (a test fails if code tries). **Before an upgrade
  whose release notes say a migration changes these tables, hand them back** (`… OWNER TO warden;` for both), or the
  migration fails. A superuser app role cannot be limited this way (see *Audit log protection*).
- **A GAM config directory only Warden's launcher uses** (`GAMCFGDIR` set inside Warden's launcher, and no credentials
  in `~/.gam`): GAM typed any other way would then find no key and fail loudly — but so would every by-hand GAM
  command. Documented, **not built**: decide with your team whether the trade is worth it.

## Where a sign-in came from (IP location and home regions)

**Needs a human** (`/queue`) has a **Where (IP location)** column, and the *Network · where* column on
**Sign-in risk** (`/risk`) shows the same thing: `US-CO · AS64500 Example Wireless` — the region Google
gives for the sign-in's IP address, the network's ASN, and the network's registered owner as it was
when the flag was raised.

**It is the exit network, not the person.** Google geolocates the address the sign-in came *out of*. That
is where the person is only when they sit on a home or office connection. Otherwise:

- **Mobile carriers** hand out addresses from a few regional gateways, so a phone can show a region far
  from where it is. AT&T Mobility IPv6 shows US-TX wherever the handset is.
- **Consumer ISPs** geolocate to the nearest metro hub, often in the next state.
- **VPN, cloud and privacy-relay exits** sit in big-city data centres, usually the ones nearest your
  district, so they land in your own state more than anywhere else. Phishing kits rent proxies near their
  victims on purpose, for the same reason.

So a region is never a reason a sign-in is safe, and nothing that scores, scans, verifies or closes a
flag reads it.

**Reading the cell:**

| Cell | What it means |
|---|---|
| `US-CO · AS64500 Example Wireless` | Located. The owner was stored when the flag was raised (0.1.32 and later). |
| `… (looked up later)` | A flag raised before 0.1.32, which stored no owner: the owner is read from Warden's network cache when the page opens (Needs a human and Sign-in risk alike), and may have changed since. A verification shows the ASN and class of the sign-in it was sent for. |
| `· VPN/hosting/proxy — the location is the exit, not the person` | The ASN is on Warden's hosting/VPN list, or RDAP calls the netblock an anonymizer. The location is the relay's. Warden never says "WARP" or "mobile": RDAP cannot tell those apart. |
| `no location` (amber) | Google gave no region, or only a country (`no location (US only)`). Treat it as unknown, never as safe: the takeovers this tool was built after had no location. |
| `IP only — not located` | An OAuth grant: the token log has an address but no location. |
| `—` | A kind with no sign-in: forwards, admin activity and findings, jobs, exports, dependency checks, hunt hits. |
| `collapsed N` | One flag standing for N sign-ins from that network in one scan. Nobody looked at the other N − 1. |
| `home` (muted tag) | The region is in *Home regions* (below). The same muted style as any other label; it never changes the order. |

**Region chips.** Both pages have chips: *All*, each region with its count, *home* and *away* (only when
home regions are set) and *no location*. They narrow what you see and nothing else. The counts are taken
from every open flag (and, on the queue, every open verification) in the database, never from the rows on
the page, so they add up to the total. On the queue the 300-row limit applies inside the region, and a
region can only show located sign-ins: everything else still open is listed under **Not located — still
open**, with its full count and a link, so a filtered queue never looks finished. When the risk list is
cut short, *N more not shown* links to `/risk` with the same region. A count that could not be read says
so in red. A missing location never matches a region, *home* or *away*. The choice is never saved: the
next visit starts at *All*.

### Home regions

*Settings → Sign-in risk → Home regions* (ADMIN; blank by default): up to four ISO 3166-2 codes, comma-
separated (`US-CO, US-WY`), each in one of your *Home countries*. It does exactly two things: the muted
*home* tag, and the *home* / *away* chips. It **never** lowers a score, skips an auto-scan or a sign-in
verification, makes a flag closable (by auto-close or by the bulk close), changes the sort, or becomes the
default filter — a test fails if the scorer, the scans or the verification ever read it.

**Do not add a state because a carrier or VPN lands there.** AT&T IPv6 lands in US-TX, and a confirmed
takeover came from US-TX. VPN, cloud and phishing-kit proxies near your district land in your home state
more than anywhere else, so "home" is exactly where a rented proxy is most likely to appear. A change to
*Home regions* is written to the audit log with its old and new value (`settings_update`) and emailed to
the notification recipients (`settings_update_notice` records whether that email went).

## Clear the sign-in backlog (backlog scan and bulk close)

A sign-in queue of hundreds of open flags is mostly new-network noise with a few takeovers in it, and the
two look the same from the location. This is the order that clears it without closing a takeover. Nothing
here changes anything in Google.

1. **Work the alarms first, one account at a time.** On **Verify**, every *said NO*, hidden, ALARM or
   REVIEW verification. On **Sign-in risk**, every flag whose auto-scan line says **FOUND**, *could not
   check*, *held for a person*, or **Earlier auto-scan (before 0.1.28) found** (danger colour) — the
   last ones were hidden before 0.1.32, so look for them. Each is §2 or §3.
2. **Let the backlog scan finish** (below). The line under the Sign-in risk heading counts it: *Auto-scan:
   N of M open flags scanned by this version. K in its scope not scanned yet or retrying — backlog
   draining, NEW first.* "In its scope" is what the scan picks by itself: flags at or above its minimum
   score, staff only unless *Auto-scan student accounts too* is on. When K reaches 0 the line says
   **Backlog drained**. N stays below M for good, and the line says why, for the flags that are never
   backlog: *waiting for a person* (found, held, could not check — a found or held one is scanned again only
   when queued for a re-check: work them, step 1),
   *outside the auto-scan's scope* (scanned only with another flag on the same account), and *a clean scan
   from an older version* (rescanned only while bulk close is on). At the default 25 accounts per 10-minute
   run, about 250 accounts take about two hours. Expect FOUND and held emails while it drains: it reaches
   flags nobody ever scanned. Then, once (0.1.35), an ADMIN presses **Re-check all open FOUND/HELD flags** on
   Sign-in risk: the found and held flags are scanned again, judged for their own sign-ins, and given the
   record the backlog close reads — see [Re-check found and held flags](#re-check-found-and-held-flags-0135).
3. **Dry run.** A preview closes nothing. Once the line says *Backlog drained*, an ADMIN turns on *Settings →
   Sign-in risk → Offer "close scanned flags"* at a quiet time and previews the views you care about
   (*Open*, *Staff*). Read *Will close* and *Held for a person*. If the numbers are not what you expect,
   turn it off again — while it is on, any RESPONDER can confirm their own preview. Turning it on also
   makes the auto-scan re-read clean flags whose scan is older than version 2 or about to go stale, so
   expect a few more scans (and possibly findings).
4. **Preview, read the held list, confirm with a note** (below). For the old backlog those gates will never
   pass, an ADMIN may instead accept the risk once, on the record: [the one-time backlog
   close](#the-one-time-backlog-close-admin-accepted-0134) (below).
5. **Region is never a criterion.** A region chip can narrow what you preview, never widen it, and a flag
   with no location never matches one. Choosing a region chooses which flags you *look at*, not which are
   safe: see [Where a sign-in came from](#where-a-sign-in-came-from-ip-location-and-home-regions).
6. **The second look** (below), by someone other than you, before the next batch.
7. **Undo** if needed: *Reopen batch*, and the automatic reopen (below).
8. **Everything held, per account.** What is left — Google-suspicious, relayable MFA, VPN and hosting,
   region jumps, collapsed flags, accounts with no second factor — needs a person, account by account:
   *Group by account* on Sign-in risk, or *By person* on Needs a human. Call the person, read the account
   check, decide — then close that person's open flags in one step with the
   [review card](#review-one-person-the-per-person-review-card-0134) (0.1.34) — or, for many flags you have
   read across accounts, tick them and [close them as benign](#close-selected-flags-as-benign-person-dismiss-0138)
   (ADMIN, 0.1.38). The lasting fix is upstream: enforce 2-Step Verification for staff whose sign-in history
   shows no second factor, and move IT, Workspace admins, finance and payroll to passkeys first. A passkey
   sign-in scores −60 and cannot be relayed; that, not a region rule, is what shrinks this queue.

### The backlog scan (flag auto-scan, version 2)

With *Settings → Sign-in risk → auto-scan* on, each run (every *Auto-scan flagged accounts every
(minutes)*, default 10) picks accounts in this order, up to *Max accounts to auto-scan per run* (default
25, **counted in accounts**, not flags):

1. accounts with a **NEW** flag at or above the scan's minimum score;
2. then the **backlog**: open **Investigating** flags never scanned, or still retrying — the flags an
   *Investigate all* moved out of NEW, where the scan used not to look;
3. then the **re-check queue** (0.1.35): accounts of queued found or held flags at least 24 hours past their
   sign-in, oldest request first ([Re-check found and held flags](#re-check-found-and-held-flags-0135));
4. then, **only while bulk close is on**, accounts whose clean scan is older than version 2 or about to be
   too old for it, and whose flags could otherwise be bulk-closed (new network, ASN or region only, not
   Google-suspicious, under the score cap, a real non-VPN network, a location, no finding ever).

Student flags are included only when *Auto-scan student accounts too* is on, as before.

**One scan per account, written to all its open flags.** The result goes to every open flag on that
account raised before the scan started whose result is empty, retrying or clean. **FOUND, held and
could-not-check are never written over** — an intruder who removes the forward does not turn a FOUND into
CLEAN. The one exception (0.1.35) is a queued re-check of a found or held flag, under narrow rules (below).
Each write is conditional on what the run read — and, since 0.1.35, on the flag still being open — so a person
acting meanwhile (a confirm, a close, a note) wins and is never written over. Since 0.1.35 a complete
scan that found nothing is judged **per flag**, against each flag's own sign-in (the timing test), not
copied to every flag on the account; a finding or an incomplete read is still the account's, the same for
every flag. The scan never
changes an Investigating flag's state or owner; only a NEW flag with a finding moves (to Investigating,
`system:flagscan`), and auto-close still acts only on NEW flags.

**What version 2 reads.** Besides forwarding, forwarding addresses, delegates, OAuth grants and filters, two
read-only history reads over the window from the account's **oldest open sign-in** (at most 180 days back,
all Google keeps) to now:

- `gam report user_accounts user <mailbox> start <from>` — **any** 2-Step, recovery or password change
  in the window is FOUND, including a second factor *added* and any account-security event Warden does not
  name;
- `gam report token user <mailbox> start <from> event authorize` — an app with mail or admin access (or a
  class *Flag these classes* adds) not on the client-ID allow-list is FOUND; a **public** app on the
  allow-list holds the flag for a person unless the timing test passes (0.1.35), and a district service app
  never does; a sign-in-only, unflagged Drive or contacts, or unclassified app is listed as a receipt;
  Warden's own GAM client (*App client ids to ignore*) is ignored — never an app on the allow-list as public
  or one Google reports as installed on a device. Since 0.1.36, with a district network set, every district key
  is checked first: its authorizations from the district network are set aside (a receipt), and from outside it
  or with no IP they are FOUND (*DISTRICT KEY USED FROM OUTSIDE THE DISTRICT NETWORK SINCE …*, §10), whatever
  the ignore list says. Since 0.1.35 the allow-list is compared as the record
  compares it — without `.apps.googleusercontent.com` and ignoring case — so an entry typed in another form
  matches the client the token log names.

A history read that fails, or prints something that is not that report, makes the scan incomplete:
retried, then *could not check — needs a person*, never clean. (A window with no events prints a lone
`name` line, exit 0 — verified live; that, and only that, is "nothing".) Each flag records *Scanned …
· v2 · account history read from …*: the bulk close needs all three.

**What version 3 adds (0.1.35): the structured scan record.** The notes stay the human record, but they cut
the held list at 200 characters and each found list at 300, and a FOUND line never named the allow-listed
apps the same scan saw. From 0.1.35 every scan result — clean, held, found, retrying, could not check —
also writes a structured record on the flag (*v3*), never cut:

- **what was read** — which reads completed, and this flag's own history window;
- **every finding** — its kind (forwarding, filter, unlisted app, account change, app authorized since …),
  the client IDs it names and where it came from (the account's current tokens, its history, or its
  settings);
- **every allow-listed app seen** — its class when the scan ran (*service* or *public*), whether it holds a
  token **now** (no time) or was **authorized** in the window (the token log keeps that after the token is
  revoked), the first and last authorization, how many, and the networks they came from (receipts only —
  never evidence);
- **every client ID ever held or found on the flag** — it only grows, so a revoked token still counts;
- **every app authorization the history read saw** — listed or not, ignored or not — with its last time, so no
  allow-list spelling and no ignore list can hide an authorization from the timing test.

A list over its (generous) cap is stored marked *truncated*, and a truncated record proves nothing. The list of
client IDs ever held is never silently shortened: one that cannot be read is left exactly as stored, and one
over its cap is stored marked cut, so every later record of that flag is cut too until a person looks. Nothing is
filled in from old notes: a flag has a record only once a version-3 scan has read it.

The history read now **starts earlier**: at the oldest open sign-in on the account or 30 days before each
flag's sign-in, whichever is earlier (still at most 180 days back; a flag whose 30 days reach past that is
recorded as *clamped*: a clamped window never proves a public app's token predates the sign-in, and the
backlog close holds every clamped flag). The **findings still count from the
oldest open sign-in**, exactly as version 2 — a password change or an unlisted app in the 30 days *before*
the sign-in is not a new finding. The extra days are read only to time the allow-listed apps: an intruder
whose earlier sign-in was never flagged can add a stolen account to iPhone Mail weeks before the flagged one.
*account history read from …* under the flag shows where the read began.

For each **public** allow-listed app on a complete scan, Warden also records whether Google logs that app's
authorizations in your domain at all (at least one in the last 180 days). Proof comes from the scan's own
token reads or the OAuth grant monitor's rows; otherwise one read-only domain-wide read per app per run:
`gam report token start <180 days ago> event authorize filter client_id==<id> maxactivities 1`. Any answer
naming another app, an error or a timeout is recorded as *unknown*, and unknown — like "no" — never lets a
public app stop holding a flag; a read that completed but could not be used is logged by the scheduler
(*answer could not be used … is GAM applying "filter client_id==…"?*). The record decides nothing by itself;
it is the evidence the re-check and the backlog close read instead of note text.

**What to expect while it drains:** FOUND emails for accounts whose owners changed a password or added a
second factor since an old sign-in (ask them — it is often them), held flags for staff who read mail in
an allow-listed app, and could-not-check emails if GAM is struggling. Each run's summary says how many
accounts it scanned, how many came from the backlog and how many flags it updated.

### Re-check found and held flags (0.1.35)

Before 0.1.35 nothing scanned a found or held flag again: allow-listing iPhone Mail changed no sign-in flag, a
FOUND written while an app was unlisted stayed FOUND for good, and held app lists were cut at 200 characters, so
not even a person could tell what held a flag. A **re-check** reads the account again with today's lists and
writes the version-3 record. Queuing one closes nothing, and the re-check itself only writes a result — but a
NEW flag it turns clean on *basis none or service* is then auto-closed like any clean flag when *Auto-close
flags whose scan is clean* is on (audit `flag_autoclose_clean`). Turn auto-close off first if you want to read
them.

**What queues one** — a stamp only (no state, owner or result changes), audited as `risk_recheck_queue` or
`risk_recheck_all`; each stamped flag carries the request's audit id (`rescanAuditId`), and the audit row lists
the flag ids it has room for (about 1,400):

- *Allow-list this app* on `/grants`, *Allow* on an account check, and *Make service* / *Make public* on the
  allow-list card: the open found or held flags whose scan named that client ID (from the record; for older
  notes the client ID in the text, used only to pick what to re-check) and every open held flag. The banner
  says *N sign-in flags queued for a fresh check; none closed*. A flag already queued is stamped again, so a
  re-check in flight with the old lists is not written and runs again with the new ones.
- **Re-check all open FOUND/HELD flags** (ADMIN; the *Re-check queue* card on Sign-in risk, New, Investigating
  or Open tab): every open found or held flag not already queued, and (0.1.38) every open clean flag on *basis
  prior*, on the accounts the auto-scan reaches (staff
  only unless *Auto-scan student accounts too* is on) — the one-time catch-up after upgrading. The
  card shows the queue, how many accounts it is on, how many are still inside 24 hours of their sign-in, and an
  ETA at the auto-scan's pace (a floor: new flags go first). Pressing it again stamps only what is new.
- **The auto-scan itself**, for a flag it holds with a read less than 24 hours after the sign-in (every NEW flag's
  first scan): the timing test cannot pass yet, so the flag is queued for one re-check once the 24 hours have
  passed (reason *held by a scan less than 24 hours after the sign-in …*). That later read cannot queue itself
  again.

**After upgrading to 0.1.38, press Re-check all once.** It also queues every open clean flag on *basis prior*, and the
re-checks judge with the 0.1.38 rules ([below](#receipts-supersession-and-remediation-0138)): apps authorized before the
sign-in or only from a known network become receipts, older findings a complete scan can re-judge are superseded, and
account changes IT or the person made are remediation. With auto-close on, the NEW flags that end clean and pass the
auto-close gates are then closed (`flag_autoclose_clean`); the rest wait for the backlog close or a person. Nothing
happens on deploy by itself. After the first few runs, open **GAM runs** (`/gam-runs`) and look at the slowest
`report token` runs: the token read now reaches back 180 days for every account and is stopped at 5 minutes — a read
stopped there is an incomplete scan (retried, never clean). If many are, tell the developers (the fallback is one
narrower read per app).

**What the auto-scan does with one.** After the NEW flags and the backlog, from the same *Max accounts to
auto-scan per run*, oldest request first, once a flag is at least **24 hours** past its sign-in (Google logs app
authorizations late). A queued flag on an account scanned for any other reason is re-checked by that scan. Never
a *could not check* flag. Each write is conditional on what the run read — the flag still open, the result, its
scan time and attempts, and the request — so a person acting meanwhile (a confirm or a close), or a newer list
change, wins; the next run tries again.

- **Any finding → FOUND**, as a new entry: the team is emailed (not again for the same entry word for word) and
  the account's bulk-closed flags reopen, as for any FOUND.
- **Incomplete → nothing changes.** The result and the record stay as they were; the attempt is noted
  `[re-check] … incomplete, attempt N of 3`, and after 3 the request is dropped with a note (queue it again
  once GAM reads the account). Never clean, never *could not check* from FOUND.
- **Complete, nothing found:** a held flag gets the verdict below. A found flag gets it too — since 0.1.38 — unless
  an earlier FOUND or *could not check* entry **cannot be re-judged** by this scan (forwarding, filters, delegates, a
  district key, a *could not check*, an app it could not judge, or a scan that did not cover the sign-in): then it
  stays FOUND with a `[re-check]` receipt naming that entry and why. The old entries stay in the notes either way;
  the ones this scan re-judged are marked *superseded* in its record and no longer hold the flag.

**The verdict, per flag (the timing test).** Judged over **every** client ID ever held or found on the flag — a
token revoked before the re-check still counts — and every client ID an older FOUND or held entry in its notes
names (read strictly; on every scan of the flag, not only the first re-check), against today's lists:

- no app on the client-ID allow-list with mail or admin access held now or ever on the flag, and none named by
  an older entry → clean, *basis none*: auto-close and a verification may close it;
- not on the client-ID allow-list → held;
- a **district service app** (and not one Google reports as installed on a device) → never holds: clean, *basis
  service*. Auto-close and a verification may close such a flag while every one of its apps is still service;
- a **public** app → holds, unless **all** of these are true: the scan read the whole account and both history
  reports; its window reaches back to the earlier of **30 days before this sign-in** and the oldest open flag on
  the account, with no 180-day clamp; the read was at least **24 hours after** the sign-in; there are **zero**
  authorizations of that client in that span — any scope, any device, any address; and Google has logged at
  least one authorization of that client anywhere in the domain in the last 180 days (otherwise "none since"
  proves nothing). Then clean, *basis prior*: `its token predates this sign-in: Google's token log shows no
  authorization of it since <date>`. Since 0.1.38 **prior closes like service** — auto-close, a verification, the
  scanned-flag close and the backlog close once the read behind it is a day old; *Acknowledge all*, where a person
  reads the rows, on the receipts alone. Addresses are not part
  of this timing test; they are part of 0.1.38's REAUTH-KNOWN test below, which judges an app the timing test would hold.

**The risk you accept with the timing test.** An intruder who added the stolen account to iPhone Mail (or any
public client) **more than 30 days before** this sign-in, through a sign-in that was never flagged or was already
closed, leaves no authorization inside the span: the test reads that token as the owner's. The 30 days and the
24 hours are code constants in 0.1.35 (no setting lengthens them yet). If that risk is not acceptable for an
account, decide its flags by hand.

A second, smaller risk: Google logs token events late. An authorization logged in the minutes before the
re-check's read may not be in it, so the record shows none. Two things narrow it: an intruder cannot know when
the re-check runs; *basis prior* closes nothing — auto-close, a verification, the bulk close or the backlog close —
until the read behind it is itself 24 hours old (0.1.38; before, it never closed automatically) — by then the late authorization is in the token log and,
with the OAuth grant watch on, a *listed* row on `/grants` that holds the account (`bl-listed-since`). **Keep the
OAuth grant watch on**: with it off, nothing catches that late authorization.

Review of 0.1.38 tightened both ends. **A grant row passes the *granted since the sign-in* gate** of the bulk and
backlog closes as "judged" only when it **is** an authorization the flag's scan record judged: the same client, the
same instant (within a second) and the same IP as an event in the record, at or before its read — never a row of an
app the record judged *held from before* (PROVEN-PRIOR) dated from 24 hours before the sign-in on, because that
record saw no authorization there at all. A row dated just before the read that the read did not contain (Google
logged it late) therefore holds the flag, as every listed row did in 0.1.37. **The auto-close of a *basis prior*
flag** also reads the account's grant rows first: it closes only when the OAuth grant watch has read the token log
at least 24 hours past the scan's read, no grant flag on the account is open, and every row since the sign-in is an
authorization the record judged. With the grant watch off or behind, or its rows unreadable, *basis prior* never
auto-closes — the backlog close, the bulk close or a person decides (the flag stays NEW and clean; the scan job's
log says why).

**Recommended once: a canary.** On a district device, add a test account to iPhone Mail and Mac Mail, then read
the test account's token log (`gam report token user <test account> event authorize`): it should show each
authorization, and how long the log took to show it. The timing test rests on Google logging those clients and
on the 24-hour margin; the automatic *logged in the domain* check is only the floor.

**Check once that the domain-wide read works.** The *logged in the domain* read uses GAM's `filter` option, which
0.1.35 could not try against a live tenant. Run, on the host, with the iOS Mail client ID from your allow-list:

    gam report token start <ISO date 180 days ago> event authorize filter "client_id==<iOS Mail client ID>" maxactivities 1

It must print a header and **one row naming that client ID**. A row naming another client means GAM ignored the
filter: every public app is then *unknown* and holds its flags for good (the scheduler log says *answer could not
be used*), so no flag ever reaches *basis prior* — report it, and decide those flags by hand meanwhile.

**What to expect:** with the district's own add-ons classed service, most held flags turn clean (*basis
service*) as their re-checks land — and with auto-close on, the NEW ones among them whose reasons are all
low-severity are then closed Benign (`flag_autoclose_clean`; reopen one from the Benign tab); public mail clients
turn clean (*basis prior*) only where the token log
proves the token predates the sign-in; flags held by a public app authorized near the sign-in stay held — the
stolen-phone shape, for a person. Each run's summary adds *re-checks: N done (…)*, and each re-checked account
gets a `flag_recheck` audit row naming every flag, from what to what (or why unchanged), and the request it
answered.

### Receipts, supersession and remediation (0.1.38)

On 2026-12-04 an admin cleared 266 of 314 open sign-in flags by hand: the scan treated apps authorized long before the
sign-in as findings, kept old findings forever, called iOS Mail added from the district network an intruder's phone,
and called IT's own password resets a takeover. Since 0.1.38 the scan answers the question a person asks — *did this
sign-in lead to this?* — and writes the answer into the flag's record. Nothing here changes the OAuth grant monitor:
an app not on the allow-list is still a policy matter on `/grants`.

**Apps (P1).** For every app the scan would report on a flag, Warden reads the token log back the 180 days Google keeps:

- *PROVEN-PRIOR — authorized before the sign-in*: no authorization of the app from 24 hours before the sign-in on;
  either its last one was earlier (and any in the 30 days before that came from a known network) or there is none in
  the whole log (the token is older than the log — accepted only when Google logs that app somewhere in the domain:
  an app with no authorization anywhere in the domain in 180 days, often one an admin installed for everyone, stays a
  finding — class it service on `/grants` if IT installed it, or close its flags as a person after reading them).
- **A sign-in older than about 150 days cannot be judged**: the 180-day token log no longer reaches 30 days before it,
  so an app added at that sign-in may have aged out of the log. Its apps stay findings (review of 0.1.38).
- *REAUTH-KNOWN — after the sign-in, from a known network*: every authorization since 24 hours before the sign-in came
  from a **known network for the person**: the district network (Key watch's egress prefixes and the district IP
  prefix), or a /24 (IPv6 /48) they signed in from successfully at least twice in the 30 days before the sign-in. The
  flagged sign-in's own block is never known, nor — when the flag says *New ASN* — any block that ASN came from, nor a
  block of any other flagged sign-in in those 30 days, nor an authorization with no IP.
- Anything else stays a finding: an app added from the flagged network or a new one, a read that did not complete or
  came within a day of the sign-in (a flag read that early queues its own re-check for a day later), an authorization
  naming no app near the sign-in.

**Routine vs real.** Routine: *authorized … from the district network (…) — after the sign-in* for the person's phone
mail app, or *held since before … (older than the 180-day token log)* for an add-on they have used for months. Real:
the same app named as a **finding** with *from the flagged sign-in's own network* or *a network this user had not signed
in from*. A receipt is only as good as the known network: if the person's home network was itself an intruder's (two
sign-ins from it before the flagged one), the receipt would pass it — when the sign-in is otherwise alarming (Google
suspicious, relayed MFA), still ask the person before closing.

**Account changes (P3).** A 2-Step, recovery or password change since the sign-in is:

- *IT remediation* when the admin log (one read-only `gam report admin user <mailbox>` per account with a change) shows
  an admin other than the person made the matching change within 15 minutes, from an address in the log, and that
  admin has no unreviewed admin-activity event and the account no key-watch alarm since the sign-in. A change the
  report says **the person** made is never IT's, whatever admin event is near it, and neither is one from the flagged
  sign-in's block or new ASN: IT setting *change password at next sign-in* (which pairs with nothing — it changes no
  password) followed by the intruder, who still has the password, setting their own is the takeover shape. An admin
  turning 2-Step off, or changing a recovery email or phone, counts only from the district network.
- *User remediation* when the person changed their password or added a second factor from a known network, or changed
  a recovery email, phone or question from the district network.
- A finding otherwise: 2-Step or Advanced Protection turned off by the person, a recovery change from home, any change
  with no IP (review of 0.1.38: even one an admin event of the matching kind sits next to — without an address nothing
  shows it did not come from the flagged network), the flagged or a new network, a change by another account with no
  admin event, or the admin log could not be read.
  Ask the person about each change still listed as a finding.

**Supersession (P2).** A complete version-3 scan whose window covers the sign-in re-judges the FOUND entries older scans
wrote: the old *(N distinct — review the apps)* count (when every app authorized from 30 days before the sign-in on —
held now or revoked since — has a receipt, and no authorization naming no app falls in that span), an app list per
client ID (each app with a receipt from the token log — one revoked since is judged from the history), and an
*ACCOUNT SECURITY CHANGED* entry when the scan's read reaches a day before its date and every change since the sign-in
is remediation. The flag's own latest FOUND line, cut at 300 characters, is judged from the record of the scan that
wrote it. It writes *superseded by the v3 scan of …* into the record and on `/risk`; the note text stays. **An app on
the allow-list or the service list never supersedes an entry** (a stolen ADMIN session could list an intruder's app):
a re-check may still move such a flag's result, as before 0.1.38, but the entry stands — the note says *an earlier
FOUND entry still stands* — and no automatic or evidence-gated close takes the flag; a person reads and closes it.
Forwarding, filters, delegates, a district key and *could not check* are never re-judged. A later scan that does not
complete writes no supersession, so the entries count again until a complete one does.

**Reopen (review of 0.1.38).** Findings are judged per flag, so an app that is a receipt for every open flag can still
have come after an older bulk-closed or person-dismissed flag's sign-in. Each scan judges the account's findings
against every such flag still inside the 90-day reopen window, and reopens them (*the flag auto-scan found, for a
closed flag's sign-in: …*) when anything is a finding for one of them — as any finding on the account did before
0.1.38.

### Close scanned flags (bulk close)

Off by default (*Settings → Sign-in risk → Offer "close scanned flags" on Sign-in risk*, ADMIN). When it
is on, the **New**, **Investigating** and **Open** tabs show a card, *Close flags that are only a new
network, ASN or region*.

1. **Preview** (any role). Choose the view first — *Open*, *Staff*, a region, or one account (its
   `?mailbox=` view) — then *Preview closing scanned flags (view: …)…*; the button names every filter.
   Each filter only narrows, and is applied again at confirm. The server checks every flag in the view and
   opens `/risk/bulk/B-XXXX`:
   - **Will close**: every flag it would close, grouped by account, each with its time, location and
     network, challenge, every reason, and its scan receipt (date, version, what the history read
     covered).
   - **Held for a person, not touched**: counts by the first reason each other flag failed, each with
     *open them*. *Not yet scanned — the backlog scan will reach them* goes down as the backlog drains.
2. **Read the held list.** It is the honest picture of the queue: most of it needs a person.
3. **Confirm** (RESPONDER or ADMIN, only the person who made the preview, within 15 minutes): a reason
   (required, at most 500 characters — it is written on the batch, on every flag and in the audit log)
   and the number of flags typed back. *Close N flags as Benign.*

**The wait after a list or key watch change (0.1.34; scoped since 0.1.38).** A change that **loosens** what
Warden calls expected starts a wait of 24 hours (*Settings → Sign-in risk → Bulk close: wait after the client-ID
allow-list is loosened* can make it longer, up to 720 hours, never shorter). What it holds depends on the change:

- **An app added** to *Allowed OAuth client IDs* (Settings, *Allow-list this app* on `/grants`, *Allow* on an
  account check) **or made a district service app** holds **only the flags whose scan saw that app** — in the
  flag's held list (ever), its scan record's findings or text, or its notes — because the app's new class may be
  what clears them. Every other flag can be previewed and closed at once. The preview counts the held ones under
  *held until <time> because <app> was allow-listed <when>*; under the bulk-close and backlog cards a line says
  how many open flags each app holds and when they are released (a banner on `/grants` names the apps). An app the flag's record
  judged *not a finding for this sign-in* (PROVEN-PRIOR or REAUTH-KNOWN) does not count — even though the scan keeps
  it on the flag's held-ever list — unless the record's allow-listed apps name it: listing it is not what clears the
  flag. And a grant row of that app on the account after the sign-in (one the flag's own scan never saw) does not
  pass the *app granted since the sign-in* gate as a district service app until the wait is over (review of 0.1.38). A flag whose held list or version-3 record cannot be read, or was cut, counts as seeing every
  app (fail closed). An app listed between the preview and the confirm leaves its flags open, counted as changed.
  Before 0.1.38 one allow-list click froze every bulk and backlog close for the whole day.
- **Everything else stays global** — the preview and the confirm are refused, and so is the one-time backlog
  close; on Sign-in risk their buttons stay, greyed out, with *Available at <time>* (or *Unavailable — the record
  of the last list change could not be read*), and a *Bulk close waiting* banner on `/grants` says the same: any
  change to *Settings → Key watch → District network* or *Other district keys* (an addition **or** a removal,
  since 0.1.36, because either can make a district key's uses stop holding flags), any change to *Sign-in risk →
  District egress IP prefix*, turning the key watch off, moving the GAM run ledger's mode down, an app added to
  *Admin-rights audit → App client ids to ignore in the token log* (it changes what the history read records), an
  *Allow* that names no client ID, and a client-list change Warden cannot read app by app (the form written before
  0.1.34, a list cut at 600 characters, an added entry not shaped like a client ID). These change what
  "on-network" or "expected" means for every flag. So does **more than 5,000 list or key-watch changes inside the
  wait** (review of 0.1.38): Warden reads at most that many, and since each app's addition is its own wait, saving
  the lists over and over (adding and removing a harmless app) could otherwise push an earlier addition out of the
  read — so more than it reads is refused like an unreadable audit, until those changes are a day old.

A change to *Alert on every use* is audited and emailed but starts no wait. Why: allow-listing an app changes what
Warden calls expected, and a stolen ADMIN session must not be able to list an app and close the flags it touches in
the same minute — the change email reaches the team first. Removing an app, or making one public, has no wait. If
the record of changes (the audit log) cannot be read, the wait stays on, for everything: "could not check" never
opens a bulk close. A person dismiss ([below](#close-selected-flags-as-benign-person-dismiss-0138)) is not held: it
is a person's judgement, recorded and emailed instead.
The wait is read from the `settings_update` rows (which list the IDs added and removed) and the
`grant:allowlist` / `oauth_allow` rows; a row from before 0.1.34 that names the list counts as a loosening —
before 0.1.34 every save of the OAuth grants tab (or the Admin-rights audit tab) wrote the whole list, so any
such save in the day before the upgrade starts the wait. A settings save and its `settings_update` row are
written in one transaction, so a list is never loosened without the row the wait reads. Entries are compared
exactly as the scans compare them: replacing an entry that matched nothing (an ID without its
`.apps.googleusercontent.com`, another case) with the form that matches is an addition.

**A flag is closed only when every one of these holds** — code constants, which the settings can only make
stricter:

- it is New or Investigating, and unowned, owned by a `system:` job, or owned by you — and its owner has
  not changed in the last 24 hours (a *Take it* or *Release* on Needs a human, by anyone, is a change);
- **every** reason is a new network, a new ASN or a new region — nothing else (a collapsed flag, a VPN or
  anonymizer note, a relayable MFA challenge, a region jump, an app grant, a district-network or passkey
  note, or any wording Warden does not recognise holds it);
- Google did not call it suspicious; it has an ASN, the ASN is not on the hosting/VPN list and RDAP did
  not call the netblock an anonymizer; it has a real region;
- its score is below 70 and below *Auto-close only flags scoring below*;
- the sign-in is at least *Bulk close: only flags older than* old (7 days at least);
- its auto-scan is CLEAN, version 2 or later, ran after the sign-in, is no older than *Bulk close: account
  scan no older than* (7 days at most), its history read starts at or before the sign-in — and no auto-scan
  ever wrote a found or could-not-check entry on it (since 0.1.38 a found entry a complete newer scan superseded
  no longer counts; a could-not-check always does). Since 0.1.35 a version-3 clean may rest on any basis:
  *none*, *service*, or *prior* (a public app — iPhone Mail, say — whose token Google's log shows predates the
  sign-in; it holds a token on the account, read the scan receipt). What made it clean must still hold against
  today's lists: a *service* app made public (or reported as installed on a device) since, an app taken off the
  allow-list since, or apps named under *none*, hold the flag (*a clean basis that no longer holds*);
- the account showed a second factor (anything but none or password) at least twice in the *Baseline
  learning window* before the sign-in. If that sign-in history was pruned (*Delete sign-in history older
  than*), the flag is held;
- nothing else on the account: no other open flag that needs a person; no open OAuth grant flag, forward
  or delegate, unhandled verification, unreviewed export or admin-activity event, or unhandled failed job;
  no grant, forward or alarming verification since the sign-in — since 0.1.34 a *listed* authorization of
  an allow-listed public app (iPhone Mail, say) counts as a grant here, and since 0.1.36 a key-watch alarm in any
  state does too, unless a person closed it Benign and its address has since been added to the district network
  (§10); never a confirmed compromise;
- it is not your own mailbox, a Warden user's, a Workspace admin's (from the newest successful admin-rights
  audit — **with the admin-rights audit off or never successful, every flag is held**), or on *Bulk close:
  never close flags on these mailboxes*.

Inside one transaction the confirm re-reads each flag and its account, runs the whole rule again, and
closes a flag only if it is **exactly** as previewed (state, owner, owner time, scan attempts, scan time).
A flag that changed stays open: *Closed X of Y; Z changed since the preview and stay open*. A preview over
*Bulk close: most flags per batch* (at most 100) is refused, never trimmed — narrow the view. A
confirmed compromise is never touched, whoever confirms. Nothing changes in Google. The audit log gets
`risk_bulk_preview` (counts) and `risk:BENIGN:bulk-novelty-scan` (the filter, the settings used, the held
counts, the note and every closed flag id); every id is also kept on the batch.

### The one-time backlog close (admin-accepted, 0.1.34)

The scanned-flag close above never takes a flag whose sign-in itself looks risky, so on a backlog an
*Investigate all* left behind it closes almost nothing. The **backlog close** is an ADMIN's one-time,
explicit acceptance of risk for the OLD backlog: one batch (kind `risk-backlog`), recorded, undoable, every
flag marked `[backlog close B-XXXX] one-time, admin-accepted — not individually reviewed: <reason>`. It is
the card *Close the old backlog (one-time, admin-accepted)* on **Sign-in risk** (New, Investigating or Open
tab, no region filter; ADMIN only). It may be run again — each run is its own batch.

**What you accept.** These sign-ins are at least 14 days old. The account scans found no forwarding,
filters, delegates, account changes or unapproved apps, and no later suspicious sign-in. A stolen session
that only read mail would leave none of those — closing them accepts that risk for the old backlog. The
sign-in itself is **not** judged: Google-suspicious, relayable-MFA, collapsed, VPN or hosting, region-jump
and high-score sign-ins are included. New flags are not affected (the 14 days is a code constant). The
preview says all of this in plain words, with the real age range and counts. A flag whose latest scan is a
**version-2** FOUND is never nominated: a found scan wrote down only the apps that were NOT on the client-ID
allow-list when it ran, so an app already on the list then (Outlook, OpenAI, iOS Mail since it was listed) and
authorized after the sign-in went unrecorded — Warden does not close on what it never wrote down. A version-3
scan (0.1.35) records every allow-listed app on every result, so a version-3 FOUND is judged on its record
(below).

**A flag is nominated only when every one of these holds** — anything Warden cannot read holds it:

1. it is New or Investigating, and unowned, owned by a `system:` job, or owned by you — never another
   person's;
2. the sign-in is at least 14 days old;
3. it has a complete account scan of version 2 or 3: clean or held (never retrying, could not check or never
   scanned — and, for version 2, never FOUND, see above), no "could not check" or "scan incomplete"
   anywhere in its notes, run after the sign-in, with its history read starting at or before it (a newer
   scan version holds);
4. **every** found entry ever written on it is exactly *OAUTH MAIL SCOPES* / *OAUTH ADMIN OR DATA SCOPES — N
   apps not on the client-ID allow-list: name (client ID): access; …*, with exactly N items, a list under the
   300-character cut (one short of it counts as cut), no app name holding ( ) ; : |, no whitespace Warden never
   writes (an entry is never trimmed at its end: a list cut inside padding an app name carried reads as cut),
   and every client ID on *Allowed OAuth client IDs* **now**. Forwarding, forwarding addresses, delegates, app passwords, filters, account-security changes, an
   app authorized since the sign-in, the old "(N distinct — review the apps)" form, scopes no app holds and
   anything else are never nominated;
5. its held app list (*Held for a person: …*) was read **in full**. The notes cut it at 200 characters and
   the scan's audit row (`flag_autoscan_held`) carries the same cut line — no longer copy was ever kept — so a
   cut list is never nominated (*held list cut off — needs a person or a re-check*), nor is a list
   with an app at the 160-character item cut (its *authorized <time>* may be the part cut off). Every held app
   must be allow-listed now, and a **public** held app authorized inside the scan's window (*…, authorized
   <time>*) is never nominated: that is the stolen account added to iPhone Mail. A **district service app**
   never holds;
6. no **later** Google-suspicious sign-in on the account (a risk flag in any state, or a sign-in event more
   than a minute after this one);
7. never a confirmed compromise on the account (a risk flag, grant flag or forward);
8. nothing else on the account carries a finding: no other open flag with a found entry rule 4 would refuse,
   a FOUND result, a could-not-check, a held list showing a public app authorized in its window, or a held list
   that is cut off or cannot be read (it may hide such an app) — so one cut HELD flag holds the whole account;
   no open grant flag; no forward or delegate that is New **or Investigating**; no verification that said no,
   was hidden, failed or alarmed from a day before the sign-in on; and, as the scanned-flag close's "since the
   sign-in" gate, **no app authorized on the account at or after the sign-in, in any state** — an open flag, a
   *listed* row, a recorded-only grant, or a grant flag later cleared Benign (an *Allow-list this app* click
   clears an app's flags, but the authorization still happened) — unless the app is a district service app
   today (and the token log never called it `NATIVE_*`), and **no forward or delegate first seen at or after
   the sign-in, in any state, active or not** (one the intruder removed, or a responder removed with
   *Remove*, is still the takeover's evidence); and (0.1.36, rule `backlog@3`) **no key-watch alarm on the account at or after the
   sign-in, in any state** (*bl-district-key*) — the one exception is an OFF-NETWORK alarm of a district service
   account that a person closed Benign and whose address has since been added to the district network; an unledgered
   alarm (0.1.37, §11: Warden's own key used from inside the network with no GAM run) never passes, since its address
   is already the district's and proves nothing — and no district key held or found on the flag that is not a
   district service app;
9. it is not a Workspace admin's mailbox (from the newest successful admin-rights audit — with none, every
   flag is held), not on *Bulk close: never close flags on these mailboxes*, not your own, not a Warden user's.

**A flag whose latest scan is version 3 (0.1.35, rule `backlog@2`)** is judged on its scan record, never on the
note text that scan wrote:

- **The record** must read exactly, belong to the scan the result came from, have every read completed, nothing
  cut, and a history window that covers the sign-in with no 180-day clamp; the result must agree with it (FOUND
  only with findings, a clean one with a basis). Otherwise *a version-3 scan record that cannot prove anything*.
- **Every finding** in it must be an app that was not on the allow-list then, holding a token, with a client ID,
  and on the allow-list now. Forwarding, filters, delegates, app passwords, account changes, an app authorized
  since the sign-in (whatever its class now), orphan scopes and anything Warden does not name hold, as before.
  Since 0.1.38 an app the scan judged *not a finding for this sign-in* and an account change it judged remediation
  are not in the record's findings at all: they are receipts.
- **Every client ID ever held or found on the flag** must be on the allow-list now; a district service app never
  holds; an app with a receipt in the record (PROVEN-PRIOR or REAUTH-KNOWN, 0.1.38) does not hold, listed or not,
  once the read behind it is a day old; a public one holds unless the timing test passes for this flag
  ([Re-check found and held flags](#re-check-found-and-held-flags-0135)) — *authorized inside the span* or *could not show its
  token predates the sign-in* otherwise. An app the latest scan **found** (it was not listed then) is never timed:
  public now, it holds until a re-check. The timing test must also reach the oldest flag open on the account
  **now** (one reopened since the scan widens the span).
- **Earlier FOUND entries** in the notes still hold unless each reads exactly (rule 4) **and** the fresh record
  saw every client ID it named — held, found, or ever held on the flag (*an app the latest scan never saw*
  otherwise). The old *(N distinct — review the apps)* form and unparsed entries stay a person's — unless
  (0.1.38) the latest complete record **superseded** them: then they no longer hold. *bl-found-legacy* and
  *bl-found-uncovered* now mean an entry no complete scan could re-judge.
- Another open flag on the account with a version-3 record is read from that record the same way for rule 8: a cut
  or unreadable record, a finding rule 4 would refuse, or a public app authorized in its window holds the account.

So *held list cut off* and *a FOUND scan never wrote down which allow-listed apps…* clear once a re-check has
written a complete version-3 record.

**Steps:**

1. **Class the allow-listed apps first** (OAuth grants → *Client-ID allow-list*): make an app IT installed
   for the domain (a Phish Alert add-on, a mail-insert add-on, your own GAM project) a *service* app. A public
   app's in-window authorization or listed row holds a flag; a service app's never does. On the upgrade itself,
   switch off *Settings → OAuth grants → Watch for new OAuth apps* first and back on after classing (README,
   *Upgrading to 0.1.34*, step 0): otherwise the first run records a listed row, and reopens bulk-closed flags,
   on every mailbox a district service app touches before it is classed.
2. **Re-check, then wait out the cool-off.** Press *Re-check all open FOUND/HELD flags* once (0.1.35) and let the
   *Re-check queue* card empty — the re-checks write the version-3 records this close reads; each flag waits until
   24 hours after its sign-in. For 24 hours (or the longer wait *Settings → Sign-in risk* sets) after a key watch
   or network setting changes (or a list change Warden cannot read app by app), the preview and the confirm are
   refused; the greyed-out button says *Available at <time>*. After an app is added or made service, only the
   flags whose scan saw it are held (counted in the preview with the time they are released), and the rest can
   close.
3. **Preview** (*Preview the backlog close (every open flag)…*). It looks at every open flag, whatever the view
   shows, and opens `/risk/bulk/B-XXXX`: *What you accept*; **Will close**, every nominated flag by account
   with its time, score, network, *Google-suspicious: yes/no*, every reason, its latest scan entry and every
   app its scans named against today's lists (*district app (service)*, *on the client-ID allow-list
   (public)*); and **Not nominated — left open for a person**, counted by the first rule each flag failed,
   with *open them*. Since 0.1.36 a reason about an app names it: *held by <name> (<client ID>) on N* (the five
   apps holding the most, then how many more) — for a public app in the window or not proved, an app not on the
   list, an app authorized since the sign-in, a grant or listed row since the sign-in, and a district key. The
   client ID is the identity: an app's name is whatever its developer chose. A preview made before 0.1.36 names
   none.
4. **Read both lists.** Open a few of the nominated flags. If the numbers are not what you expect, do nothing:
   the preview expires after 15 minutes and closes nothing.
5. **Confirm** (ADMIN, the person who made the preview, within 15 minutes, outside a global cool-off): a reason of
   at least 20 characters (at most 500 — kept on the batch, on every flag and in the audit log) and the count
   typed back. Inside one transaction every flag is re-read and every rule checked again, and a flag is closed
   only if its state, owner, owner time, scan attempts, scan time and scan result are exactly as previewed. A
   confirmed compromise is never touched. *Closed X of Y; Z changed since the preview and stay open.*
6. **Work what is left per person** (step 8 above): the
   [per-person review card](#review-one-person-the-per-person-review-card-0134).

**Undo:** *Reopen batch* on the Benign tab (back to Investigating, owned by you — never New). A later found,
grant (including a *listed* authorization of a public app), forward, verification alarm or mass-mail flag on
the account reopens its backlog-closed flags by itself, as for any bulk close. The flags are kept at least 180
days after the close, whatever the Benign retention says. There is no second look: the batch is marked *not
individually reviewed* instead. Nothing changes in Google. The audit log gets `risk_backlog_preview` (counts
by rule) and `risk:BENIGN:bulk-backlog` (the rule version, the settings used, the not-nominated counts, the
reason and every closed flag id).

### The second look

After a scanned-flag close, the server draws a sample of the closed flags — 5%, at least 2 — and does not
show it to the person who closed the batch. Until someone else records a second look, **nobody** can
preview or confirm another scanned-flag close. On the **Benign** tab, *Second look* lists the sample for
anyone who is not the closer: open each flag, read it as if it were not closed (reasons, network,
challenge, scan), reopen any that look wrong, and record what you found (`risk_bulk_spotcheck`). An ADMIN
may record *no second person available* (`risk_bulk_spotcheck_waived`, with a reason) only when nobody but
the closer holds RESPONDER or ADMIN. Acknowledge, the students card, the per-person review card and the person
dismiss need no second look: a person saw each flag they close.

### Undo: Reopen batch, and the automatic reopen

**Reopen batch** (Benign tab → the *Closed in a batch* list; the *Bulk-closed* chip shows only those
flags): every flag of the batch that is still
Benign goes back to **Investigating, owned by you**, with your reason (`risk_bulk_reopen`). Never to New,
so auto-close and the verification email do not pick them up again. A RESPONDER reopens their own
batches; an ADMIN any. The second-look sample is kept, so a reopen cannot redraw it.

A reopened flag **leaves the batch**: its note says which batch closed it, but it no longer counts as
bulk-closed. The same goes for any flag a person moves with its state buttons. So a person's later
one-by-one verdict is never undone by the batch's *Reopen*, the automatic reopen or the mass-mail watch's
30-day rule, and the reopen email never says "not read by a person" about a flag a person decided.

**Automatic reopen.** When any of these is recorded on an account, its batch-closed flags (any batch kind)
closed in the last 90 days go back to **Investigating with no owner**, `[reopened: <why> — closed in
B-XXXX]` is added to their notes, one `risk_bulk_reopen` audit row (operator `system:bulk-reopen`) names the batches and flags, and
the notification recipients are emailed with each batch's code, date and who closed it:

- the auto-scan writes FOUND or could-not-check;
- the OAuth grant watch raises a flag that is not recorded-only, or (0.1.34) records a listed authorization of
  an allow-listed public app;
- the forwarding watch records a new external forward or delegate, or one back after removal;
- a sign-in verification ends DENIED, HIDDEN or ALARM;
- the mass-mail watch raises a flag.

The reopened flags show *nobody (moved by …)* on Needs a human: take them (the email's link opens the
account on the Open tab). For 30 days after a close in any batch, the mass-mail watch also treats that
account as a suspect and reads its sent mail. Its per-run cap (*Most mailboxes to probe per run*) takes
turns: accounts with a new flagged grant or external forward every run, every other suspect longest-unread
first (a bulk-closed account before an open-flag one when both are equally due), so each is read within a
few runs. The run summary says how many suspects there were when not all were read.

### Acknowledge all and the students card (tightened in 0.1.32)

*Acknowledge the N flags shown on this page as benign* (Everyone and Staff views) and *Clear the N student
flags shown* (Students view), RESPONDER or ADMIN, act **only on the flags listed on the page** (at most
200) — the rest of the view is not touched — and each only if it is still in the state the page showed.
They never close a confirmed compromise, a flag someone else owns, or one whose auto-scan is FOUND, held,
could-not-check or retrying, or that ever recorded a found or could-not-check entry (since 0.1.38 a found entry a
complete newer scan superseded no longer counts). Since 0.1.35 a held flag a re-check turned clean can be
acknowledged when its basis is *service* (and each app is still service today) or *none*, and since 0.1.38 when it
is *prior* (each app listed public today, or with a receipt in its scan record); one whose basis no longer holds
against today's lists is left for a person. The card says
beforehand how many will stay open and why, and lists the ones to look at first (Google-suspicious, relay,
hosting, foreign, sensitive Gmail action, mail-capable app, 90+); set those to Investigating first. Each
press is a batch with every flag id (`risk:BENIGN:bulk-ack-view` or `risk:BENIGN:bulk-students`), undone
with *Reopen batch*, kept 180 days and reopened automatically like any other batch.

**Account-level skips (0.1.34).** Both cards also leave open a flag on an account with a **confirmed
compromise** (a sign-in, grant or forwarding item marked Confirmed, ever — *are on an account with a
confirmed compromise*), and one with **later activity** on its account: a later sign-in Google called
suspicious (a flag in any state, or a sign-in event more than a minute after it), or a later open flag that
is Google-suspicious, passed a relayable MFA challenge, involved a sensitive Gmail action or an app grant,
or whose auto-scan found something, was held or could not check — or is clean on a basis that no longer holds
(*have later activity on the account*; from 0.1.35 to 0.1.37 any *basis prior* counted too). An
earlier flag on such an account is not "just noise": decide it with the later one, on the
[review card](#review-one-person-the-per-person-review-card-0134). If the account's other records cannot be
read, its flags stay open too (*are on an account whose other records could not be read*). The Acknowledge
card also says how many of the rows shown carry a **relayable-MFA or Google-suspicious** reason and how many
of those the click would close — the sign-ins an attacker-in-the-middle phish produces, which no account scan
can clear: open each, or set it to Investigating first. The audit row records how many such rows were closed
(`strongClosed`).

**Not on a region view.** Neither card is offered while a region chip is on, and a post from one is
refused (`Nothing was closed … region-filtered view`): a page listing one region's flags would let the
region choose what is closed, and a location is never a reason a flag is safe. Show all regions first, or
use the evidence-gated close, where a region only narrows.

### Review one person (the per-person review card, 0.1.34)

Most of what the scanned-flag close and the backlog close leave stops on the sign-in itself — relayable MFA,
Google-suspicious, collapsed, VPN — and only a person can clear those. The review card turns one click per
flag into one informed decision per person, with an undo. It never decides anything itself.

**Where.** Sign-in risk, **New**, **Investigating** or **Open** tab, *Group by account*: under each account's
flags, *Review this person*. *Every sign-in risk flag on this account →* on Needs a human (*By person*) opens
exactly this view for one account. The card is offered only when the page shows **every** open flag on the
account; otherwise it says how many it shows and links to the account's own view (Open tab, grouped).

**What it shows.** The flags' own rows above it keep their reasons, auto-scan line, app lines and *Scanned …*.
The card adds:

- **Scan age**, first: how old the newest and oldest auto-scan of those flags are, in days, and how many have
  no dated scan;
- how many carry a **relayable-MFA or Google-suspicious** reason — no account scan shows whether such a
  session read mail;
- **later activity** on the account after the newest of them (a later Google-suspicious sign-in, or a later
  open flag with a strong reason or a scan finding);
- every flag whose scan cannot stand in for your own check, and why.

**How to decide:**

1. Read every flag above the card: reasons, network, challenge, auto-scan line, app lines.
2. Ask the person, or read a fresh account check (*Investigate*) — always for relay-MFA and Google-suspicious
   sign-ins. Routine: they recognise the times and places, the apps are theirs, and nothing changed on the
   account that they did not do. Real: anything they do not recognise — run §2 instead.
3. Write what you checked in the note (required, at most 500 characters; kept on every flag, the batch and
   the audit log) and press *I reviewed this account — close these N as Benign*.

**"I checked this account myself."** A flag that was never scanned, could not check, has a scan with no date,
from before version 2, run before the sign-in, or **older than 30 days** (a code constant) says nothing about
the account as it is now. Closing it needs that tick: your explicit statement that you read the account
yourself — forwarding, filters, delegates, apps and recent account changes (*Investigate* runs exactly that
check — read it, then tick; the tick is still required afterwards, because *Investigate* does not refresh the
flag's own auto-scan). It is recorded on every flag (`— checked the account myself`), on the batch and in the audit row.

**Refused** — nothing closes, and the card says so before you press it:

- any open flag on the account is being re-scanned (its auto-scan is *retrying*): wait for the scan;
- the account has a confirmed compromise (a sign-in, grant or forwarding item marked Confirmed): decide its
  flags one at a time;
- another person owns one of its flags: they decide it, or release it on Needs a human first (a `system:`
  job is not a person; your own flags are fine);
- a region filter is on;
- the account's open flags are not exactly the ones the page showed, each with the state, scan result and
  scan time it showed (a new flag, a scan that finished, someone else's verdict): reload and look again.

**The write.** One batch (kind `risk-person`, *Person review* in the Benign tab's batch list) with every flag
id and what each showed. Inside one transaction Warden re-reads every open flag on the account, checks every
refusal again, and closes each flag only if its state, owner, scan result, scan time and scan attempts are
exactly as read — **all of them or none**. Never a confirmed compromise. Each flag gets `[person review
B-XXXX by you] <note>`; the audit log gets `risk:BENIGN:bulk-person` (the account, the note, the tick, which
flags needed it, each scan, every closed id). There is no second look: a person read the account. Nothing
changes in Google.

**Undo:** *Reopen batch* on the Benign tab (back to Investigating, owned by you — never New). The flags are
kept at least 180 days after the close, and a later found, grant (including a *listed* authorization of a
public app), forward, verification alarm or mass-mail flag on the account reopens them by itself.

### Close selected flags as benign (person dismiss, 0.1.38)

The evidence-gated closes above refuse anything with a finding, and the review card closes one account at a
time. When you have **read** many flags across accounts and judged them benign — old clean ones, ones held or
found only for an app you know, the noise a backlog leaves — the person dismiss closes them in one recorded,
emailed, undoable step. It is your judgement, not Warden's: the confirm view shows you exactly what you are
overriding.

**When to use it:** after you (or the scans) have read the flags — reasons, network, auto-scan line, app lines —
and nothing on them is a takeover. **Not** for a flag you have not read, a Google-suspicious or relayed-MFA
sign-in you have not asked the person about, or anything the [triage steps](#3-a-risky-sign-in-sign-in-risk-queue)
send to §2.

**Where:** Sign-in risk, **New**, **Investigating** or **Open** tab, ADMIN only, no region filter, not the one-flag
view. Each open flag has a checkbox; the card *Close selected as benign* has *Select all on this page*,
*Select old and clean* and *Clear*, and a live count that warns above 250.

- *Select old and clean* only ticks boxes. It ticks a flag whose sign-in is at least **14 days** old, with no
  earlier auto-scan entry still standing (none, or every one superseded by a complete newer scan), and whose scan
  is clean (any basis), held, or found only for apps on the client-ID allow-list today. Untick what you have
  not read.

**Steps:**

1. Tick the flags (at most **250** per action — more is refused, never trimmed; narrow the page or do it in
   parts) and press *Review*. This writes an unconfirmed batch (kind `risk-person-dismiss`) that lasts 15
   minutes and closes nothing.
2. **Read the confirm view** (`/risk?dismiss=B-XXXX`): the count, the people, every selected flag that **still
   carries something** — FOUND, held, could not check, retrying, never scanned, an earlier entry still standing,
   a clean basis that no longer holds, a Google-suspicious or relayable-MFA sign-in — and every **refused** flag
   with why. When anything carries something you must tick *I read the flags listed*.
3. Write a note of **10 to 500 characters** (a longer one is refused, not cut) saying what you checked, and
   confirm. Only the person who previewed can confirm.

**Refused, even for an ADMIN** — decide these one by one:

- an account with a confirmed compromise **ever** (a sign-in, grant or forwarding item marked Confirmed now, or a
  sign-in flag the audit log shows a person ever marked Confirmed — moving that flag to Benign first does not open the
  account to a person dismiss);
- a key-watch alarm on the account, in any state — except one a person closed Benign whose address is now on the
  district network (if the district network cannot be read, it refuses);
- a sign-in verification on the account that was DENIED, HIDDEN or failed (ERROR), or that Warden closed with the
  verdict ALARM (the closing account scan found takeover evidence) or REVIEW (it could not clear the account) — what
  the backlog and scanned-flag closes hold on too;
- a flag another person owns (a `system:` job is not a person; your own are fine).

**The write.** One Serializable transaction first claims the batch (a second confirm does nothing), re-reads every
flag, checks every refusal again, and closes each flag only if its state, owner, scan result, scan time and scan
attempts are exactly as previewed. A flag that changed is skipped and counted, never overwritten; the others still
close. A confirmed compromise is never touched. Nothing changes in Google.

**Not held by the allow-list cool-off** — a person's explicit judgement is not a list loosening. It is recorded
instead: the batch keeps the actor, the note and every flag id; each flag gets a `risk:BENIGN:person-batch` audit
row, plus one `risk_person_dismiss` summary row; and the notification recipients are emailed the count, who, the
note, the accounts and a link to the batch, followed by a `risk_person_dismiss_notice` audit row saying whether the
email went. A failed email never undoes the close, and the done banner says what happened. There is no second look:
a person read the flags.

**Undo:** *Reopen batch* on the Benign tab (back to Investigating, owned by you — never New), or any one flag with
its own buttons. A later found, grant, forward, verification alarm or mass-mail flag on the account reopens its
flags by itself, as for any batch, and they are kept at least 180 days after the close (see
[retention](#how-long-closed-flags-are-kept-retention)).

### Investigate all, and releasing what it made yours

*Investigate all N accounts in this view* queues one read-only account check per account (riskiest 50)
and moves the view's New flags to Investigating. Since 0.1.32 it does **not** make you their owner: they
show as *nobody (moved by system:bulk-investigate)* until someone takes one (`account_check_bulk` records
the click). Before 0.1.32 it made whoever pressed it the owner of every flag it moved, so hundreds of
never-scanned flags looked handled. If you hold such flags, Sign-in risk shows **Release N flags you hold
only because of Investigate all**: it gives back exactly the flags still Investigating, still yours and
unchanged since that click (`risk_release_bulk_owned`) — never flags you took back with *Reopen batch*,
which carry the same stamp but say so in their note. Nothing is closed. A released flag waits 24 hours
before a bulk close may take it, like any other owner change. Take the ones you are really working.

### How long closed flags are kept (retention)

*Settings → Data retention → Delete reviewed-benign sign-in flags older than (days)* (0 keeps everything)
now counts from **the later of the sign-in and the close**: a flag that waited weeks and was closed today
is kept the full period from today. A flag closed in any batch is kept at least **180 days after it was
closed**, whatever the period, so a batch can still be reopened and audited; batch records and audit rows
are never pruned. Shortening a retention period, changing the flag threshold or the auto-close limit, any
bulk-close setting or the home regions is written to the audit log with its old and new value and emailed
to the notification recipients — "close in bulk, then shorten retention" cannot go unseen.

---

## After any incident

- The **audit log** (`/audit`) has every scope, sweep, account action, settings change, and
  sign-in, with who and when. Warden only ever adds rows; whether the database also stops the app's
  account from changing them is **Host posture → Audit log protection**. Copy rows out for a case file.
- Swept mail stays in **Trash** (recoverable) for 30 days; that is your evidence window.
- If you changed settings or added responders during the incident, review them afterwards.

## Warden went quiet (watchdog and outside heartbeat)

Warden's scheduled jobs run in their own process — `warden-loginscan.timer` starts `scripts/tick.ts`
every two minutes (on Docker, the `scheduler` service). If that process stops, hangs on one GAM call
(systemd kills a pass after two hours), skips a job, or a job fails every run, every page keeps its
last calm state: an empty queue then means "not checked", not "nothing happened". Three things say so:

- **The watchdog** — inside the console process, once a minute (and a few seconds after the console
  starts). *Settings → Health → Email when Warden goes quiet*, **on by default**, switches its
  **email**: it emails the notification recipients **once when a problem starts and once when it
  clears**, never every minute. An email that does not go is retried the next minute and is never
  recorded as sent. With the email off, the watchdog still checks: the banner, the card and the
  webhook (if set) still report, and the outside heartbeat still hears about a console that stopped.
- **The banner** on every page (RESPONDER and ADMIN) and the **Scheduler health** card at the top of
  **Jobs** (`/jobs#health`, every role) show the same problems, from the same check.
- **The outside heartbeat** — *Settings → Health → Outside heartbeat URL*, **off until you set it**.
  The scheduler fetches it after each job it runs (at most once a minute) and at the end of every
  pass, and the service holding it alerts you when the pings stop — or when they say `/fail` (below).
  It is the one signal that still works when Google mail is blocked, the relay refuses Warden, or the
  host is down — every watchdog email goes through the Google tenant Warden protects.

### What each watchdog email means

| The email says | What it means | What to do |
|---|---|---|
| **The scheduler has stopped** (critical) | No pass has started for longer than *The scheduler is stale after* (default 15 minutes), though the timer fires every two. Nothing is scanned, ingested or emailed. | VM: `systemctl status warden-loginscan.timer warden-loginscan.service`, `systemctl list-timers warden-loginscan.timer`, `journalctl -u warden-loginscan -n 100`. A timer that is inactive: `sudo systemctl enable --now warden-loginscan.timer`. A pass that fails at once names why in the journal (database down, `.env` unreadable). Docker: `docker compose ps scheduler`, `docker compose logs --tail 100 scheduler`, then `docker compose up -d scheduler`. |
| **A scheduler pass has not finished** (critical) | A pass has run longer than *Assume a run is stuck after* (Settings → Schedule, default 90 minutes). Jobs run one after another, so nothing else runs meanwhile. | **Jobs → Scheduler health** shows which job is RUNNING; `journalctl -u warden-loginscan -f` shows what it is doing. A GAM call waiting on Google is the usual cause. systemd kills the pass at two hours; to end it now, `sudo systemctl stop warden-loginscan.service` — the timer starts a fresh pass within two minutes, and that pass breaks the dead job's lock once it is older than the stuck limit. |
| **&lt;Job&gt; is stuck** (critical) | That job has held its lock longer than the stuck limit: it is hung, or the pass running it was killed and left the lock. | If a pass is still running, as above. If none is (`systemctl status warden-loginscan.service` is inactive), the next pass breaks the lock; nothing else to do unless it comes back. Then run the job by hand to see where it hangs: `sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/tick.ts --only <key>"` (the key is beside the job's name on the card). |
| **&lt;Job&gt; is overdue** | The scheduler is running, but this job has not run for more than twice its interval (never sooner than its interval plus the stale limit), after allowing for how long the scheduler's passes are taking. Its page is not current. A job switched off, or set to 0, is never overdue. | Read its row on the Scheduler health card, then run it by hand with `--only <key>` as above and read the error. |
| **&lt;Job&gt; keeps failing** | Its last runs all failed — at least *Email when a job fails this many runs in a row* (default 3). The email quotes the last error. One failure alone shows only the red failed-scan banner. It stays FAILING after a run succeeds until it has gone *A failing job is clear again after* (default 60 minutes) without a failure, so a job that fails on and off (a flaky Google API) is **one** email, not a "keeps failing" / "cleared" pair per streak; the card then says it *keeps failing on and off*. | The error usually names the cause; see [When something will not run](#when-something-will-not-run). An expired GAM authorisation, a revoked scope or a full disk fails every GAM job at once: test GAM from `/setup` → Google Workspace → *Save & test GAM*. |
| **cleared — …** | That problem is over. The email says why: the scheduler ran again, the job ran (successfully, or it failed once more but no longer meets the condition), or the job was switched off. A failing job clears once it has gone the clear-again time without a failure. | Look at the pages the job feeds: whatever arrived meanwhile is processed on its next run. |

Several problems that start in the same minute (an expired GAM authorisation fails ten jobs at once)
arrive as one email listing them all, and clear the same way. When the scheduler itself is stopped or
hung, jobs are not separately reported overdue — that is one problem, not twenty.

If the watchdog itself cannot send (the relay refusing it, nobody to send to), its line on the
Scheduler health card says FAILED with the reason, and it retries every minute. That is exactly the
case the outside heartbeat covers. If its line says **NOT RUNNING** (no check for 5 minutes), its
timer in the console has stopped — a pass is hung (it is restarted after 10 minutes) or the console
has only just started; nothing is being emailed or posted. If it stays, restart the console
(`sudo systemctl restart warden-web`; Docker: `docker compose restart warden`). The outside heartbeat
says `/fail` meanwhile.

### Set up the outside heartbeat (once, about five minutes)

1. On [healthchecks.io](https://healthchecks.io) — or a self-hosted Healthchecks — create a check.
   **Period:** 2 minutes (the scheduler's timer). **Grace:** the figure **Jobs → Scheduler health →
   Longest in the last 24 h** suggests — above the longest gap between two pings, which is your longest
   single job (the scheduler pings between jobs, so only one long job is silence): about **25 minutes**
   if your report ingest takes 20 — and under *Assume a run is stuck after* (default 90). Until the card
   has a day of figures, start at 30 and lower it later. Too short and a normal long job pages you;
   too long and a stopped scheduler is noticed that much later.
   Give it a notification channel that does **not** go through your Google Workspace: a personal or
   other-provider email, SMS, a phone call, a chat app.
2. Copy the check's ping URL, which looks like `https://hc-ping.com/<uuid>`.
3. In Warden, **Settings → Health → Outside heartbeat URL** (ADMIN): paste it and save. It must be
   `https://`, with no user name or password in it. It is encrypted at rest and shown back only as its
   host (`https://hc-ping.com/••••••••`); the URL itself is the secret — anyone holding it can mark the
   check healthy.
4. Within two minutes **Jobs → Scheduler health → Outside heartbeat** says *last ping … all-OK ping:
   HTTP 200*, and the check turns green.

**When it says `/fail`.** Warden fetches `<url>/fail` — the healthchecks.io convention, which marks
the check failed at once — on **every** ping while any of these holds, and the reason is on the card
and in the scheduler's log (*heartbeat: failure signal (/fail): HTTP 200 — …*):

| The reason says | What it means | What to do |
|---|---|---|
| *&lt;Job&gt; keeps failing* / *is stuck* | The same rule as the watchdog's emails above (a failing job stays failing until the clear-again time passes without a failure). | As in the table above. |
| *the console's watchdog has not checked for N min* (or *has never recorded a check*) | `warden-web` is down, or its background timer stopped. The job worker runs in the same process, so queued sweeps, verifies and account checks are not running either. Nobody is emailed about anything meanwhile. | `systemctl status warden-web`, `journalctl -u warden-web -n 100`; `sudo systemctl restart warden-web` (Docker: `docker compose ps warden`, `docker compose logs --tail 100 warden`, `docker compose up -d warden`). Right after a deploy one such ping can come before the console's first check (a few seconds after it starts). |
| *a queued &lt;KIND&gt; job has waited N min with no job running* | A console job has waited longer than *Assume a run is stuck after* and nothing is running: the worker is not taking jobs (an account check queued after an automatic suspension would wait forever). | Restart the console as above; then open **Jobs** and check the queued job runs. |
| *the scheduler pass crashed* / *could not read its own state* | The pass threw (usually the database). | `journalctl -u warden-loginscan -n 100`. |

It is **never** `/fail` for one failed run of a job (that is the red banner's business): before this,
a job failing every run but not due on every pass made the check go DOWN and UP all night. Any other
URL monitor that alerts when its pings stop (a "push", "heartbeat" or "cron" monitor) works with the
plain URL; one that does not know `/fail` sees it as a bad or missed ping. The ping is a plain GET with
a 10-second limit and follows **no redirect** (a 3xx is a failed ping — paste the final URL); a ping
that fails never fails or delays the pass: the card shows the HTTP status, or why it could not
connect, and the log says *the outside ping did not go*. A hand run with `tick.ts --only <key>`
neither writes the heartbeat nor pings, by design.

**Optional webhook.** *Settings → Health → Webhook for critical watchdog alerts* receives a JSON POST
when the scheduler stops or hangs or a job is stuck, once when it starts and once when it clears:
`{"text", "product", "state", "condition", "job", "jobLabel", "since", "at"}` — no mailbox, address or
job output. It is posted **whether or not the watchdog's email is on** — turn the email off if the
webhook is where you want these. The `text` field makes it readable in a Slack or Microsoft Teams
incoming webhook. Any 2xx answer is delivered; a redirect is not followed. A post that fails is retried
every minute. The console posts it, so it cannot report the console itself being down — the outside
heartbeat does.

### Known limitations

- **No fast lane yet.** Jobs run one after another in a single pass, so a 20-minute report ingest
  delays a 2-minute job such as sign-in verify by 20 minutes. The watchdog allows for the scheduler's
  own pass time before it calls a job overdue — such a job shows **LATE** on the card and is not
  emailed — and a pass that runs past the stuck limit is reported as hung. Giving the fast jobs their
  own lane is planned. The outside ping goes between jobs, so only one long job is silence to it.
- The watchdog and the webhook run in the console process (`warden-web`). If the console is down
  nobody is **emailed or posted to** about anything; what still reaches you is the outside heartbeat,
  which the scheduler sends with `/fail` once the console's watchdog has not checked for 5 minutes —
  so set it up. If **both** the console and the scheduler (or the whole host) are down, the outside
  heartbeat's pings stop, which is what it alerts on.
- A job's failure streak counts from this version's upgrade (a job whose last run had failed starts
  at one).

## Work the needs-a-human queue (and the daily digest)

**Needs a human** (`/queue`, first in the navigation, every role) is one list of everything a
detector has handed to a person and nobody has closed. It replaces walking every page's count. The
kinds, and what closes each one (it is always decided on its own page — the row links there):

| Kind | On the queue while | Closed by |
|---|---|---|
| Sign-in verification (RESPONDER/ADMIN) | the person said NO, the email was hidden, the closing scan found persistence (ALARM), nobody could confirm it (REVIEW), or the email could not be sent (ERROR) | **Mark handled** on `/verify`, with a note |
| Admin activity | a critical, high or unknown event is not reviewed | **Reviewed** on `/admin-activity` |
| Sign-in risk | a flag is NEW, or INVESTIGATING (including one the auto-scan held or could not check) | a verdict on `/risk` |
| Forwarding | an active external item is NEW, or one Warden removed is back (the title names the destination class: personal, partner, other or another district domain — §9) | a verdict, or **Remove**, on `/forwarding` |
| OAuth grants | a grant flag is NEW — mail, admin, or a class added under *Flag these classes* (never a *Recorded only* grant; a name-only allow-list match is on it) | a verdict on `/grants` (or allow-list the app) |
| Admin log not read | a stretch of the Admin console log was skipped after an outage | an ADMIN acknowledges it on `/admin-activity` after reading it |
| Incomplete sweeps & jobs | a sweep, verify, scope, account check or exposure measurement ended INCOMPLETE or ERROR, or a verify found copies still present | re-run it, then **Mark handled** on the job page |
| Data exports | an export the watch recorded is not reviewed | **Reviewed** on `/exports` |
| Admin rights | an open admin-rights finding is not reviewed | **Reviewed** on `/admins` |
| Dependency checks | the newest check on an account has manual checks not recorded | record them (or **Mark handled**) on the job page |
| Indicator hunt | an indicator matched mail, reports or sign-ins and nobody marked it | **Reviewed** on the queue itself (hits are grouped by indicator) |

**Not on the queue: Host posture.** Its checks describe how the host is set up, not an incident; they
run only when an ADMIN opens `/posture` (as the `warden` user inside the console), and nothing from
them reaches the queue, the digest or an email. Open it after every upgrade and at least monthly — the
certificate warning starts 14 days before expiry for that reason.

**By person, the Where column and the region chips (0.1.32).**

- **By person** is the default view. Each account's open items are one group, ordered by its most
  urgent item (overdue first, then oldest). The summary line gives the count and kinds ("3 sign-in risk ·
  1 OAuth grant"), the highest score, how many Google called suspicious, the regions (home tagged), how
  many have no location, the oldest age, how many are overdue and who holds them. A group of three items
  or fewer opens by itself. *Every sign-in risk flag on this account →* opens `/risk` for that account on
  the **Open** tab (New and Investigating), so flags already being investigated are there too — grouped by
  account since 0.1.34, with the account's [review card](#review-one-person-the-per-person-review-card-0134).
  Jobs, admin-log stretches and an indicator hit in more than one mailbox are under *Not tied to a
  person*. **One list** (`?view=list`) is the flat table. Take, Release and Reviewed act on one item and
  bring you back to the view you were on.
- **Where (IP location)** sits between Who and Owner: the region, ASN and network owner of a sign-in
  risk flag or verification (a verification's network moved here from the Who column). How to read it
  is [Where a sign-in came from](#where-a-sign-in-came-from-ip-location-and-home-regions).
- **Region chips** narrow the sign-in risk flags and verifications to one region, *home*, *away* or *no
  location*. Everything else still open is listed under **Not located — still open**, with its full count
  and a link, so a filtered queue never looks finished (with *no location* chosen, those flags are the
  list and are not counted again there). A region chip pressed while a kind with no location is chosen
  goes back to all kinds. Past 300 flags, *N more not shown* links to Sign-in risk on the Open tab, oldest
  first, starting at the first flag the queue did not show. If the counts cannot be read, a red notice
  says so and the filter is off.

**Every morning (or when the digest arrives):**

1. Open **Needs a human**. Overdue items are first, then oldest first (in *By person*, the groups are in
   that order). The age runs from when the
   item first needed a person (a flag's creation, a forward's first sighting — or, for one back after
   removal, Warden's removal — a verification's close).
2. **Take it** on what you are working on, so the team sees whose it is. *Mine* filters to yours.
   *Release* gives one back. An ADMIN can take one over from a colleague (only the owner the page
   showed: if it changed meanwhile, nothing happens and the page says so). An owner starting
   `system:` (`system:flagscan`, `system:verify`, `system:bulk-investigate`) means a job or a bulk
   click moved it — the auto-scan found persistence, a verification raised an alarm, or someone pressed
   *Investigate all* — and **nobody is working it**; it shows as *nobody (moved by …)* and still counts
   in the Sign-in risk badge.
3. Decide it on its own page. Taking an item changes nothing in Google and does not close it.
4. A red box *Could not read <kind>* means that part of the list is missing, not empty. It usually
   clears on reload; if it does not, the console log (`journalctl -u warden-web`) has the database error.
   *Nothing was changed — the database write FAILED* after Take it, Release or Reviewed means exactly
   that: the item is as it was; try again.
5. An item that **comes back** — a forward re-added after it was removed, an admin-rights finding that
   cleared and returned — starts again with **no owner**: whoever took the last one is not assumed to
   be working this one. Take it again if it is yours.
6. Indicator hits are grouped from the oldest 3,000 unreviewed hits. When there are more, the page
   says so in amber: an indicator whose hits are all newer is not listed until the older ones are
   marked *Reviewed*.

**Time limits and colours.** *Settings → Open work* (ADMIN) sets how long each kind may wait — defaults:
verification and critical admin activity 4 hours; sign-in risk, forwarding, OAuth grants, other admin
activity, unread admin-log stretches and incomplete jobs 24 hours; forwards to a partner agency, data
exports, admin-rights findings, dependency checks and indicator hits 72 hours. Past its limit an item is overdue and its page's badge
in the navigation turns **amber**; past twice the limit, **red**. The number on a badge is still the
count of open items. The Needs a human badge takes the worst colour, and is red with `!` when a kind
could not be read.

**The daily digest** (*Settings → Open work → Email a daily digest of overdue items*, **off by
default**). Once a day, at the first scheduler run at or after *Send the digest at* (default 07:00,
console time zone), the notification recipients get one email listing every overdue item by kind,
with its age, its owner and a link. Nothing overdue means no email that day. The scheduler job is
`openwork` (*Settings → Schedule → Check whether the needs-a-human digest is due every*, default 30
minutes). A digest that does not go is **not** recorded as sent: the job fails (the red banner, and
the watchdog after three runs) and the next run sends it. If a kind could not be read and nothing
else is overdue, the job fails rather than stay silent; if other items are overdue, the digest is
sent and names the kind it could not check.

**Upgrading to 0.1.30.** Kinds that had no way to be closed before (incomplete jobs, survivors,
dependency checks, REVIEW and unsent verifications, indicator hits) that ended more than 7 days before
the upgrade were marked handled by `upgrade:0.1.30`, so the queue starts with recent work; they are
unchanged on their own pages. A DENIED or HIDDEN verification was never marked: those were already on
the red banner. Forwards, grants, exports and admin findings appear as they were — the same items the
navigation already counted. **Risk flags are the exception:** the queue holds every INVESTIGATING
flag too (the Risk count used to be NEW only), aged from when the flag was raised, and they are not
covered by the 7-day backfill. A district with old INVESTIGATING flags (from bulk *Investigate*
clicks) sees them on the queue, red, with the Risk and Needs a human badges red and every one in the
first daily digest. Clear them on `/risk` with a verdict (filter by *Investigating*); take the ones
someone is really working, so they show an owner.

### Team emails that did not go

From 0.1.30 every detector's team email follows one rule: an item is marked emailed **only after the
mail relay accepted the email**. A send that failed (an SMTP error, or nobody to send to) leaves it
unmarked, the job shows as a **failed scan** (`… was FAILED (…). It is retried every run until it
goes`), and the next run sends it again — together with anything new. Where the mark lives: on the
item for OAuth grant flags (`notifiedAt`), indicator hits (`notified`), admin-rights findings and admin
activity events; for the others a list of pending ids in a settings row (`reports_notice_pending`,
`loginscan_notice_pending`, `flagscan_notice_pending`, `exfil_notice_pending`,
`forwardwatch_notice_pending`, `falcon_notice_pending`, `quarantine_notice_pending`,
`exportwatch_notice_pending`, `verify_notice_pending`, `alerts_always_pending`). Every carried item
is re-read before it is mailed, and one closed meanwhile is dropped from the retry (a verification
someone marked handled, a flag given a verdict). A run that stores items and then fails before its
email (a database error) still queues them for the next run's.

**Switching email off.** For the pending-list detectors, turning the detector's email (or all email)
off **clears** its pending list instead of mailing a backlog later. The column-marked items are
different: the mark means "emailed", so nothing is marked while email is off, and items **still open**
when it comes back on are in the next email — OAuth grant flags still NEW, and indicator hits nobody
marked *Reviewed* on the Needs a human page (hits already reviewed are never mailed). Expect one
larger email then.

**A long relay outage.** Each pending list holds at most 200 ids. Past that, the oldest are kept and
the newest are left out — never silently: the job's failed-scan detail says *N more could NOT be
queued for a retry … and will not be emailed*, the console log says so, and the first email that goes
afterwards ends with how many were left out and where they are. They are all still on their own pages
(and on Needs a human).

A staff sign-in verification email that could not be sent is retried with the same code while its
check window is open, then stays ERROR on `/verify` and the queue for a phone call. Sweep and verify
**jobs** say on the job page when their team email did not go (they are not retried; a verify that is
not clean stays on the queue anyway).

To find what is stuck: the failed-scan banner names the job and the email; **Jobs → Scheduler
health** shows the job's last error; then check *Settings → Notifications* (the relay host, the
"Send as" address, who is notified) and run `/setup` → Notifications → *Save & send a test email*.

### Warden's own email held in quarantine

**What it looks like:** the Quarantine page (or the Admin console's quarantine) lists Warden's own
emails — "Warden: N held in quarantine", a sign-in verification, an alarm — held by one of your
content-compliance rules, addressed to the ADMINs or the notification list. The relay accepted them, so
Warden counts them as sent and shows no failure; they simply never arrive.

**Why:** Warden's mail goes out through your relay like anyone's, so a rule that scans **internal** mail
(not only mail from outside) sees it. A Warden email that names what a phish said can trip the rule that
caught the phish. Before 0.1.49 this looped: the quarantine digest quoted the held message's subject and
the words the rule matched, the rule held the digest, the next quarantine read found that hold and
emailed about it with the same words, and so on every read. From 0.1.49 the digest names only each rule
and how many it held, so it cannot repeat the loop. Other Warden emails (a phish report digest, a sweep
result) can still quote a lure's subject; one of those held is a one-off, not a loop.

**What to do:**
1. In the Admin console (Apps → Google Workspace → Gmail → Compliance), open the rule named in the hold.
   If it is aimed at outside mail, limit it to inbound mail from outside senders, the way an impersonation
   rule is, or add Warden's *Send as* address (Settings → Notifications) to the rule's bypass list.
2. Deny the held Warden emails in the Admin console quarantine (they are copies of alerts Warden can show
   you on its own pages), then mark them reviewed on Warden's Quarantine page.
3. Release any real message the same rule held while you are there.
4. Do not name a rule after the words it matches: the digest names each rule, so a rule called
   "DEAR BENEFICIARY" would still hold it.

## Host posture and the deploy key

**Host posture** (`/posture`, ADMIN, in the navigation) checks how this host is set up — not an
incident, the ground the incident response stands on. It runs each time the page opens, as the
`warden` user inside the console, and is **read-only**: it stats files, reads only small root-owned
files that are not secret (the nginx site, `/etc/warden/install.conf`, the certificate, the deploy
script), asks the database one question, and changes nothing. The `.env` and GAM's credential files
are stat-ed, never opened, and no secret value, file content or environment value is ever shown. Since 0.1.36
it also shows what the key watch last recorded about Warden's own GAM key (*Warden's own GAM key*, below) — read
from the database only: the page never opens a key file; the key watch reads the key file's two ids in the
scheduler (§10). Since 0.1.37 it also shows the GAM run ledger and its reconcile (*GAM run ledger*, below; §11),
from the database again.

Each check reads **OK**, **WARN**, **CRITICAL** or **COULD NOT CHECK**. Could-not-check (grey) is not
a pass: a file it cannot read, a query that fails, a check still running after 5 seconds, or
something outside this container (on Docker, the proxy and its certificate). The pill beside the
heading is the worst of them. The fix under each check is the command for this install (VM or
Docker), from the same table as every other host command (`src/lib/runtime.ts`). Run root steps from
a tree root got independently of the deploy agent — your own checkout — never from `/opt/warden` or
a copy of it, which the `warden` user (and so a deploy agent) can write.

The page is **not** on Needs a human and sends no email: nothing tells you a certificate is about to
expire or a key became readable unless someone opens it. Open it after every upgrade and at least
monthly.

### What each check means

| Check | What it looks at | Routine vs real | What to do |
|---|---|---|---|
| **Console transport** | How this request arrived (the proxy's `X-Forwarded-Proto`) and *Settings → General → Console URL*. | **CRITICAL** on plain HTTP: passwords, session cookies and every page cross the network readable, and the session cookie cannot be `Secure`. That is real on any network you do not fully trust — a district LAN included. WARN when the page came over HTTPS but Console URL is `http://` (emails link to plain HTTP). **COULD NOT CHECK** when the proxy sent no `X-Forwarded-Proto`, whatever Console URL says (it is only what was typed): the app listens on 127.0.0.1, so a missing header means a proxy that is not the installer's, and the session cookie cannot be marked `Secure` without it. | VM: first `test -f /etc/warden/install.conf`. With it, as root from your checkout: `sudo ./deploy/setup-tls.sh selfsigned` (or `custom fullchain.pem privkey.pem` for your CA's certificate), then set Console URL to the `https://` address. **Without it** (nginx set up by hand or by an older installer) `setup-tls.sh` refuses — it would replace your site with the installer defaults, port 8443 and every private network — so re-run `deploy/install.sh` from your checkout (it asks for the port and networks), or add TLS to your own site by hand. No header: add `proxy_set_header X-Forwarded-Proto $scheme;` to the site's `location /` block and reload nginx. People's bookmarks change scheme; a self-signed certificate warns once per browser. Docker: `WARDEN_SITES` / `WARDEN_TLS` in the compose `.env`. |
| **Who can reach the console** | `allow` / `deny` rules in `/etc/nginx/sites-available/warden`, the site the installer writes. | WARN on `allow all`, a range covering the whole internet, an IPv4 prefix wider than /8 or IPv6 wider than /32, a public (non-private) range, or allows without a closing `deny all`. A public range is real when it is your own egress range: traffic from it means the host was exposed (the template says to keep it out). Docker: could not check (the list is `WARDEN_ALLOW_CIDRS` on the Docker host). | Re-run the installer from your checkout and narrow *Networks allowed to reach the console*. The firewall (`deploy/ufw-warden.sh`) uses the same answers. |
| **TLS certificate expiry** | The certificate nginx's `ssl_certificate` names (or `TLS_CERT` in `install.conf` when the site cannot be read). | WARN under 14 days, CRITICAL once expired: browsers then warn on every visit and people learn to click through warnings. The installer's self-signed certificate lasts 10 years, so a warning usually means a CA certificate. COULD NOT CHECK on plain HTTP (no certificate). | `sudo ./deploy/setup-tls.sh custom <renewed fullchain> <key>` (or `selfsigned` to re-issue), from your checkout. After any renewal every admin trusts the new certificate again: [Trust the console's certificate](#trust-the-consoles-certificate-browser-warnings). |
| **Credential file permissions** | The modes of `/opt/warden/.env` and of `oauth2service.json`, `oauth2.txt`, `client_secrets.json` and their folder in GAM's config directory (`/var/lib/warden/.gam`, or where `GAMCFGDIR` / the home directory says). Stat only. | The installers set the files to 0600 and GAM's folder to 0700. A group bit is a WARN: `deploy/agent-access.sh` puts the agent in the `warden` group, so a group-readable key is readable by the agent's key directly. Any bit for others is CRITICAL: every local account can read it. | The commands shown (the GAM files are changed with `sudo find … -exec chmod 0600`, not a `*.json` glob: your own shell cannot list the 0700 folder, so a glob would reach `chmod` unexpanded and leave the key as it was). Then ask who could have read it meanwhile; a GAM key that was world-readable should be rotated (a new service-account key in the Cloud console, re-run `gam-setup.sh`). |
| **Audit log protection** | `has_table_privilege(current_user, "WardenAudit", UPDATE / DELETE / TRUNCATE)` and whether the app's role is a superuser. | **WARN on a standard install** — routine: the app's role owns the tables it migrates. Real in the sense that anything running as `warden` (the deploy agent included) could rewrite who did what; Warden itself only ever inserts audit rows. | Optional and reversible: give the table to `postgres` and leave the app `SELECT, INSERT` (the command shown). **Before an upgrade whose release notes say a migration changes `WardenAudit`, hand it back first** (`ALTER TABLE "WardenAudit" OWNER TO warden;`), or the migration fails. A superuser role (Docker's database image makes its user one) cannot be limited by GRANT/REVOKE: on a VM `ALTER ROLE warden NOSUPERUSER` first; on Docker it needs a separate, non-superuser role for the app (create it, grant it the tables, change `DATABASE_URL`) — not automated. |
| **Secrets encrypted at rest** | The settings row as stored: every secret setting (GAM path, SMTP password, tokens, webhook and ping URLs, …) that is set but not in `enc:v1` form. Names only. | CRITICAL, and real: anyone with a copy of the database — a backup, a DBA — reads it. Usually a hand-edited row or one written by a very old version. | **Settings → any tab → Save**: a save encrypts every secret. Then change each credential the check named — it was readable until now. |
| **Host gates** | The same check as the red gate banner (`src/lib/host-gate.ts`): a gate variable in a file the `warden` user can write, or held by the server without a root-owned drop-in setting it. | CRITICAL. Treat it as a possible attempt to open a gate without root. | As in *When something will not run* ("Destructive operations are disabled: … is set in the application's .env"): move it to the drop-in, delete it, restart, and find out who wrote it. |
| **Warden's own GAM key** (0.1.36) | What the key watch (§10) recorded in the database: open key-watch alarms; the daily key inventory of Warden's service account (`gam show sakeys`); the ids it read from Warden's key file; *Settings → Key watch* (on or off, the district network, *Warn when Warden's key is older than*); the watch's last successful run. Never the key file itself. | **CRITICAL**: an open key-watch alarm (a district key used from outside the district network, or with no IP), or a user-managed key added to Warden's service account that Warden is not using — real until the team can say who made it. **WARN**: more than one user-managed key (every extra one is a copy that works anywhere), the key in use older than the setting allows (180 days by default), no district network to check against (every use *unchecked*), the watch off, its last success older than three intervals, Warden's own keys not read from the key file (or GAM's OAuth client not re-read since), or the key GAM used for the inventory not being the key in the file the watch read. **COULD NOT CHECK** (not a pass): the watch never ran, a record cannot be read, or the inventory never read or its last read failed. | Follow §10 for an alarm or an unexpected key. Rotate an old key and delete extra keys with GAM's *rotate sakey* / *delete sakeys* (see GAM's documentation for your version; try them on a non-production project first) — the fix shown lists the keys first. Set the district network under *Settings → Key watch*. A watch that does not succeed: the scheduler's status and one run by hand (`scripts/scan-keys.ts`, the fix shown — a LIVE run; `--dry-run` only reads), then *When something will not run*. |
| **GAM run ledger** (0.1.37) | What the key watch's reconcile (§11) recorded in the database: *Settings → Key watch → Unledgered use of Warden's key*, the ledger's start, the daily tallies, open unledgered alarms, the GAM runs of the last 24 hours, the GAM admin account. Never a GAM file. | **CRITICAL**: an open unledgered-use alarm. **WARN**: measure mode — routine for the first 7 days after the upgrade; it shows the last days' counts and says when switching to alarm is safe — or off, the key watch off, a run of the last 24 hours with no context (*unattributed*) or *abandoned* (routine right after a restart), or the GAM admin account unknown. **COULD NOT CHECK** (not a pass): no run recorded yet, no reconcile yet, a record unreadable. | §11 for an alarm or an unexplained use. Switch to alarm when it says it is safe (*Settings → Key watch*). For an unknown admin account, the fix shows `gam oauth info` run through `npm run gam` and one key-watch run by hand. |
| **Deploy key** | `/usr/local/sbin/warden-deploy`, if installed (root-owned, world-readable): whether it is the 0.1.31 kind (`WARDEN_DEPLOY_FORMAT=2`, and no code line — comments and the embedded copies of the renderer aside — runs the app tree's `deploy/render-nginx.sh`). | No script: OK (no agent deploys here). A pre-0.1.31 script: **WARN** — with the sudoers entry written beside it, whoever holds the deploy key can install a unit file or run a script as root, and so open any host gate. | Re-run `grant-deploy.sh` as root, from a copy you got independently, `--check` first (next section). |

### The deploy key: take root away from it (0.1.31, once)

Only for hosts where an agent deploys with `deploy/grant-deploy.sh` (see the README, *Optional: let an
agent deploy*). Before 0.1.31 the sudoers entry it wrote let the agent `install` unit files it had
staged into `/etc/systemd/system` (a unit with `User=root` runs anything as root at the next
restart, and sets its own environment, gates included) and run a staged `setup-tls.sh` as root, and
the deploy script ran `deploy/render-nginx.sh` from the tree the agent had just staged, as root. The
0.1.31 script carries its own copies of the three unit files, the nginx template and the renderer
(copied in when root runs `grant-deploy.sh`), installs and runs only those, unpacks the staged tree
as the `warden` user (never taking `.env` from it), and the sudoers entry is that one command.

1. **Deploy 0.1.31 as usual.** It goes through the deploy script already installed, which still
   works: it unpacks the tree, migrates, builds, runs the tree's `deploy/render-nginx.sh` (kept,
   unchanged, for exactly this) and restarts. Nothing about root changes yet.
2. **Get `deploy/` from a source root controls, not from the agent.** Your own checkout of the
   release, or the folder copied from the workstation you build releases on, with your own account
   (`scp` as yourself into `/root/warden-deploy-src/`). **Not `/opt/warden/deploy`, and not a copy of
   it:** the agent's own deploy in step 1 wrote it, and a compromised key could have put `User=root`,
   an `ExecStartPre=+…` line or an `Environment=WARDEN_…` gate into a unit file there — which
   `grant-deploy.sh` would embed into the root-owned deploy script with your approval. Copying it as
   root changes nothing: `cp -r` makes every copy root's, whoever wrote the original, so the script's
   "not owned by root" warning cannot fire. Seven files matter: `grant-deploy.sh` and the six it embeds
   (`render-nginx.sh`, `conf.sh`, `nginx-warden.conf.template`, `warden-web.service`,
   `warden-loginscan.service`, `warden-loginscan.timer`).
3. **As root, save the old files** (for a rollback) **and run `--check`:**
   `sudo cp -a /usr/local/sbin/warden-deploy /root/warden-deploy.pre-0.1.31`,
   `sudo cp -a /etc/sudoers.d/warden-agent-deploy /root/warden-agent-deploy.pre-0.1.31`,
   `sudo bash /root/warden-deploy-src/deploy/grant-deploy.sh --check`. It installs nothing. It prints
   the sha256 of all seven files — compare each with `sha256sum deploy/<file>` on the copy you trust;
   any difference, stop — and, for each unit, whether the installed one differs, with the `diff`. Read
   every unit line: a unit hand-tuned on this host will be replaced at the next deploy (the old one is
   saved, below).
4. **Run it:** `sudo bash /root/warden-deploy-src/deploy/grant-deploy.sh`. It refuses (and changes
   nothing) if a file has CRLF endings, a copy does not come back byte for byte, the generated script
   does not parse, or `visudo` rejects the entry. It creates the staging directory as the agent, never
   as root.
5. **Check it worked.** `sudo -l -U warden-agent` lists `/usr/local/sbin/warden-deploy` as the only
   deploy command (the service, journal and `npx`/`npm`-as-warden lines are `agent-access.sh`'s);
   `sudo -l -U warden-agent | grep -E 'systemd/system|setup-tls|daemon-reload'` prints nothing;
   `sudo grep -c WARDEN_DEPLOY_FORMAT=2 /usr/local/sbin/warden-deploy` prints 1; **Host posture →
   Deploy key** reads OK. The next deploy logs *systemd units … unchanged* — or, for a unit `--check`
   said differs, *saved the installed <unit> as /var/backups/warden-units/<unit>.<time>* and
   *installed <unit> (changed)* — and *syncing nginx site*.
6. **Roll back** if a deploy breaks:
   `sudo install -o root -g root -m 0755 /root/warden-deploy.pre-0.1.31 /usr/local/sbin/warden-deploy`,
   `sudo install -o root -g root -m 0440 /root/warden-agent-deploy.pre-0.1.31 /etc/sudoers.d/warden-agent-deploy`,
   `sudo visudo -c`. That puts the root paths back; prefer fixing forward. A unit a deploy replaced:
   `sudo install -o root -g root -m 0644 /var/backups/warden-units/<unit>.<time> /etc/systemd/system/<unit>`,
   `sudo systemctl daemon-reload`, then restart that unit (the next deploy would replace it again
   until you re-run steps 2–4 with a `deploy/` that carries the unit you want). To stop agent deploys
   altogether: `sudo rm /etc/sudoers.d/warden-agent-deploy /usr/local/sbin/warden-deploy`.
7. **From now on:** when a release's notes say a unit file or the nginx template changed, repeat steps
   2–4 with that release's `deploy/`. TLS is a person's job: `setup-tls.sh` as root from a checkout,
   on a host with `/etc/warden/install.conf`.

The deploy script never reads the staging directory as root: it is in the agent's home, the agent
recreates it on every deploy, and a symlink swapped in after a check would have had root archive
`/etc` or `/root` into `/opt/warden`. The agent's own account checks it (`sudo -u warden-agent test -f
…`) and archives it (`sudo -u warden-agent tar …`); the `warden` user unpacks it.

A deploy that stops at *syncing staged tree* with `tar: … Cannot open: Permission denied`: a file
in `/opt/warden` is not the `warden` user's (the old script chowned everything as root after
unpacking; the new one unpacks as `warden` and never chowns as root). Look at what it is first, then
`sudo chown -R warden:warden /opt/warden` and deploy again.

### Known limitations

- **Not checked: who has sudo, sshd, the firewall.** The `warden` user cannot read
  `/etc/sudoers.d`, sshd's effective settings or the ufw rules, and the page does not guess. Check
  them by hand: `sudo -l -U warden-agent`, `sudo sshd -T | grep -Ei '^(permitrootlogin|passwordauthentication) '`,
  `sudo ufw status numbered`. A root-owned collector that writes these for the page
  (`/etc/warden/posture.json`) is planned, not built.
- The deploy-key check reads the deploy script, not the sudoers entry (root-only). `grant-deploy.sh`
  writes both together; a hand-edited sudoers file is outside what the page can see, and
  `sudo -l -U warden-agent` is the authority.
- The deploy key is still code execution as the `warden` user, and so reaches the GAM credential —
  inherent to letting an agent deploy at all (the `grant-deploy.sh` header). Only root is closed.
- `deploy/agent-access.sh` lets the agent run `systemctl status` and `journalctl -u …` as root; those
  rely on systemd's secure pager under sudo (systemd 247 and later; Ubuntu 24.04 has it) to stop a
  shell escape from the pager.
- The allow list is read from the site the installer writes; a proxy set up some other way reads
  COULD NOT CHECK, and a firewall stricter than nginx is invisible to the page.
- The transport check trusts the proxy's `X-Forwarded-Proto`, which nginx and Caddy overwrite. Put
  another proxy in front and it reports that hop. No header at all reads COULD NOT CHECK, never OK.

## Trust the console's certificate (browser warnings)

The installer's certificate is self-signed (`setup-tls.sh selfsigned`), so every browser warns until
the device trusts it. A team that clicks through that warning every day has learnt to click through
the one a machine in the middle would show. Trust it once per device instead; then a warning means
something changed.

**Where:** **Trust certificate** in the navigation (`/trust`, every role) shows the certificate's
names, expiry and SHA-256 fingerprint, a **Download** button, and the steps below with this
certificate's own names filled in. The sign-in page has a short version under the form (*Browser
warning about this site's certificate?*) for people who cannot sign in yet. The download
(`/api/tls/certificate`) needs no sign-in — that exact path, GET only — because it is the certificate
every connection already sends.

**What it serves:** only the certificate blocks of the file nginx's `ssl_certificate` names in
`/etc/nginx/sites-available/warden` (the site Host posture reads), each re-encoded after Node parsed
it as a certificate. It refuses — nothing is served, and the page reads *not available*, grey — a file
that contains a private key anywhere (a combined certificate-and-key file is a common nginx setup), a
file with no certificate or with a block that is not one, and a file over 256 KB. A relative path or
one with an nginx variable is not read, and a site that names more than one `ssl_certificate` (dual
RSA + ECDSA certificates, a second server block) reads *not available*: which one a browser gets
depends on the connection, and showing the other would make the fingerprint check cry wolf. Nothing
else is configurable. On Docker the certificate is Caddy's, outside the container (below).

### The installer's certificate is also a certificate authority

`setup-tls.sh selfsigned` makes its certificate with `openssl req -x509`, which marks it
`CA:TRUE` with no limit on the names it may vouch for. A device that trusts it as a root therefore
accepts a certificate for **any website** — mail, banking, anything — signed with
`/etc/ssl/warden/warden.key`, which lives on the Warden host and in its backups and snapshots, for
the certificate's 10 years. The page shows *Also a certificate authority: yes* and an amber warning
above the steps, and again in the Group Policy and Chromebook steps, whenever this applies.

- **Install it only on the devices of people who use Warden.** Never by Group Policy or the Google
  Admin console across a broad organizational unit — student and general staff devices have no reason
  to trust this console, and a fleet that trusts it is a fleet any holder of that key can intercept.
- **Before any fleet-wide rollout, re-issue it as a non-CA certificate** with the recipe under
  [Re-issuing it](#re-issuing-it-not-a-ca-and-apples-rules) (`CA:FALSE`, server authentication, 825
  days). The page stops warning once nginx serves it.
- Check what you have: `sudo openssl x509 -noout -ext basicConstraints -in /etc/ssl/warden/warden.crt`
  (`CA:TRUE` is this case).
- **Known limitation, not changed in 0.1.33** (deploy scripts are untouched): `setup-tls.sh selfsigned`
  itself should issue `CA:FALSE` with extended key usage `serverAuth` and at most 825 days. Until it
  does, re-issue by hand as above.

### Step by step (send this to the other admins)

1. **Check the fingerprint first.** On the host:

   ```
   sudo openssl x509 -noout -fingerprint -sha256 -in /etc/ssl/warden/warden.crt
   ```

   That is the installer's path; `grep ssl_certificate /etc/nginx/sites-available/warden` shows yours,
   and an ADMIN sees the exact command on the page. Give the fingerprint to the other admins by a
   channel that is not the console (chat, a ticket, read it out): the page and the file reach them
   over the connection they are about to trust, so the first device checks against the host. To read
   the downloaded file's fingerprint: on Windows `certutil -dump <file>.crt` (*Cert Hash(sha256)*,
   lower case without colons); on a Mac, Keychain Access (*SHA-256*); in Chrome or Edge, the
   certificate viewer behind the warning icon in the address bar.
2. **Windows 11, one PC:** double-click the `.crt` → **Install Certificate…** → **Local Machine**
   (needs a local administrator; **Current User** trusts it for your account only, without admin
   rights) → **Place all certificates in the following store** → **Browse…** → **Trusted Root
   Certification Authorities** → OK → Next → Finish. Chrome and Edge use this store.
3. **Windows, many PCs:** first, **before importing, confirm the downloaded file's SHA-256 matches
   the fingerprint taken on the host (step 1):** `certutil -dump <file>.crt` (*Cert Hash(sha256)*) or
   `openssl x509 -noout -fingerprint -sha256 -in <file>.crt`. **Apply it only to the OU or group that
   holds the computers of people who use Warden** — never the domain or a top-level OU: student and
   general staff computers have no reason to trust this console (and see the CA warning above). Then,
   in a GPO linked only there (or security-filtered to that group), **Computer Configuration >
   Policies > Windows Settings > Security Settings > Public Key Policies > Trusted Root Certification
   Authorities** → right-click → **Import…** → the `.crt`. It applies at the next policy refresh
   (`gpupdate /force`, or a restart).
4. **macOS:** open the file in Keychain Access and add it to the **System** keychain, double-click it,
   **Trust** → **When using this certificate: Always Trust**, close and enter the password. Or
   `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain <file>.crt`.
5. **Chromebooks managed in Google Admin:** first the same two checks as step 3 — **the downloaded
   file's SHA-256 matches the host's**, and **only the OU that holds the Chromebooks of people who use
   Warden**, never the top-level organization (it is selected when the page opens, reaches every
   student and staff Chromebook, and child units inherit it). Then **Devices > Networks >
   Certificates**, choose that OU, **Create certificate** (**Add certificate** in older consoles),
   name it and upload the `.crt` — the file must hold exactly one certificate — and under
   **Certificate authority** select **Chromebook** (older consoles: tick **Chromebook** and **Use this
   certificate as an HTTPS certificate authority**), then **Add**.
6. **Firefox** keeps its own store, but on Windows and macOS Firefox 120 and later also trust the
   system store from steps 2–4 by default. If it still warns there, check **Settings > Privacy &
   Security > Certificates > Allow Firefox to automatically trust third-party root certificates you
   install** (`about:config`: `security.enterprise_roots.enabled` = `true`) and restart Firefox. On any
   system, **Settings > Privacy & Security > Certificates > View Certificates… > Authorities >
   Import…** and tick *Trust this CA to identify websites* — this import takes only a CA certificate,
   so for a re-issued non-CA certificate use the system store, or, after checking the fingerprint,
   Firefox's own exception for the site (*Advanced > Accept the Risk and Continue*).
7. **Close the browser completely and reopen it**, and open the console by a name the certificate
   lists (the page shows its SANs). Any other name — or the bare IP address, when the certificate does
   not list it — still warns.

A certificate from your own CA (`setup-tls.sh custom`) needs none of this on devices that already
trust that CA; the page says so. A device that does not needs the CA's root certificate, from whoever
runs it (with its fingerprint, by another channel), installed the same way. **The download is then
the server certificate, not the root** — the page labels it *for checking only* and the sign-in page
offers no download: putting a CA-issued server certificate in Trusted Root does not make the site
trusted, and the Google Admin console takes exactly one certificate per file.

### After a renewal

A renewed or re-issued certificate (`setup-tls.sh selfsigned` again, a new `custom` certificate, a new
name) has a new fingerprint, and every device warns again. Expected — and exactly what a warning is
for, so check before trusting: run the fingerprint command on the host, give the new fingerprint to the
other admins by another channel, and everyone repeats the steps with the new download. Remove the old
certificate from where it went (`certlm.msc` / `certmgr.msc` on Windows, Keychain Access, the Admin
console's Certificates page, Firefox's Authorities list) and replace it in the GPO. The download is
never cached, so the page and the file change as soon as nginx serves the new certificate. Host
posture warns 14 days before a certificate expires; the installer's self-signed one lasts 10 years.

### Re-issuing it: not a CA, and Apple's rules

Two reasons to replace the installer's certificate before handing it out widely. It is a CA (above).
And Apple accepts a TLS server certificate only when it is valid for at most 825 days, lists server
authentication in its extended key usage and names the host in a Subject Alternative Name — even one
you have trusted by hand; the installer's lasts 10 years and has no extended key usage, so Safari may
keep warning after it is trusted (the page says so when this applies). Issue one that is neither and
install it as a custom certificate — as root, from your checkout, with the name and address people
actually use in place of the examples:

```
sudo openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
  -keyout /root/warden-825.key -out /root/warden-825.crt \
  -subj "/CN=warden.example.org" \
  -addext "subjectAltName=DNS:warden.example.org,IP:192.0.2.10" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth"
sudo openssl x509 -noout -ext basicConstraints -in /root/warden-825.crt   # must print CA:FALSE
sudo ./deploy/setup-tls.sh custom /root/warden-825.crt /root/warden-825.key
sudo shred -u /root/warden-825.key
```

It is still self-signed (the page reads it so) but can vouch only for itself, so trusting it trusts
this console and nothing else. It expires in 825 days (Host posture warns two weeks before), and
everyone trusts the new one, as after any renewal. Firefox's *Authorities > Import* takes only a CA
certificate, so Firefox users rely on the system store (step 6) or Firefox's own exception for the
site, after checking the fingerprint.

### On Docker

Caddy serves the certificate from its own volume, which the console's container cannot read, so the
page reads *not available* and there is nothing to download. With `WARDEN_TLS=internal`, what devices
must trust is Caddy's own root certificate. On the Docker host:
`docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./caddy-root.crt`, check it with
`openssl x509 -noout -fingerprint -sha256 -in caddy-root.crt`, then follow the same steps with that
file. **The same warning applies, more so:** Caddy's local root is a real CA, and its private key
(`root.key`, beside `root.crt` in the caddy volume) can sign a certificate for any website, which every
device that trusts the root will accept. Install it only on the devices of people who use Warden — never
by Group Policy or the Admin console across a broad organizational unit — and protect the caddy volume
and its backups like that key. With your own certificate (`WARDEN_TLS` naming files), devices need your
CA's root.

## When something will not run

- **A database error: `(code: ECONNREFUSED)`, or `Can't reach database server … (code: P1001)`** — in the
  journal (`sudo journalctl -u warden-web -u warden-loginscan --since -1h`), a job's error or a script run by hand.
  PostgreSQL is not accepting connections: `sudo systemctl status postgresql`, and start it if it is down (Docker:
  `docker compose ps db`). The console cannot record a failure it cannot write, so the outside heartbeat or a blank
  page is usually the first sign. `timeout exceeded when trying to connect` means the database is up but all 10 of
  the process's connections were busy for 10 seconds, usually one stuck query: restart the unit if it repeats.
  Since 0.1.47 every database error names its code; a `P` code is Prisma's own (look it up in Prisma's error
  reference).
- **A fresh install stopped at its first migrate: `20260923_alert_states` … `relation "WardenAlert" does not exist`
  (P3018), or on a retry `P3009` naming `20260923_alert_states`** — 0.1.47 and earlier could not install onto an empty
  database (README, *Upgrading to 0.1.48*). Only an install that never finished its first migrate has this; one that
  has ever run is unaffected. Upgrading is not enough on its own: Prisma does not undo a failed migration, and that one
  had already created the `WardenAlertState` type. With the 0.1.48 or later tree, drop that type, mark the migration
  rolled back, and migrate again:
  - VM: run `sudo bash deploy/install.sh` from the new tree (it copies it in, then stops at the same migration), then
    `cd /opt/warden && echo 'DROP TYPE IF EXISTS "WardenAlertState";' | sudo -u warden npx prisma db execute --stdin`
    and `cd /opt/warden && sudo -u warden npx prisma migrate resolve --rolled-back 20260923_alert_states`, then
    `sudo bash deploy/install.sh` again.
  - Docker, with the new image: `echo 'DROP TYPE IF EXISTS "WardenAlertState";' | docker compose run --rm -T warden npx prisma db execute --stdin`,
    then `docker compose run --rm warden npx prisma migrate resolve --rolled-back 20260923_alert_states`, then
    `docker compose up -d`.

  The migrate then runs to the end, and the history keeps the failed attempt as a rolled-back row (Prisma's normal
  record of it). The failed migration created nothing but that type, so there is nothing else to clean up.
- **"Sweep refused: scopes on sender only"** — add a subject, a quoted lure phrase, or a
  message id; or use *Pick exact messages* instead.
- **"Destructive operations are disabled"** — sweeps need `WARDEN_ALLOW_DESTRUCTIVE=1` in the
  root-owned systemd drop-in (on Docker, in the `.env` next to `docker-compose.yml`, then
  `docker compose up -d`). This is deliberately not a console setting.
- **"Destructive operations are disabled: … is set in the application's .env"** (also a red
  banner on every page) — `WARDEN_ALLOW_DESTRUCTIVE` or a `WARDEN_SWEEP_*` limit is in
  `/opt/warden/.env` or a `.env.local` / `.env.production(.local)` beside it. The `warden` user
  can write those files, and systemd lets `EnvironmentFile=` override the root drop-in, so Warden
  refuses every sweep until it is moved — it never runs with a value found there. As root: move
  the line to `/etc/systemd/system/warden-web.service.d/10-destructive.conf` (as
  `Environment=NAME=value`), delete it from the `.env` file, then
  `sudo systemctl daemon-reload && sudo systemctl restart warden-web`. Then find out who put it
  there: it could have been written without root. The same check, with "cannot be read", means
  an env file exists that the `warden` user cannot read; fix its ownership (`warden:warden`,
  `0600`). Look in every file the loaders read, in either form (`NAME=` or `NAME: value`):
  `sudo grep -nE '^[[:space:]]*(export[[:space:]]+)?WARDEN_(ALLOW_DESTRUCTIVE|SWEEP_|ALLOW_AUTOCONTAIN|AUTOCONTAIN_)' /opt/warden/.env* /opt/warden/prisma/.env`.
- **"… is set in this process's environment, but no root-owned drop-in of warden-web.service sets
  it"** (also a red banner) — the running server holds a gate value root did not set: it was in
  one of those files when warden-web started (and has since been deleted), or the unit file itself
  sets it. Deleting the line is not enough; the process keeps what it loaded. As root: confirm the
  value you want is in `/etc/systemd/system/warden-web.service.d/10-destructive.conf` as
  `Environment=NAME=value` (not `EnvironmentFile=`, which Warden does not follow), confirm no env
  file and no `/etc/systemd/system/warden-web.service` line sets it, then
  `sudo systemctl daemon-reload && sudo systemctl restart warden-web`. Treat it as a possible
  attempt to raise a gate without root and find out who wrote it.
- **The admin-rights audit shows as a failed scan.** A read GAM could not complete, or output that
  is not the report (an error, a changed format), fails the run; an empty admins list is a failed
  read too, because every tenant has a super admin. `/admins` then says the inventory is from the
  last good run. Run `gam print admins` by hand to see the error. A dormant admin's token log
  that cannot be read does not fail the run; that admin shows app use *unknown*.
- **The admin activity watch shows as a failed scan.** One of its reads did not complete or printed
  something that is not the report (`gam report admin`, `gam report user_accounts`, or
  `gam report login|token user <break-glass account>` — a typo in the break-glass list fails here),
  or role holders could not be determined (no admin-rights snapshot under 48 hours and the Directory
  read failed or printed nothing at all — then nothing is read that run), or a skipped stretch could
  not be recorded, or an email did not go. A read that failed keeps
  its place: the next good run reads the same window, so nothing is skipped. Run
  `sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/scan-adminlog.ts --dry-run"` to see
  GAM's error. An email failure names the events; they are retried every run.
- **A dependency check is INCOMPLETE (verdict UNKNOWN).** One of its reads did not complete or
  printed something that is not the report; the job page names which and gives GAM's words. A
  report Google refused (`403`) means the Reports scope or the admin GAM acts as lost its access;
  `print groups showownedby` or `report admin … userisactor` refused as an unknown argument means
  the installed GAM is older than that option — update GAM 7. *Events done TO the account … GAM may
  be missing "userisactor"* means the Admin console report listed changes made to the account (its
  suspension by another admin, a licence change by a `KEY` caller with no actor address) instead of
  the actions it took — they are not counted as its actions; check the command shown ends in
  `userisactor start -Nd` and update GAM 7. *From before the userisactor fix* (the check is marked
  **STALE — run again** on Jobs, Admin rights and its job page) means the check ran before Warden
  added that option, whatever its status or old error says; run it again. A read that started after *Job timeout* ran out says so; raise the
  timeout or re-run. *GAM printed more than 100 MB* means the account's report is too large to hold
  in the console (a very busy sync account's token log): read it on the host instead, as in
  section 7. *Under another address … or the account was renamed* means rows carried an address
  other than the one checked and could not be matched to it. Never suspend on UNKNOWN (section 7).
- **The Alert Center ingest shows as a failed scan.** GAM did not complete the read (a non-zero
  exit, a timeout), or printed something that is not the alerts list — most often Alert Center
  refusing access (`403`, `PERMISSION_DENIED`) after the API was switched off, the service
  account's Alert Center scope was removed, or the admin GAM acts as lost its role. Leaked-password,
  suspicious-login, user-reported-phish and tenant-admin alerts are **not arriving** until it is
  fixed; it is not "no alerts". Run
  `sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/ingest-alerts.ts"` to see GAM's
  error, then `cd /opt/warden && sudo -u warden -H npm run gam -- print alerts` (through Warden, so the run is
  recorded — a raw GAM command shows as an unledgered use of Warden's key, §11). Check the Alert Center API is enabled in the GCP project
  and its scope is still authorised for the service account (Admin console → Security → API
  controls → Domain-wide delegation). The banner clears on the next good run. A failure that
  names *the email about N Google tenant-admin alert(s)* means the alerts were stored but the
  notification could not be sent; it is retried every run, and `/admins` lists the alerts meanwhile.
- **The indicator hunt shows as a failed scan.** The domain-wide message search did not reach the
  last mailbox (a GAM error, a timeout) or printed no message list. It is not "no hits". The error
  names GAM's last line; a bad lure string in the indicator list is the usual deterministic cause.
  A transient Google error (401, 429, 5xx) gets one retry of the walk; anything else fails at once.
  A failure that names *the email about N indicator hit(s)* means the hits were stored but the team
  email did not go; it is sent again every run (see *Team emails that did not go* above), and the hits
  are on **Needs a human** meanwhile.
- **Any other job fails with "the email about … was FAILED" or "not sent (no recipients …)".** The
  job did its work and stored everything; only its team email did not go. It is retried every run
  until it goes — see [Team emails that did not go](#team-emails-that-did-not-go).
- **The flag auto-scan shows as a failed scan.** Either no account scan completed in that run
  ("no account scan completed this run … GAM could not read the flagged accounts") — the flags are
  **not** checked; they are retried on the next runs and then say *could not check — needs a
  person* — or the team email about a finding or a could-not-check flag did not go ("the email
  about … was FAILED"). Warden keeps that email and sends it again every run until it goes, and the
  job stays failed until then; the flags are on `/risk` meanwhile. For the first, test GAM from the
  setup wizard (`/setup` → Google Workspace → *Save & test GAM*) and run
  `cd /opt/warden && sudo -u warden -H npm run gam -- user <a flagged mailbox> show forward` to see the error (through
  Warden, so the run is recorded, §11). For the second, check
  Settings → Notifications (the relay, the recipients); turning *Email when a flagged account has
  persistence* off stops the retries.
- **Flags say *could not check* since 0.1.32, though account checks work.** Each auto-scan now also
  reads the account's change and app-authorization history, and a read that fails — or prints something
  that is not the report — makes that scan incomplete (retried, then *could not check*), never clean. The
  flag's note names the read (*account-change history* or *app-authorization history*) and GAM's error.
  Run both by hand as the warden user: `gam report user_accounts user <mailbox> start <ISO time>` and
  `gam report token user <mailbox> start <ISO time> event authorize`. A window with no events prints a lone
  `name` line and exits 0 — that is "nothing found". An error, a 403 (the Reports scope, or the admin GAM
  acts as) or empty output is the failure to fix; update GAM 7 if it rejects the command.
- **The sign-in risk scan, KnowBe4 sync or threat feeds show as a failed scan.** Each now records a
  failure as one instead of reporting "completed". The sign-in scan also emails its failure, as
  before. KnowBe4: the KnowBe4 page shows the same error (a revoked or wrong token is
  `unauthorized`; an *incomplete roster* means KSAT stopped answering part-way, the rows it got were
  refreshed and nobody was removed). Threat feeds: the error names each feed that failed — a feed
  switched on without an abuse.ch Auth-Key, an HTTP error, or a body with no indicators in it; the
  other feeds' indicators were still stored. Add the key or switch that feed off (Settings → Threat
  feeds). `urlhaus: HTTP 401 — abuse.ch refused the Auth-Key` means the key is wrong or was revoked:
  check it at auth.abuse.ch. `urlhaus: HTTP 410` on a version before 0.1.30 is abuse.ch's retirement
  of the old keyless CSV download (21 October 2026); upgrade.
- **Data exports say "would suspend" in suspend mode.** Look at the reason. The host gate is not
  set on the scheduler unit, or it was found in `/opt/warden/.env`, or a cap was reached. The
  gate goes in `warden-loginscan.service.d`, not `warden-web.service.d`.
- **The data-export watch failed with "this process is not the scheduler".** Someone ran
  `tick.ts` by hand from a shell in suspend mode, and an account qualified. A shell cannot see
  the unit's gate, so the run recorded nothing rather than mark the account *would suspend* for
  good. Run `sudo systemctl start warden-loginscan.service` instead; the next scheduled tick
  also clears it.
- **The data-export watch shows as a failed scan.** A report that GAM could not read, or that
  printed something other than a report, fails the run. Warden does not treat that as "nobody
  exported anything". Run `gam report contacts start <yesterday>` by hand to see the error.
- **The OAuth grant watch shows as a failed scan.** Nothing was recorded and the cursor did not move,
  so the next good run reads the same window; nothing is skipped. Three messages are new in 0.1.31:
  - *gam report token printed nothing — not even the header row …* — GAM exited cleanly with empty
    output. Warden expects GAM 7 to print a lone `name` line for a window with no grants (seen live for
    `gam report admin`, and since confirmed for `report token`). Run
    `gam report token start <an ISO time 10 minutes ago> event authorize` on the host. If a quiet window
    really prints nothing, every quiet run will fail this way: note it, leave the watch's schedule as it
    is, and report it so the empty shape can be accepted in code — do not silence it by turning the
    watch off. If it prints an error, fix that (the Reports scope, the admin GAM acts as).
  - *gam report token: N authorize row(s) have no readable time* — the report came back with rows in
    your domains whose `id.time` is not a time: a truncated or changed report. Run the same command and
    look at the `id.time` column; a GAM update usually explains it.
  - *the oauth_grants_cursor setting holds "…", not a time — nothing was read* — the watch's place in
    the token log (a `WardenSetting` row with no Settings field) is damaged. Delete it and the next run
    starts from *First-scan lookback (hours)* (Settings → OAuth grants; widen it first to cover the
    time since the last good run, then put it back):
    `sudo -u postgres psql warden -c "DELETE FROM \"WardenSetting\" WHERE key = 'oauth_grants_cursor';"`
    (Docker: `docker compose exec db psql -U warden warden -c '…'` with the same statement).
  Any other failure names GAM's error, or *recording the grant of … failed* (a database error); and
  *the email about N OAuth grant flag(s) was FAILED* means the flags were stored and the email is retried.
- **The key watch shows as a failed scan** (0.1.36). Whatever was read was still judged — an alarm is never held
  back — and each key keeps its own place in the token log: a key whose read or recording failed stays where it
  was, so its next run reads the same stretch again (up to 7 days back; older is a *catch-up gap* notice), while
  the other keys move on. Nothing is skipped. To see what it would read without recording anything, run
  `npx tsx scripts/scan-keys.ts --dry-run` as the warden user from the app directory. **Without `--dry-run` a hand
  run is a LIVE run**: it records alarms, emails and reopens bulk-closed flags exactly like the scheduled one. The
  usual messages:
  - *Warden's own GAM key could not be read (…), and no earlier read is stored* — the key file is missing or
    unreadable where GAM keeps it (the error code says which). Fix the file (Host posture → *Credential file
    permissions*); the keys listed in Settings are still watched meanwhile, and once the file can be read Warden's
    key is read back from the first failed run (up to 7 days).
  - *no district network is set … were NOT checked* — set *Settings → Key watch → District network* (or *Sign-in
    risk → District egress IP prefix*). The uses are kept as unchecked traces meanwhile.
  - *the district network (…, the sign-in prefix) does not match where Warden's own key is used* — the egress
    mismatch (§10): confirm the networks it names and list them under *Settings → Key watch → District network*.
  - *the key inventory (gam show sakeys) has had no good read …* — run `gam show sakeys` as the warden user (README,
    the key watch requirement); the service account may lack the permission to list its own keys.
  - *the token report is too large even for 15 minutes* — one key wrote more to the token log in 15 minutes than
    Warden reads at once (200 MB); report it — the key is not being checked.
  - *the token report has … row(s) but no ipAddress column* — GAM's report format changed; nothing from that read
    was judged. Check GAM's version and read the stretch by hand (§10).
  - *the own_gam_keys row is unreadable* / *the gam_key_inventory row is unreadable* — the stored record is
    damaged; it is never written over. Delete the row (`DELETE FROM "WardenSetting" WHERE key = 'own_gam_keys';`, or
    `'gam_key_inventory'`) and the next run starts it again (the first read raises no change notice).
  - *the key_watch_cursor setting holds "…", not a time*, *is not in the form the key watch writes*, or *is in the
    future* — delete the `key_watch_cursor` row; the next run reads the last day for every key. Check the box's
    clock first if it was in the future.
  - *client <id> from <time>: …* — GAM's own error for that key's token-log read (the Reports scope, the admin GAM
    acts as), or a report that was not a token report. Run the read in *Read a gap by hand* (§10) for that key.
  - *the ALARM email about N use(s) … FAILED* — the alarms are stored (on OAuth grants) and the email is retried
    every run until it goes.
- **An account action says role** — ANALYST is read-only; a RESPONDER or ADMIN must run it, and
  password reset, un-suspend and any action on a delegated Workspace admin need an ADMIN. The
  job page names who to call.
