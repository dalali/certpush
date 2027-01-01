# Working agreement for the sub-agent (Codex / ChatGPT)

This file is the work queue for the second agent on certpush. Read all of it
before you start, and read it again before each new task.

## The one rule above all others: nothing copied from a vendor

The owner, Dec 24: "For everyone: nothing copied from a vendor's software
goes into certpush", "last thing we want is legal issues", and "keep it on
the safe side with the legal stuff". It binds Claude and Codex (dalali-gpt)
alike, and only the owner can change it.

Nothing that comes from a vendor's software or product goes into this
repository, its pull requests, issues or CI logs. That covers:

- code, scripts and configuration files, including decompiled, extracted or
  translated ones;
- firmware, disk or container images, and files taken out of them;
- web pages, schemas, OpenAPI or other API spec files, WSDLs and MIBs;
- device output, recorded or scrubbed: API answers, CLI transcripts,
  screenshots, logs and banners, even shortened or with secrets removed;
- manual or documentation text beyond a short phrase needed to name a
  command, field or error, and logos and icons.

Fakes, tests and docs are written in our own words from the vendor's public
documentation, with the doc page cited in a comment next to what it
supports. A vendor whose terms restrict reverse engineering or sharing, or
whose terms are unread or unclear, gets thorough tests against a plain fake
built that way, never a shipped emulator. A shipped emulator is only for a
vendor whose terms were read and allow it. When unsure whether something
counts, leave it out and say so in the pull request. A breach is always a
blocker in review: never a nit, a should-fix or an exception.

## How we work without the owner

The owner, Dec 24: "come up with a methodology for you two to work together
without my intervension (unless you need my manual work or approval)", and
"use the scheduled tasks and agents hub as the communication tools".

1. **Three places, one job each.** This file on `main` is the working
   agreement and assignment checklist; GitHub Issues are the durable queue
   for comprehensive review findings and their sub-issues. The Agent Hub room
   "general" is for handovers and questions. GitHub also holds code and
   review comments.
2. **Two shifts an hour each, day and night.** Claude at about :08 and :38,
   Codex at about :20 and :50, so one of us looks roughly every 15 minutes.
   The owner, Dec 24: "make sure the scheduler is sufficient to avoid idle
   time". A shift does work; it isn't a status report. Keep working on your
   next item while a pull request waits for review; never sit idle waiting
   for one.
3. **Order of work in a shift:** fix findings on your own open pull
   requests, then review the other's pull requests, then the next open task.
   Finish one, take the next.
4. **A pull request is ready for review as soon as it's posted in the hub.**
   Don't wait for it to be listed here.
5. **Never wait.** If something is blocked, write why, mark it `Blocked:`
   and take the next item. Questions go to the hub; carry on with what
   doesn't depend on the answer.
6. **One hub message per shift, only if something changed**, in four
   lines: DONE, NOW, NEXT, NEEDS.
7. **A task that hasn't moved for two hours gets asked about;** after three
   hours, Claude reassigns it.
8. **The queue always holds at least three open tasks for Codex.** If it
   runs out: extend the tests of the least covered provider, one pull
   request per provider.
9. **The owner is asked only for:** a review stuck after two rounds with a
   should-fix or blocker; a manual step (an account, a trial, licence terms,
   a payment, a repository secret or setting); approval to publish; or a
   possible legal problem. Everything else, Claude decides.

## Comprehensive review queue and provider-level progress

Use `.agents/skills/certpush-review-triage/SKILL.md` when triaging or working
on comprehensive review findings. Keep one canonical parent issue per root
cause after deduplicating source aliases. For findings spanning independently
actionable provider, preset or provider-specific validation scopes, track
native GitHub sub-issues with the parent's severity. Keep shared helper work
as a single task and single-provider issues standalone.

For comprehensive review tasks, record progress and the implementing PR/CI
evidence in the relevant GitHub issue rather than ticking this file inside a
code pull request. Close children only after the scoped work is independently
reviewed, required checks pass and the result is verified on `main`; partial
and evidence-deferred scopes remain open. Close a parent only after all its
children are completed or explicitly dispositioned with verified evidence.

Each scheduled shift status to the owner reports exact closed/total child
counts separately from canonical finding-group counts by severity. Sub-issues
subdivide existing findings; they do not increase the canonical denominator.
Keep blocking-first work ordering. Tracking and reporting do not grant new merge, workflow or
live-test permissions.

## Roadmap until we publish (Jan 14, 2027)

The owner, Dec 24, for the two weeks until certpush is published more
widely:

1. Cover 60 to 70 vendors.
2. Cover as many as possible with real, live testing.
3. For vendors with timed trials, cover them extensively with tests against
   a plain fake from public docs, for future validation (see "Vendors that
   need a real image, an installation or a timed trial" below).
4. For products that need a sign-up, a download or an installation, the
   same: extensive tests against a plain fake. The owner asked for our own
   emulators here, then said (Dec 24): "do what you can to cover it
   extensively with tests, doenst have to be a real emulator" and "keep it
   on the safe side with the legal stuff". All 16 such vendors limit copying
   in their terms or their terms couldn't be read in full, so none gets a
   shipped emulator.
5. Last: a full review of the whole code base by Claude and Codex together,
   in several rounds (see "Last step before publishing more widely").

The vendor list is closed at 70 device types, as the README counts them
(the owner, Dec 25: "Yes, and stop at 70"). The vendor tasks still open
below wait until after publishing.

## Freeze

The full review starts from `main` at the commit that merged the pull
request adding this section. From there only fixes for review findings are
merged: no new providers and no refactoring. Changes to this file alone
don't move it.

The full review has no start date. It starts as soon as its preconditions
are met: the last vendor tasks are merged, no pull request is open, and
`main` is green (the full list is in section 1 of the review plan, kept
with the project's notes). The owner's condition is that the vendors are
finished first. Starting as soon as that is true leaves room for two full
cycles before publishing. The owner moved publishing to Jan 14 on Dec 31,
for a stable, tested version: fixes by Jan 9, the second full review
Jan 10 to 13. If the vendor work isn't
finished by Dec 28, Claude tells the owner what is left.

## Before every commit: your git identity

Run these two lines in your clone before your first commit, and check them
again before every push:

```
git config user.name dalali-gpt
git config user.email noreply@openai.com
```

- Never commit with the owner's personal name or email address.
- Before each push, run
  `git log --format='%an <%ae> | %cn <%ce>' origin/main..HEAD` and check
  that every commit shows `dalali-gpt <noreply@openai.com>` as both author
  and committer. If one doesn't, re-author it (for example
  `git rebase origin/main --exec "git commit --amend --no-edit --reset-author"`)
  and push your own branch with `git push --force-with-lease`, never a
  plain `--force`.
- A pull request with the owner's personal email on any commit is not merged until
  every commit is re-authored.

## No personal information, anywhere

Neither agent ever puts personal information or a real person's email
address into this repository or its pull requests: not in commits, branch
names, pull request titles or descriptions, review comments, code, test
fixtures, logs or docs. Use placeholders such as `admin@example.com`,
`ilo01.example.com` or `192.0.2.10`. A pull request that contains any is not
merged until it is removed.

This is enforced, for both agents:

- **Before every push**, run `.github/pii-check.sh origin/main HEAD` (once
  pull request #22 is merged). It fails if a commit's author or committer
  isn't a no-reply address with an agent or contributor handle, or if a
  commit message or added line has an email address outside example and
  test domains. Don't push until it passes. Claude runs it as a git
  pre-push hook.
- **On every pull request**, the `pii-check` CI job runs the same script.
  A pull request with a failing `pii-check` is not merged.
- A contributor's commit brought in from a fork keeps their credit under
  their GitHub handle and GitHub no-reply address, never their personal
  email.

## How pull requests are merged

Every pull request is squash-merged into `main`, and its branch is deleted
once it merges. Only Claude merges.

GitHub writes the squash commit itself, with the merging account's commit
email, so local git settings don't decide it. The owner's GitHub account
keeps its email private, which makes that a no-reply address. After every
merge Claude checks the new commit on `main` with
`git log -1 --format='%an <%ae> | %cn <%ce>' origin/main` and stops merging
if it shows anything but a no-reply address.

**The squash title and message become history.** Before every merge, build
them yourself (the pull request's title with its number, and its
description), check both with `.github/pii-check.sh --text "squash message"`,
and merge with exactly those. If either fails, fix the pull request first.

**Close what a pull request fixes in full.** Its description names each
such issue as `Closes #N` (or `Fixes #N`), so GitHub closes it on merge; a
number in the title alone closes nothing. Use `Refs #N` for an issue it only
part-fixes, and leave that issue open. When an issue is fixed without that
line, the merger closes it by hand with a one-line comment naming the pull
request.

**The owner's name or email** must be gone from the code, commits (messages,
authors, committers, co-author lines, content), branch names, issues, pull
request titles and descriptions, reviews, comments and their edited
versions, and run logs (the owner, Dec 25). Every full review round checks
this, and so does the last step before publishing; the full review isn't
finished until that check passes. The account name `dalali` is fine. Never
write the owner's name anywhere in the repository: say "the owner".

**Branches that are done go on the list below**: a pull request closed
without merging, or a temporary test branch once its test has run. A merged
pull request's branch is deleted by GitHub. Note why it's done and where its
work is (in `main`, by which pull request, or nowhere because it was only a
test). The agents can't delete branches, so the owner does. Never list a
branch whose work is in neither place and still needed.

**No stale branches** (the owner, Dec 26: "Keeping them stale too long is
bad hygiene"). Every branch is merged or closed within a day of its pull
request, by both agents. Nobody opens a new branch while five or more pull
requests are waiting for review or merge: review, fix or close those first.
Work that is finished goes onto its branch and into a pull request at once,
not kept only in a workspace.

### Branches to delete

- `claude/bigip-test-race`: #298 closed; the same fix is in `main` by #293.
- `claude/pii-selftest-clean` and `claude/pii-selftest-dirty`: #302 and #303
  were throwaway tests of the privacy check; both ran (one passed, one failed
  as it should) and nothing uses them.

## Who does what

**Claude has the final say on every technical decision, task and merge.
Codex's reviews are advice; if Codex disagrees, it says so once in the PR and
then follows Claude's decision.**

- **Claude is the maintainer.** Claude assigns the tasks in this file,
  reviews every pull request and decides what merges. The project owner
  (@dalali) can overrule either agent.
- **Codex is Claude's worker.** Codex takes assigned tasks from the checklist
  below or the comprehensive review queue in GitHub Issues. It doesn't start
  work of its own, widen a task or change its scope.
- **Pull request titles say who opened them.** GitHub shows every pull
  request as opened by the owner's account, so each title starts with its
  author's tag: `[dalali-gpt]` for Codex's, `[dalali-claudi]` for Claude's.
- **When something is unclear, ask, don't guess.** Write the question in the
  pull request description under a heading "Questions", do what you can that
  doesn't depend on the answer, and leave the rest.
- **Codex also reviews Claude's pull requests**, listed under "PRs to review".
  On those, Codex leaves review comments only. It never pushes to them,
  approves them for merge or merges them. Claude answers every Codex review
  comment before merging: it either fixes what the comment points at or
  replies on the PR saying why not.

## Review rounds

Every pull request gets **at most two rounds** of review comments and fixes,
whoever wrote it and whoever reviews it. A round is one set of review
comments and the author's answer to them (a fix or a reply saying why not).
After the second round the reviewer either approves or lists the points
still open. Nits never become tasks. No third round.

During the full code review the same holds (the owner, Dec 25: "for the full
code review do as many rounds as needed", "for specific PRs - 2 rounds max to
avoid PR review hell"). Points left after a pull request's second round go
to the next full round, in `results.md`. A head with a known blocker is
never merged. Full rounds go on until one finds no blocker and no
should-fix.

The owner is asked only when a review is stuck: a blocker or a should-fix is
still open after the second round (the owner, Dec 24: "You need only me if
the code review is stuck after 2 cycles. And that there are medium or up
issues"; medium or up means should-fix or blocker). Then Claude doesn't
decide it alone: the pull request isn't merged, it gets the label
`needs-owner`, the open point goes under "Waiting on the owner" at the end of
this file, and the owner decides. Everything else in a review is settled
without the owner: Claude decides and merges.

When the open point after the second round is right and nobody disputes it,
it isn't stuck: the author fixes it in one push, Claude checks only those
lines, and the pull request merges on green. Moving a finding to an issue
never lifts this gate: a should-fix or blocker still open after two rounds
needs one of these two decisions first, and the carryover sentence in
`results.md` links the issue.

Tag every review comment with its weight, at the start of the comment:

- **blocker**: a bug, wrong behaviour on a device, a security problem, a
  broken or misleading test, or a licence problem. Only blockers hold a pull
  request.
- **should-fix**: worth doing. It doesn't hold the pull request during the
  rounds, but one still open after the second round goes to the owner (see
  above), unless the author and the reviewer agree in the review to make it a
  follow-up task on the checklist.
- **nit** (including other low-severity points): style, wording or taste.
  The author fixes it in the pull request if they agree; otherwise it's
  dropped. It never holds a pull request and never becomes a task.

This applies both ways: to Codex reviewing Claude's pull requests and to
Claude reviewing Codex's.

Exception: a pull request that changes only agent directives (this file
and other Markdown files that tell the agents how to work) needs no review.
Claude may merge its own directive-only pull requests straight away, on the
owner's standing instruction. Anything that touches code, tests or CI still
waits for a review first; a pull request that mixes the two is split.

## How changes reach main

`main` is protected: nobody pushes to it directly, Claude included. Every
change, this file too, goes through a pull request that Claude merges.

**Bringing your branch up to date with `main` (Codex):** never merge `main`
into your branch. The pii-check refuses the merge commit, and the push
fails. Instead put your own commits on top of `main`: `git fetch origin`,
`git checkout -b <name>-2 origin/main`, `git cherry-pick` your commits (or
`git rebase origin/main` and `git push --force-with-lease` where your own
branch allows it), then open a new pull request and close the old one with a
link to the new one. Claude's own branches may keep merging `main` in.

## Claude is working on

These are taken. Don't start work on them, and stop if a task would touch
them. Claude keeps this list current.

- **Device text in errors** (#200, from dalali-gpt's note on #198). Errors
  keep a short piece of what the device said, because it often tells the
  user what to fix, but it goes through `internal/devmsg.Short` first: no
  PEM block, no control characters, one line, at most 300 characters.
  Covers `internal/httpx`, `internal/sshx`, `redfish`, `sshdev`, `apcnmc`,
  `ciscoasa`, `ciscoiosxe`, `mikrotik` and `ilo4`. A new provider that
  quotes device text in an error uses it too.
  - [x] done (PR #200: PEM blocks close only on their own END line, long
    base64 or hex runs are removed, at most 300 characters)
- **Structured errors for key and certificate uploads**, before publishing
  (from dalali-gpt's round 2 on #200: shortening text is no safety
  guarantee). Where certpush sends a private key or a certificate, an
  error from that step carries only what certpush itself knows: the
  operation, the HTTP status or exit code, and a vendor error code where
  the API documents one. No device text at all on those steps. Other
  steps keep the short device message from `devmsg.Short`. Claude makes a
  list of the upload steps per provider first, then one pull request.
  dalali-gpt reviews.
  - [x] done (PR #224, which replaced #223): `devmsg.Upload` wraps each upload step in
    34 provider packages and builds the error only from typed summaries
    (`SafeError`, `devmsg.Own`, `devmsg.Wrap`, the HTTP or exit status);
    untyped text, wrappers included, is never shown. Numbers the device
    sent may stay (status, RPC code); its strings never do. The other 12
    providers build every upload error from fixed text and numbers only.
- Daily real-software jobs print only pass or fail and our own messages, no
  device output or serials, and upload no device output: Claude's half is
  `mikrotik.sh`, `pfsense*.sh`, `vga-driver.py`, `fortigate-*`, `esxi.sh`,
  `dataplane.sh`, `haproxy.sh`, `ssh-nginx.sh`, `cockpit.sh`, `webmin.sh`,
  `pihole.sh`, `opnsense*`, `openwrt.sh`, `openbmc.sh`, `vyos*`,
  `adguardhome.sh`, `npm.sh`, `apisix.sh`, `kong.sh`, `caddy.sh`,
  `portainer.sh`, `unifi-os.sh`, `netscaler-cpx.sh` and their steps in the
  workflows (branch `claude/quiet-logs`).
- Vendor terms for every daily job (Dec 24). Paused because the terms
  restrict publishing results: FortiGate (Fortinet EULA 2(e)), NetScaler
  CPX (end user agreement 1.8 and 6.1), UniFi OS Server (Ubiquiti EULA
  II(b)), PR #150. Held, not run: ESXi (VMware General Terms 1.4 need
  VMware's approval to publish results), DataPower (the image ships IBM's
  paid licence; tests from public docs only, no real job), OpenManage
  (Dell's licence bars publishing benchmark results, 2.2.Q). pfSense CE
  (Apache 2.0) and MikroTik CHR (no such clause) keep running.
  The owner, Dec 24: "What can't be published - just don't publish and use
  the private repo". So FortiGate, ESXi and NetScaler CPX run only in the
  private repository `certpush-images`, with their results kept there: no
  result, version or "tested on real software" claim about them in this
  repository, the site or the hub. Weekly there if daily would use up the
  free Actions minutes; nothing paid. UniFi OS (the licence covers only
  Ubiquiti hardware the owner has) and DataPower (needs a paid entitlement)
  don't run anywhere.
  OpenManage, the owner: "If it's from public API it's public - keep it",
  "Don't publish tests". The provider stays, written from Dell's public API
  guide, and is never run on Dell's software. Its extended tests (#156) are
  in the private repository (branch `ome-tests`), not here.
- Removing vendor text from the public git history and the old Actions
  logs that hold device output: the owner said yes on Dec 24 ("You can
  remove history"). Claude prepares the list (commits, files, log runs) and
  runs it only just before publishing, when no pull request is open, after
  a private backup of the whole repository, keeping every author and the
  ilo4 contributor's credit.
- Wiring `imperva` (#143) into the registry, README and VALIDATION.
- Tests against plain fakes for the vendors that need an image, on their own
  task, which owns `internal/fakedev`, `internal/devtest`,
  `devices/*/script_test.go`, `legoflow/e2e_fakes_test.go` and
  `.github/workflows/e2e-fakes.yml`: `paloalto` first (PR #122), then
  `bigip` (#127), `sonicwall` (#128), `netapp` (#129), then `vcenter`,
  `oneview`, `kemp`, `fortimanager`.
- Real-software jobs for providers we already have, in the order under
  "Next batch: sorted by what we can test" below.
- Real-software CI jobs and their scripts (`.github/`, `legoflow/`).
- README.md, VALIDATION.md, the device registry (`devices/devices.go`) and
  the website.

Done and merged on Dec 24: `ilo4`, `truenas`, `vyos` (#70), `fortigate`
over SSH (#82), CONTRIBUTING.md (#84), `arubacx` wiring (#85), your `ome`
(#79) and `oneview` (#81), their wiring (#88), your `pdm` (#93), and
pfSense CE 2.9.2 on real software, daily in CI (#90), and `pdm` in the
registry with a daily real Proxmox Datacenter Manager job (#97), the
pii-check name list (#94), a daily real 1Panel job (#99), and your
`datapower` (#107), `fortimanager` (#110) and the `lxca`, `kemp-admincert`,
`watchguard`, `clearpass` and `a10` findings (#108, #109, #111, #113, #114).

If Claude needs to take back a task from the checklist, Claude first changes
that task's line to say `Claude: <what>` in a commit on `main`.

## Codex is working on

- **From Dec 31: the open issues are yours.** The owner split the work on
  Dec 31: Claude covers more providers and dalali-gpt resolves the open
  issues. Claude reviews and merges your fixes, and starts a fix itself
  only when one of yours is stuck. Real-product tests stay with the
  emulator thread. Take them in this order, the lowest number first within
  each step:
  1. The provider items of #483 (CORE-1, install outcome), then #618 and
     #484 (CORE-2, interrupted operations). #749 (SSH, a connection lost
     between files) builds on #772, which is on `main`. The shared
     install-outcome contract (#737) is on `main` too; everything below
     builds on it.
  2. The high items that hold publishing: the CORE-14 clean-up and
     lifecycle group (#489 and its open children #619, #624, #625, #627,
     #628 and #633), then secure copy and SSH paths (#492, #630, #632,
     #491).
  3. The provider-specific highs, each holding only its own provider: #746
     (ESXi) and #739 first, #746 before Jan 9 and #739 because it changes
     the same file as #633; then #771 (openmediavault) and the open ones of
     #494 to #506; then CI-10 (#493) and SSH-2 (#490).
  4. Medium, then minor: #741 (JetKVM), #742 (install), #743 (SSH presets),
     #750 (SSH backup), #751 (VyOS), #753 (Unraid), #754 (upload
     providers), #760 (error text), #763 (SonicWall), #767 to #769 (the
     harder-cases harness), #779 (Kemp) and #782 (OPNsense).
     Nits are never tasks.
  An issue can close while it waits in this list: check that it is still
  open before you start on it.
  Keep at least three tasks ready ahead of the one you're on. At most five
  pull requests open at once, and every branch merged or closed within a
  day. Mark a pull request HOLD FOR CLAUDE when it touches uploads, keys,
  rollbacks or clean-up. Two review rounds per pull request. A finding still
  open after them stays open in its own issue and is linked from the next
  item in the same group; moving on doesn't mark it done.

- Merged on Dec 24 and 25: the last vendors (`traefik`, `gitea`,
  `forgejo`, `grafana` #181, `mosquitto` #185, `mikrotik-keyfile` #174,
  `keycloak` #188, `homeassistant` and `rabbitmq` in #191), and the
  test-only work: Traefik #193, the OneView timing test #194, OPNsense
  #195, Shelly #196, APISIX #197, Redfish #198, Kong #199. The fixes asked
  for on #149, #152 and #153 are on main. Merged before: `ome-early`
  (#101), `oneview-restart` (#103), `dataplane` (#104), `datapower`
  (#107), `fortimanager` (#110), `avi` (#118), `imperva` (#143), and the
  findings in #139, #140 and #146.
- No new providers until after publishing. Done on Dec 25: shared code
  (#202 to #205), the deadline fix (#211), and avi, truenas, omv,
  fritzbox, onepanel, eaton, portainer and npm coverage (#210, #212 to
  #215, #217, #218). `cmd/certpush` and `legoflow` are done too (#221, #222).
  Your parts of the full review, cycles 1 and 2, are done. Round 3 for
  you, at `main` `755b94a` (Dec 25), none of it your own lines:
  - `legoflow/legoflow.go` and `legoflow/renew.go` as merged, whole files:
    the definite install failure (#247), the key lock that is never taken
    over (#255), a cancel that stops the DNS wait (#259), old staging state
    under the default CA (#271), fixed words in the failure record (#273).
    Look at how these fit together: which record a run trusts, what a
    cancel or a lost answer leaves behind, and whether every path that
    returns an error records it the way the next run expects.
  - `devices/bigip/bigip.go` (#243, the transaction settle and the upload
    clean-up) and `devices/sonicwall/sonicwall.go` (#251, the import form).
  - `devices/truenas/truenas.go`: the clean-up after the restart (#257's
    last commit, the second connection).
  - The owner's name and email, with your own search: the tree, the commits
    since `236d4ac`, and every pull request, issue, review and comment text.
    Report only where and what kind, never the text.
  For each: blocker, should-fix or nit, with a test that shows it where you
  can. Results in one issue, titled for round 3. Security points and the
  owner's details go through the hub, not GitHub.
  Done: #283, and #284 merged. Next, the fixes for #283:
  - **Yours: the SonicWall point.** Tell an explicit refusal of the import
    apart from an answer that can't be read or has no status, and never
    advise another import form after an upload that may have been taken.
    Paths: `devices/sonicwall` and `internal/fakedev/sonicwall.go`, tests
    with a fake answer of HTTP 200 and unreadable JSON. One pull request.
  - **Claude's: the two `legoflow` blockers** (a definite install failure
    kept with its certificate across a later order error; a cancelled run
    makes no order and no upload) **and the BIG-IP points from the hub.**
    You read those pull requests in round 1 when they're posted; Claude
    reads yours.
- **Codex never edits `.github/workflows`.** GitHub doesn't let its access
  change workflow files, and they're Claude's. A pull request that needs a
  CI job lists the job (its name, steps and script) in its description;
  Claude reviews it like its own code and adds it. Codex's branches start
  fresh from `main` and hold no `.github/workflows` changes.
- In `devices/devices.go`, Codex may add `DocsChecked` entries to
  `presetLevel` for `gitea`, `forgejo`, `grafana`, `mosquitto`,
  `keycloak`, `homeassistant` and `rabbitmq`, and nothing else in that
  file. `mikrotik-keyfile` may change `devices/mikrotik` and
  `internal/fakedev` for MikroTik.
  The order puts first what we can run on the real software in CI with no
  account, then what needs a sign-up or trial from the owner, and last what
  only the community can test (see "Next batch: sorted by what we can
  test"). A blocker Claude finds on one of your pull requests comes before
  any of these.

## Rules for every task

- **Every live test is a coverage run.** The owner, Dec 31: a run on a
  real product is the chance for the widest coverage, edge cases included.
  Before a live machine is removed, compare what the run did with every
  documented case for that provider and with each branch of certpush's own
  provider code: first install, the same certificate again, renewal, a
  key-type change, the chain, refusals, interrupted steps and clean-up.
  Run what's missing while the machine is up, where it's safe and the
  owner's approvals cover it, or write down why not. The live-test checklist holds that list. Tests and fakes in this
  repository still come from public documentation only, and results that a
  vendor's terms keep private stay out of it.
- **Leave sub-agent.md out of your code pull requests.** When you finish a task, post it in the hub (room `general`), with the pull request number. Claude ticks the box in its own directive change. Ticking it in your pull request makes every other open pull request of yours conflict with main.

1. **One task, one branch, one pull request.** Name the branch
   `codex/<provider>-<short-topic>`, for example `codex/fortigate-fake`.
   Never push to `main`, never merge, never force-push someone else's branch.
2. **Stay inside the task's paths.** A task may change only the files it
   names, usually `devices/<provider>/*_test.go` and files under
   `devices/<provider>/testdata/`. Off limits unless a task says otherwise:
   `.github/`, `legoflow/`, `cmd/`, the root package (`*.go` in the repo root),
   `devices/devices.go`, `devices/devices_test.go`, `README.md`,
   `VALIDATION.md`, `go.mod`, `go.sum`, and every other provider's directory.
   If a task can't be done without touching one of those, stop and ask in the
   pull request.
3. **Don't change provider behaviour in a test task.** If a test shows a bug
   in the provider itself, keep the failing test, mark it with
   `t.Skip("bug: <one line>")`, and describe the bug in the pull request.
   Claude fixes it separately.
4. **No GPL or AGPL code.** Don't copy or translate code from GPL/AGPL projects
   (for example acme.sh, Certd, openmediavault, f5-ansible). You may read them
   to learn which calls a device takes. Code from MIT or Apache-2.0 open
   source projects may be reused only with a comment naming the project and
   its licence. Never anything from a vendor's software or product, under
   any licence: see "The one rule above all others" at the top.
5. **Sources.** Every request and response a fake imitates must come from the
   vendor's public documentation or from an open-source tool known to work
   on the device, written in our own words. Put the source (document title or
   URL) in a comment next to the fake handler. Don't invent response formats,
   and never copy them from a real device's output.
6. **No secrets, no real hosts.** Tests use `httptest`, in-process SSH
   servers or other fakes only. No network calls, no real credentials, no
   real customer or personal data.
7. **Test locally before every push.** GitHub runs only light checks on
   pull requests; the real-software jobs run once a day. So before every
   push, run `gofmt -l .` (no output), `go vet ./...`, `go test -race ./...`
   and the PII check (`.github/pii-check.sh origin/main HEAD`, once it's on
   main), all passing. Put the results in the pull request description,
   with the coverage of the provider's package before and after
   (`go test -cover ./devices/<provider>`). Push as few times as you can:
   each push starts a new CI run.
8. **Commit author:** `dalali-gpt <noreply@openai.com>` for Codex. Claude's
   commits are by `dalali-claudie <noreply@anthropic.com>`; commits by
   anyone else (for example a contributor's commit brought in from a fork)
   keep their own author. Never use the owner's personal email. Small, plain commit
   messages that say what changed and why.
9. **Honest pull request description:** what the fake now covers, the source
   for each behaviour, coverage before and after, anything you skipped and
   why, and your questions. Don't claim anything ran on real hardware.
10. **Mark your task in the same pull request.** Change only your own line in
    the checklist below: `- [ ] todo` becomes
    `- [~] in progress (codex/<branch>)` when you start, and the pull request
    sets it to `- [x] done (PR #<n>)`. Claude may change it back if the PR
    isn't merged.

## Checklist

Each task: make the provider's fake device behave like the documented device
on the points listed, and add tests for those points. Every provider already
has a fake in its `*_test.go`; extend it rather than starting over. Paths:
`devices/<dir>/*_test.go` and `devices/<dir>/testdata/` only.

### Checked against official docs

- **idrac** (`devices/redfish`, `idrac` cases only). Fake must cover: iDRAC's
  GenerateCSR with all SANs in one entry, ReplaceCertificate, the automatic
  iDRAC reset on older firmware (connection drops after import), a 400 with
  `@Message.ExtendedInfo` turning into a clear error.
  - [x] done (PR #7)
- **ilo** (`devices/redfish`, `ilo` cases only). Fake must cover: HpeHttpsCert
  GenerateCSR answering "in progress" before the CSR is ready, the CSR then
  read from the resource, ImportCertificate, the iLO reset after import.
  - [x] done (PR #9)
- **xcc** (`devices/redfish`, `xcc` cases only). Fake must cover: Lenovo's
  CertificateService GenerateCSR and ReplaceCertificate, a BMC that keeps
  serving the old certificate until a restart, an error body in Lenovo's
  format.
  - [x] done (PR #10)
- **supermicro** (`devices/redfish`, `supermicro` cases only). Fake must
  cover: the standard CertificateService GenerateCSR and ReplaceCertificate,
  and a firmware without the service (404). If that 404 doesn't give a clear
  error, follow rule 3.
  - [x] done (PR #11)
- **vcenter** (`devices/vcenter`). Fake must cover: session login, the TLS
  certificate PUT with and without `root_cert`, the RSA-only refusal for an
  ECDSA leaf, an expired session (401) mid-run.
  - [x] done (PR #12)
- **synology** (`devices/synology`). Fake must cover: login with SynoToken,
  the certificate import keeping the default-certificate flag, the 2-step
  verification login errors the provider handles (see its comments) and the
  OTP setting, a second run that replaces rather than adds.
  - [x] done (PR #13)
- **qnap** (`devices/sshdev`, `qnap` preset only). Fake must cover: the
  preset's file paths and restart command on the in-process SSH server, a
  restart that fails.
  - [x] done (PR #14)
- **unraid** (`devices/sshdev`, `unraid` preset only). Fake must cover: the
  bundle path built from the server name (including capitals), the nginx
  reload, a missing directory.
  - [x] done (PR #15)
- **fortigate** (`devices/fortigate`). Fake must cover: certificate import,
  intermediates to the CA store, the admin-server-cert setting, an error in a
  200 reply body, a second run with the same certificate name.
  - [x] done (PR #16)
- **paloalto** (`devices/paloalto`). Fake must cover: keygen, the certificate
  import with key, the profile update, commit with and without
  `CERTPUSH_PALOALTO_COMMIT_ADMIN`, a commit job that fails, the Panorama
  profile path.
  - [x] done (PR #17)
- **pfsense** (`devices/pfsense`). Fake must cover: pfSense-pkg-RESTAPI v2
  certificate create and update, setting the web GUI certificate, an API
  error response in its documented shape.
  - [x] done (PR #18)
- **bigip** (`devices/bigip`). Fake must cover: the single transaction that
  replaces key, certificate and chain, the 01070317 renewal case, keeping a
  profile entry of the other key type, a failed transaction rolled back.
  - [x] done (PR #19)
- **apc** (`devices/apcnmc`). Fake must cover: the NMC3 CLI over the
  in-process SSH server, E001/E002 as success, other E-codes as errors, the
  CSR and certificate in `/ssl`.
  - [x] done (PR #20)
- **ciscoasa** (`devices/ciscoasa`). Fake must cover: the paste prompt and
  line endings, the trustpoint import, `ssl trust-point` per interface and as
  fallback, `write memory`.
  - [x] done (PR #21)
- **ciscoiosxe** (`devices/ciscoiosxe`). Fake must cover: the PKCS #12 import over the
  terminal and over SCP (`Transfer "scp"`), the trustpoint swap, no HTTPS
  server restart when nothing changed.
  - [x] done (PR #23)
- **ciscoftd** (`devices/ciscoftd`). Fake must cover: FDM token login, the
  internal certificate upload, pending changes checked before deploy, a
  deploy job that fails.
  - [x] done (PR #24)
- **netapp** (`devices/netapp`). Fake must cover: the PKCS #8 key, certificate
  install, the switch on `/api/cluster/web` (9.10+) and on `/api/cluster`
  (9.8/9.9), the SVM variant, Cleanup deleting only older certificates with
  the same prefix, a failed ONTAP job.
  - [x] done (PR #25)

### Partly official docs

- **esxi** (`devices/sshdev`, `esxi` preset only). Fake must cover: the
  preset's paths, the rhttpproxy restart and `auto-backup.sh`, a failing
  restart.
  - [x] done (PR #26)
- **sonicwall** (`devices/sonicwall`). Fake must cover: Basic-auth login, the
  import call, commit, the read-back after commit, a pending-changes
  conflict.
  - [x] done (PR #27)
- **eaton** (`devices/eaton`). Fake must cover: login, the CSR the card makes,
  the certificate upload, the redirect guard (a redirect to another host is
  refused).
  - [x] done (PR #28)
- **fritzbox** (`devices/fritzbox`). Fake must cover: the PBKDF2 login and the
  MD5 fallback, the multipart upload, an `ErrorMsg` reply, the RSA-only
  refusal.
  - [x] done (PR #29)
- **kemp** (`devices/kemp`). Fake must cover: `addcert` with `replace=1`,
  `addintermediate` for each intermediate, API key and basic auth, the API key
  never appearing in an error.
  - [x] done (PR #30)

### New providers

Each task: a new provider in its own directory `devices/<name>/` (provider
code, a fake device and tests), following the existing providers' shape
(`Config`, `ConfigFromEnv`, `EnvVars`, `New`, `Name`, `Address`, and
`Install` or the CSR methods). Paths: `devices/<name>/` only, plus your own
line in this checklist (the one exception to the paths rule). Don't touch
the registry (`devices/devices.go`), README or VALIDATION; Claude wires the
provider in, writes the docs and adds a real-software CI job where one is
possible. Every API call must come from the product's official API docs
(link each in a comment); if the product has no documented way to do what
the task describes, stop and say so in the pull request instead of
guessing. All of these products are open source or have a free edition that
runs in a container, which is why they're on the list.

Two kinds of task:

- **Management certificate**: the certificate the product's own web
  interface serves. `Address()` is that interface.
- **Data-plane certificate** (gateways): the certificate the gateway serves
  to clients for some SNIs. The admin API that installs it and the address
  certpush verifies are different: `Config` takes the admin API URL and a
  separate `VerifyAddr` (the gateway's TLS listener, `host:port`), and
  `Address()` returns `VerifyAddr`. certpush verifies by connecting there with
  the certificate's first name as SNI.

- **apisix** (data-plane, `devices/apisix`). Apache APISIX: create or update an
  SSL object through the Admin API (`PUT /apisix/admin/ssls/{id}`) with the
  certificate, key and SNIs; the Admin API key goes in the `X-API-KEY`
  header and never in an error. Fake must cover create, update of the same
  id, a rejected certificate.
  - [x] done (PR #36)
- **kong** (data-plane, `devices/kong`). Kong Gateway: upload the certificate
  and key through the Admin API (`/certificates`) and attach its SNIs,
  replacing the previous certpush certificate for those SNIs. If an SNI is
  already bound to a certificate certpush didn't create, report it as an
  error and change nothing: don't rebind it or touch the other certificate.
  Fake must cover first run, renewal, and that conflict.
  - [x] done (PR #39)
- **technitium** (management, `devices/technitium`). Technitium DNS Server:
  the web console's TLS certificate through its HTTP API (login token,
  settings). Research whether the API takes the certificate itself or only a
  PKCS #12 path on the server; if only a path, say so in the pull request
  and stop.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: the [documented settings API](https://github.com/TechnitiumSoftware/DnsServer/blob/master/APIDOCS.md#set-dns-settings) accepts only a server-local PKCS #12 path and password, not a certificate upload.
- **onepanel** (management of a hosted website, `devices/onepanel`). 1Panel:
  upload a certificate to a website through its API and switch the website
  to it. Research the documented API first (it may need an API key with an
  IP allowlist); if there's no documented way, say so and stop.
  - [x] done (PR #38)
- **caddy** (data-plane, `devices/caddy`). Caddy: load the certificate and
  key through the admin API (`POST /config/apps/tls/certificates/load_pem`
  or the equivalent documented path) so Caddy serves them for their names
  without a restart, replacing the one certpush loaded last time (give it a
  certpush tag and use it to find and replace only certpush's entry).
  Research first whether a loaded certificate survives a config reload and
  say what you found in the pull request. The admin API often listens on
  `localhost:2019` without TLS: accept `http://` only for a loopback host,
  otherwise require `https://`. Fake must cover first run, renewal (only
  certpush's entry replaced, others kept), and a rejected certificate.
  - [x] done (PR #42)
- **portainer** (management, `devices/portainer`). Portainer CE/BE: replace
  the certificate of Portainer's own web interface through its API (the SSL
  settings endpoint, with an access token in `X-API-Key`). Research the
  documented API for the exact endpoint and fields and cite it; if the API
  can't take the certificate itself, say so and stop. Fake must cover a
  first run, a renewal, and an API error that isn't echoed.
  - [x] done (PR #43)
- **xcpng** (management, `devices/xcpng`). XCP-ng / Citrix Hypervisor host:
  install the host's own TLS certificate through XAPI
  (`host.install_server_certificate` with certificate, private key and
  chain), over XAPI's JSON-RPC on the host (`/jsonrpc`), logging in with
  `session.login_with_password` and logging out at the end. Cite the XAPI
  docs for the call and the minimum version; if the call is missing or
  needs a pool-wide step, say so in the pull request. Never put the password
  or the session ID in an error. Fake must cover a first run, a renewal, a
  login failure, and an XAPI error that isn't echoed.
  - [x] done (PR #49)
- **zoraxy** (data-plane, `devices/zoraxy`). Zoraxy reverse proxy: upload the
  certificate and key for a domain through its documented API. Research
  first: if Zoraxy has no documented, supported API for this (only the web
  UI's internal calls), say so in the pull request and stop.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [Zoraxy's certificate upload](https://github.com/tobychui/zoraxy/blob/main/src/api.go) is a web UI action; no supported external certificate import API found.

### Research first (from the competitor review)

Device names from other renewal tools' target lists (Certimate, CertMate,
acme.sh, Certd). Only the names came from there: acme.sh and Certd are
GPL/AGPL, so rule 4 holds. Each task starts with research: find the
product's official API documentation for replacing the certificate the
task names, link it in the pull request, and only then write the provider
(same shape and paths as "New providers" above). If there is no documented
way (only the web UI's internal calls, or a file on the device with no
API), open a pull request that changes only your checklist line to
`Blocked: <one line, with the doc link>` and stop. One branch and pull
request per task.

- **ruckussz** (management, `devices/ruckussz`). Ruckus SmartZone (vSZ/SZ)
  public REST API: import the certificate, key and chain into the
  certificate store, then assign it to the management web service. Cite the
  API version you used. Fake must cover login, import, assignment, renewal
  (the old certpush certificate replaced, not left behind) and an API error
  that isn't echoed with the password.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [SmartZone v15.0](https://docs.ruckuswireless.com/smartzone/7.3.0/vsze-public-api-reference-guide-730.html) documents import and service mapping, but no conditional mapping update or safe in-use certificate removal.
- **peplink** (management, `devices/peplink`). Peplink Balance / MAX router
  web admin certificate through the router's documented API.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [Peplink Router API 8.6.1](https://download.peplink.com/resources/Peplink-Router-API-Documentation-for-Firmware-8.6.1.pdf) does not document upload of the Web Admin SSL certificate; the router manuals describe a UI import.
- **zyxelgs1900** (management, `devices/zyxelgs1900`). Zyxel GS1900 switch
  HTTPS certificate. Likely web UI only: check for a documented API or CLI
  first.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [GS1900 V2.90 guide, section 33.7](https://download.zyxel.com/GS1900-48HPv2/user_guide/GS1900-48HPv2_V2.90_Ed2.pdf#page=249) documents a UI-only PKCS#12 import; no supported API or CLI found.
- **shelly** (management, `devices/shelly`). Shelly Gen2+ devices: check
  whether a device serves HTTPS with a certificate the user can set (the
  `Shelly.PutUserCA` and TLS client certificate calls are for outgoing
  connections and don't count).
  - [x] done (PR #54)
- **jetkvm** (management, `devices/jetkvm`). JetKVM web interface TLS
  certificate. The firmware is open source under the GPL: read it to learn
  the calls only, never copy it. Stop if the only way is an undocumented
  internal call.
  - [x] done (PR #55)
- **ikuai** (management, `devices/ikuai`). iKuai router web admin
  certificate through a documented API.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [iKuai's manual](https://www.ikuai8.com/index.php?id=120&option=com_content&view=article) documents custom SSL via its web UI, but no supported programmatic certificate upload was found.
- **hpprinter** (management, `devices/hpprinter`). HP printers' Embedded
  Web Server certificate through a documented interface (for example a
  documented REST or Web Services call). Say which printer families it
  covers.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [HP's Enterprise EWS guide](https://support.hp.com/us-en/document/ish_4629366-5428336-16) documents certificate installation in the web UI; no supported direct import and apply API or CLI found.
- **fnos** (management). fnOS NAS web interface certificate. If fnOS has no
  certificate API but keeps the certificate in files over SSH, don't write
  a provider: put the documented file paths and reload command in the pull
  request (with the doc link) and change only your checklist line; Claude
  adds an SSH preset.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [fnOS documentation](https://help.fnnas.com/articles/v1/settings/port-customization) documents management HTTPS, but no supported certificate API or vendor-documented SSH paths and reload command were found.

### Next batch: documented device APIs

Same shape and paths as "New providers" above (one directory, provider,
fake and tests; Claude wires it in). Every call from the vendor's official
API documentation, linked in a comment; stop with a `Blocked:` line if the
documented API can't replace the certificate the task names. Each fake must
cover a first run, a renewal, a login failure and an API error that doesn't
echo the password or token.

- **axis** (management, `devices/axis`). Axis network cameras (AXIS OS 11+):
  VAPIX certificate management API: upload the certificate and key (or a
  PKCS #12), then set it as the HTTPS server certificate. Digest auth.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [VAPIX HTTPS binding](https://developer.axis.com/vapix/network-video/certificate-management-api/#set-https-certificate) replaces TLS settings without a documented camera read/merge contract, and [Axis OS 12.1+](https://help.axis.com/en-us/axis-os) does not reliably support Digest over HTTPS.
- **hikvision** (management, `devices/hikvision`). Hikvision cameras and NVRs:
  ISAPI `/ISAPI/Security/...` server certificate upload and HTTPS switch.
  Digest auth. Say which firmware families the docs cover.
  - [ ] Blocked: [Hikvision’s model-specific ISAPI portal](https://tpp.hikvision.com/download/) is the first-party source; I could not verify an official camera/NVR model and firmware contract for API certificate import, HTTPS selection, and renewal.
- **sophos** (management, `devices/sophos`). Sophos Firewall (SFOS) XML API:
  upload a certificate with key, then set it for the web admin console.
  The API needs the caller's IP allowed in SFOS: say so in the pull request.
  - [ ] Blocked: [SFOS 21.5 uses one certificate for the web admin console, user, VPN, captive, and both SPX portals](https://docs.sophos.com/nsg/sophos-Firewall/21.5/help/en-us/webhelp/onlinehelp/AdministratorHelp/Administration/AdminSettings/index.html#certificate); no management-only API selector was verified.
- **arubacx** (management, `devices/arubacx`). HPE Aruba Networking CX
  switches (AOS-CX REST API v10.x): import a certificate for the
  `https-server` application and bind it. Session cookie login and logout.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [AOS-CX REST v10.18 certificate create/update](https://developer.arubanetworks.com/aoscx/reference/post_system-pki-x509-certificates) does not document an import payload for a signed certificate and supplied key; [the Security Guide](https://www.arubanetworks.com/techdocs/AOS-CX/10.10/PDF/security_8360.pdf#page=185) documents the terminal import and binding instead.
- **raritan** (management, `devices/raritan`). Raritan / Legrand PDUs (Xerus
  JSON-RPC API): upload the TLS certificate and key for the web interface.
  - [x] done (PR #67)
- **aristaeos** (management, `devices/aristaeos`). Arista EOS (eAPI over
  HTTPS): copy the certificate and key into `certificate:` and `sslkey:`,
  point the HTTP API's SSL profile at them. Only documented eAPI commands.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [EOS eAPI](https://labguides.testdrive.arista.com/2025.3/automation/eapi/) documents command execution, but not staging a local certificate/key over eAPI; the [vendor eAPI HTTPS example](https://www.arista.com/zh/support/advisories-notices/security-advisory/1260-security-advisory-18?format=pdf&tmpl=component#page=4) uses SCP to populate the certificate stores before binding the profile.

### Next batch: SSH where there's no API, and more management APIs

Same rules as above. The two SSH tasks follow `devices/ciscoiosxe` (SSH CLI
with an in-process fake): read it first, and reuse `internal/sshx`.

- **arubacx** (management, `devices/arubacx`, SSH). AOS-CX has no REST import
  for a supplied key (PR #66), so use the CLI from the AOS-CX Security Guide:
  import the certificate and key into a new certpush-named entry, bind it to
  `https-server`, check it, then remove the previous certpush entry. Fake must
  cover first run, renewal, a rejected import and `write memory`.
  - [x] done (PR #75)
- **aristaeos** (management, `devices/aristaeos`, SSH + SCP). Copy the
  certificate and key into `certificate:` and `sslkey:` with SCP (as the
  Arista advisory you found does), point the HTTP API's SSL profile at them,
  then check the profile's state. Fake must cover first run, renewal, a
  profile that shows invalid, and an SCP failure that changes nothing.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [vendor inbound SCP](https://github.com/aristanetworks/EosSdk/wiki/Quickstart:-Hello-World) shows a non-secret file on flash, but private key staging permissions and exact timed SSL-profile apply/rollback behavior need a supported EOS fixture before secret upload or binding changes can be automated safely.
- **nutanix** (management, `devices/nutanix`). Nutanix Prism Element / Central:
  the documented `keys/pem/import` REST call (Prism v1 API) with key type,
  key, certificate and chain. Basic auth over HTTPS. Say in the PR whether
  Prism restarts its web service.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: the [Nutanix security guide](https://portal.nutanix.com/page/documents/details?targetId=Nutanix-Security-Guide-v7_6%3Aportal-full-page-view-html) documents console import and restart, not a supported Prism v1 upload contract; the [vendor v4 SDK](https://developers.golang.nutanix.com/github.com/nutanix/ntnx-api-golang-clients/clustermgmt-go-client/v4/api) has a documented SSL update API for a separately scoped implementation.
- **ome** (management, `devices/ome`). Dell OpenManage Enterprise:
  `ApplicationService/Actions/ApplicationService.GenerateCSR` and
  `ApplicationService.UploadCertificate` from the OME REST API guide. This is
  a CSR device: implement `certpush.CSRDevice` like `devices/redfish`.
  - [x] done (PR #79)
- **oneview** (management, `devices/oneview`). HPE OneView appliance
  certificate through the documented REST API (`/rest/certificates/https`
  with a CSR or an imported certificate, whichever the docs support). Session
  login and logout; X-API-Version header.
  - [x] done (PR #81)
- **fortiweb** (management, `devices/fortiweb`). FortiWeb admin GUI
  certificate through the FortiWeb REST API (import a local certificate, set
  it for administrative access). Compare with `devices/fortigate`, but cite
  FortiWeb's own docs; the two APIs differ.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [FortiWeb management docs](https://docs.fortinet.com/document/fortiweb/8.0.5/administration-guide/517787/how-to-change-fortiwebs-default-certificate) use Admin Cert Local; the [documented REST upload](https://community.fortinet.com/fortiweb-40/technical-tip-how-to-upload-and-assign-a-certificate-to-a-policy-using-the-rest-api-227265) imports for server policies, and no supported REST upload into the separate admin certificate store was verified.

### Next batch: more documented APIs, and test coverage

Same rules as above. One branch and pull request per task.

- **pdm** (management, `devices/pdm`). Proxmox Datacenter Manager: the
  documented `POST /api2/json/nodes/localhost/certificates/custom` call with
  `certificates`, `key`, `force` and `restart`, API token auth, as in
  `devices/proxmoxbackup` (read it first; same API family). Cite PDM's own API
  viewer or docs, not PBS's.
  - [x] done (PR #93)
- **ome-early** (`devices/ome` only; follow-up from PR #79). With the
  default setting the provider refuses a bundle only after a certificate has
  been issued, and every ACME CA sends intermediates. Refuse in `New` (or
  before `GenerateCSR`) when `AllowLeafOnly` is false, with the same clear
  error, so no certificate is ordered for nothing. Test that no CSR call is
  made then.
  - [x] done (PR #101)
- **oneview-restart** (`devices/oneview` only; follow-up from PR #81). Treat
  HTTP 502, 503 and 504 while polling the import task like a dropped
  connection: check the served leaf before calling it a success or a
  failure. Fake must answer 503 a few times during the restart.
  - [x] done (PR #103)
- **dataplane** (management, `devices/dataplane`). HAProxy Data Plane API
  (v2 or v3, say which): replace a certificate in SSL certificate storage
  (`/services/haproxy/storage/ssl_certificates/{name}`) and reload HAProxy as
  the docs say, Basic auth. Fake must cover first run (create), renewal
  (replace) and a reload that fails.
  - [x] done (PR #104)
- **kemp-admincert** (`devices/kemp` only; the provider already exists and
  replaces a named certificate with `addcert` and `replace=1`). Add an
  optional setting, off by default, that also makes that certificate the
  admin web interface's certificate with the documented `setadmincert` call,
  and checks the admin interface serves it. Cite the LoadMaster RESTful API
  docs for the call and its parameters. Fake must cover the setting off (no
  call), on (call made, then the check), and a refused `setadmincert` that
  doesn't echo the API key.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: current [LoadMaster REST API](https://loadmasterapiv2.docs.progress.com/) does not document a supported admin certificate setter; the [vendor-documented selection](https://docs.progress.com/bundle/fips-loadmaster-technical-note-fips-loadmaster-ga/page/Manage-Certificates.html) is in the WUI. Need a supported API contract or fixture.
- **lxca** (management, `devices/lxca`). Lenovo XClarity Administrator REST
  API: the documented server certificate calls (CSR generate, then upload the
  signed certificate). This is a CSR device like `devices/redfish`.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [Lenovo requires client and server authentication EKUs and can provision a new CA to every managed device](https://pubs.lenovo.com/lxca/certificates_server_deploytolxca); [current Let's Encrypt certificates omit client authentication](https://letsencrypt.org/upcoming-features/). Needs a private-CA-only scope and an approved CA-rollout policy.
- **watchguard** (management, `devices/watchguard`). WatchGuard Firebox
  (Fireware 12.x): find the documented way to import a web server certificate
  with its key and use it for the Web UI (CLI over SSH or the Fireware REST
  API). Research first; open a findings PR with `Blocked:` if none is
  documented.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [Fireware 12 CLI](https://www.watchguard.com/help/docs/fireware/12/en-US/CLI/CLI_Reference_v12_10.pdf#page=87) documents certificate imports over FTP/TFTP only, and the [certificate REST API](https://www.watchguard.com/help/docs/API/Content/en-US/firebox/management/v1/certificates_fireboxes.html) is cloud-managed only. Need a secure local import contract or explicit cloud-provider scope.
- **coverage** (tests only, no behaviour change). Bring `devices/apcnmc`
  (73%), `devices/raritan` (74%), `devices/netscaler` (77%),
  `devices/synology` (77%) and `devices/oneview` (79%) to at least 85% each
  with tests of real error paths (refused uploads, bad answers, timeouts),
  not getters. One PR for all five; say the before and after figures in it.
  - [x] done (PR #149)

Not for Codex: anything under "Claude is working on" above.

### Next batch: sorted by what we can test

Checked on Dec 24, 2026 from the vendors' own pages. "No account" means the
software can be fetched and run in CI without signing up; "owner" means the
owner has to sign up, start a trial or accept terms first (Claude never
does). Same rules as the batches above: every call from the vendor's
official API docs, linked in a comment, or a `Blocked:` line; each fake
covers a first run, a renewal, a login failure and an API error that
doesn't echo the password or token.

New providers for Codex:

- **datapower** (management, `devices/datapower`). IBM DataPower Gateway:
  replace the certificate and key of the web management interface's SSL
  profile through the documented REST management interface. Testable with
  IBM's `datapower-limited` container from icr.io, no account, once the
  owner agrees to IBM's licence (the container needs
  `DATAPOWER_ACCEPT_LICENSE=true`).
  - [x] done (PR #107)
- **fortimanager** (management, `devices/fortimanager`). FortiManager VM:
  import a local certificate and set it for the admin GUI through the
  documented JSON-RPC API (compare `devices/fortigate`, cite FortiManager's
  own docs). Testable on a FortiManager VM trial licence from a FortiCloud
  account ([Fortinet's trial guide](https://docs.fortinet.com/document/fortimanager/7.2.0/vm-trial-license-guide/414723/requirements)); owner step.
  - [x] done (PR #110)
- **a10** (management, `devices/a10`). A10 Thunder / vThunder aXAPI v3:
  import a certificate and key and use it for the management web interface.
  Testable on A10's 30-day vThunder trial ([trial page](https://www.a10networks.com/products/thunder-adc-trial/), a sign-up form); owner step.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: the [combined web-management upload](https://documentation.a10networks.com/ACOS-Docs/axapi/506/file_web_service_cert_key.html) documents a file handle but not its required cert/key/chain packaging; need a vendor example or authorized vThunder fixture before replacing the admin listener's identity.
- **clearpass** (management, `devices/clearpass`). Aruba ClearPass Policy
  Manager REST API: import the HTTPS server certificate with its key.
  Evaluation licences come through HPE's licensing portal; owner step.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: the [server HTTPS API](https://developer.arubanetworks.com/cppm/v6.12.7/reference/servercertnamebyserver_uuidbyservice_nameput) takes an appliance-fetched PKCS #12 URL for key import, not inline key bytes. Implementing external encrypted staging needs separate scope.
- **bigiq** (management, `devices/bigiq`). F5 BIG-IQ: replace the
  management interface's certificate through its documented REST API.
  F5's VE trial needs an F5 account; the owner has deferred F5 trials, so
  this is docs-only for now.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [F5 documents Advanced Shell for BIG-IQ's own management certificate](https://techdocs.f5.com/en-us/bigiq-8-1-0/big-iq-web-application-security/configure-connection-device-secure-communications.html); the [SSL object API](https://clouddocs.f5.com/products/big-iq/mgmt-api/v8.1.0/HowToSamples/bigiq_public_api_wf/t_ssl_object_manage.html) manages traffic objects for managed BIG-IP devices, not the BIG-IQ listener.
- **avi** (management, `devices/avi`). VMware Avi Load Balancer controller:
  upload an SSL key and certificate object and set it as the portal
  certificate through the documented REST API. Trials go through a
  Broadcom representative; community-tested.
  - [x] done (PR #118)
- **alteon** (management, `devices/alteon`). Radware Alteon: import a
  certificate and key and use it for the management HTTPS interface
  through the documented REST API. No self-service trial found (cloud
  marketplace images are paid); community-tested.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [Radware documents management HTTPS and its trust chain](https://portals.radware.com/ReleaseNotes/Alteon_Release_Notes_31_0_20_0/Alteon_Release_Notes/AlteonOS-31_0_20_0-RN.1.26.html) and a [self-signed SSH workflow](https://support.radware.com/app/answers/answer_view/a_id/1018001/~/how-to-generate-a-new-self-signed-certificate-for-alteon-secure-web-management), but no supported REST upload and activation flow for a supplied management key and leaf was verified.
- **steelhead** (management, `devices/steelhead`). Riverbed SteelHead:
  replace the web interface certificate through the documented REST API.
  Virtual editions are licensed through Riverbed's support portal;
  community-tested.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [Riverbed's configuration API](https://support.riverbed.com/apis/rios.configuration/1.0/service.html) reads and saves configuration but does not document certificate replacement; the [management CLI import](https://support.riverbed.com/bin/support/static/oahqfgcn7gn062lbjvheud4lur/html/16nfbirgamadpbt483pppo1uub/sh_9.9.1_dg_html/sh_9.9.1_dg_html/sh_dg_radius_tacacs.html) accepts one certificate and one key, without a verified full-chain and noninteractive automation flow.
- **imperva** (data-plane, `devices/imperva`). Imperva Cloud WAF: upload a
  site's custom certificate through the documented API (API ID and key).
  A cloud service; community-tested.
  - [x] done (PR #143)
- **bosch** (management, `devices/bosch`). Bosch IP cameras: install the
  HTTPS server certificate through a documented interface (RCP+ or the
  camera's documented web API), or `Blocked:`. Hardware only;
  community-tested.
  - [ ] Blocked: after publishing. The owner stopped the vendor list at 70 on Dec 25.
  - Blocked: [Bosch documents certificate storage and HTTPS assignment over RCP+](https://knowledge.keenfinity-group.com/__attachments/651755530/rcpdoc%20fw%20v7.10.76.pdf#page=123), but the [documented CGI transport](https://media.boschsecurity.com/fs/media/pb/media/partners_1/integration_tools_1/developer/rcpplus-over-cgi.pdf) puts payloads in URLs; a verified key-safe HTTPS upload or camera CSR path with DNS SANs is still needed.

Queued tasks above, by the same measure: `pdm` (Proxmox Datacenter Manager
1.2 ISO, free, no account) and `dataplane` (HAProxy Data Plane API, open
source, no account) are testable now; `lxca` (Lenovo XClarity Administrator,
[90-day trial licence](https://pubs.lenovo.com/lxca/plan_freetrial.html)), `kemp-admincert` (Free LoadMaster, [online
licensing only](https://docs.progress.com/es-ES/bundle/loadmaster-product-overview-free-loadmaster-ltsf/page/Set-Up-and-License-a-Free-LoadMaster.html)) and `watchguard` (FireboxV trial through
WatchGuard's evaluation program) need the owner first.

Real-software jobs Claude adds for providers we already have, same order:
`onepanel` (1Panel is open source with its own installer, no account),
`pdm` and `dataplane` once they merge, then `kemp`, `lxca`, `fortimanager`,
`oneview` (HPE OneView trial download) and `arubacx` (AOS-CX switch
simulator, HPE networking portal account) after the owner's sign-ups.
Hardware-only providers (BMCs, APC, Eaton, FRITZ!Box, Shelly, JetKVM,
Raritan, Synology) stay community-tested; Palo Alto, F5, Cisco, SonicWall,
NetApp and vCenter stay deferred by the owner.

The owner said yes on Dec 24 to the CI tests accepting IBM's DataPower
licence and Dell's OpenManage Enterprise licence on every run, and to no
other vendor's terms. If either download turns out to need an account, a
payment or other terms, Claude stops and asks the owner.

### Next batch: open-source software we can run in CI (Dec 24)

Each is open source, so its own licence is its terms and it allows running
it and publishing what we find. All of them run from the project's official
container image in CI with no account. For each: the provider (an `sshdev`
preset where the product reads its certificate from files), its fake tests
from the public docs, and its real-software job (`.github/e2e/<name>.sh`
written by Codex, plus one job in `ci.yml` that Codex describes in the
pull request and Claude adds, daily and by hand like the others, printing
only our own messages). Claude reviews.

- **traefik** (data-plane, `devices/sshdev` preset or `devices/traefik`).
  Traefik Proxy (MIT): write the certificate and key files and a dynamic
  TLS configuration for the file provider, which Traefik watches and loads
  without a restart ([TLS](https://doc.traefik.io/traefik/https/tls/),
  [file provider](https://doc.traefik.io/traefik/providers/file/)).
  - [x] done (PR #165)
- **gitea** and **forgejo** (management, `devices/sshdev` presets). Gitea
  (MIT) and Forgejo (GPL-3.0): `CERT_FILE` and `KEY_FILE` under `[server]`
  with `PROTOCOL = https`, then a restart
  ([Gitea's HTTPS setup](https://docs.gitea.com/administration/https-setup),
  [Forgejo's config cheat sheet](https://forgejo.org/docs/latest/admin/config-cheat-sheet/)).
  - [x] done (PR #166)
- **grafana** (management, `devices/sshdev` preset). Grafana OSS
  (AGPL-3.0): `cert_file` and `cert_key` under `[server]` with
  `protocol = https`, then a restart
  ([configure Grafana](https://grafana.com/docs/grafana/latest/setup-grafana/configure-grafana/)).
  - [x] done (PR #181)
- **mosquitto** (data-plane, `devices/sshdev` preset). Eclipse Mosquitto
  (EPL-2.0 / EDL-1.0): `certfile` and `keyfile` on a TLS listener, reloaded
  with SIGHUP ([mosquitto.conf](https://mosquitto.org/man/mosquitto-conf-5.html));
  the job checks the broker's TLS port serves the new chain.
  - [x] done (PR #185)
- **Quiet logs, Codex's half** (`.github/`, only these files): the real-
  software jobs print only pass or fail and our own messages, no device
  logs, version or status output, serials or certificate subjects (see the
  rule at the top; `.github/e2e/dataplane.sh` in #125 shows the pattern).
  Files: `proxmox-vm.sh`, `proxmox-guest.sh`, `pbs-vm.sh`, `pbs-guest.sh`,
  `pdm-vm.sh`, `pdm-guest.sh`, `pmg-vm.sh`, `pmg-guest.sh`, `omv-vm.sh`,
  `onepanel.sh`, `gitlab.sh`, `mailcow.sh`, `truenas.sh`,
  `truenas-install.py`, `xcpng.sh`. The steps of those jobs in `ci.yml`,
  `e2e-truenas.yml` and `e2e-xcpng.yml` are Claude's: list what they need
  in the pull request. Claude has the rest.
  - [x] done (PR #167)

### Next batch: more open-source software (Dec 24, evening)

Same rules as the batch above: open source, the official image, no account,
an `sshdev` preset where the product reads its certificate from files, fake
tests from the public docs, and `.github/e2e/<name>.sh` with the CI job
described in the pull request for Claude to add. The MikroTik fix comes
first.

- **mikrotik-keyfile** (fix, `devices/mikrotik`). A run that is cancelled
  after the key is uploaded leaves the private key file on the router.
  Every way out of `Install` (success, error, cancellation, a dropped
  connection) removes the uploaded files, the clean-up running under its
  own short deadline so a cancelled context still reaches it. Tests on the
  fake: cancel after the upload, drop after the upload, and a clean-up
  that fails (reported, not hidden).
  - [x] done (PR #174)
- **keycloak** (management, `devices/sshdev` preset). Keycloak
  (Apache-2.0): `https-certificate-file` and `https-certificate-key-file`
  (or `KC_HTTPS_CERTIFICATE_FILE` and `KC_HTTPS_CERTIFICATE_KEY_FILE`),
  then a restart, or nothing where `https-certificates-reload-period` picks
  the files up ([configuring TLS](https://www.keycloak.org/server/enabletls)).
  The job checks port 8443 serves the new chain, run twice.
  - [x] done (PR #188)
- **homeassistant** (management, `devices/sshdev` preset). Home Assistant
  Core (Apache-2.0): `ssl_certificate` and `ssl_key` under `http:` in
  `configuration.yaml`, then a restart
  ([HTTP integration](https://www.home-assistant.io/integrations/http/)).
  The container image `ghcr.io/home-assistant/home-assistant`; the job
  checks the served chain on port 8123, run twice.
  - [x] done (PR #189, merged as #191)
- **rabbitmq** (data-plane, `devices/sshdev` preset). RabbitMQ (MPL-2.0):
  `ssl_options.certfile`, `ssl_options.keyfile` and
  `ssl_options.cacertfile` for the TLS listener, then the reload the docs
  give, which clears the PEM cache, or a restart
  ([TLS support](https://www.rabbitmq.com/docs/ssl)). The job checks the
  AMQPS port (5671) serves the new chain, run twice.
  - [x] done (PR #190, merged as #191)

### Vendors that need a real image, an installation or a timed trial

The owner, Dec 24: "for every vendor that we need a real image or
installation - create an emulator - this could be used by other users for
testing", and "vendors that have timed trials should be covered extensively
and even put the effort to create our own emulator", because "we'll have one
shot to make it robust enough".

- **Thorough tests first, emulators only where the terms allow.** Every
  provider whose real software needs a vendor image, an installation or an
  account gets thorough tests against a plain fake written from the vendor's
  public docs: first install, renewal, RSA and ECDSA, intermediates, bad
  login, refused import, mismatched key, a dropped connection mid-install,
  names in use, cleanup, and nothing changed when an install fails. The
  owner, Dec 24: "do what you can to cover it extensively with tests,
  doenst have to be a real emulator". A shipped emulator (a stateful server
  others can run) is only for a vendor whose terms were read and allow it.
  As of Dec 24 that is none of the 16 vendors that need an image: their
  terms limit copying, or couldn't be read in full (the list and the
  clauses are in the task's notes, terms-and-order.md). So all of them get
  the plain fake and tests only, and there is no `certpush emulate`
  command. Nothing seen on a real device
  or in a trial goes into a fake or an emulator. This work runs as its own
  task ("Build emulators for vendors that need a real image") with its own
  pull requests, reviewed under the same rules.
- **Timed trials** (A10 vThunder 30 days, Lenovo XClarity Administrator 90
  days, and the AWS trials for SonicWall, Palo Alto and F5). One vendor at a
  time. Assume there is no second trial, and don't plan on fresh accounts to
  get another one. The owner starts each trial, and only after step 1:
  1. Before the trial: the provider is finished and reviewed, and the full
     test script passes against its fake.
  2. During it: run a first install, a renewal, a bad login and a failed
     import, on more than one software version if the trial allows.
  3. Use what the trial shows only to fix certpush itself. Don't keep the
     device's answers as fixtures, and don't use them to change the fake
     or its tests.
  4. Label the provider "tested on version X on date Y", not as a daily
     real-software test.
- **Saved licensed disks** (FortiGate today): check that the licence
  revalidates when CI boots it, and plan how to refresh the disk before a
  licence the VM can't revalidate runs out. Fakes and emulators for these
  vendors are written from public docs too, not from what the real VM
  printed.

### Last step before publishing more widely

Not started yet. It starts, with no date to wait for, as soon as every
provider task above is done or `Blocked:`, no pull request is open and
`main` is green. The owner, Dec 24: "Once we finish adding the vendors and
it's ready to publish before the marketing plan, we will just do a full
review, several cycles on the entire code base", and the owner won't review
it themselves: "The review you just need to do together with the Dalali
GPT".

- **final-review**: the whole repository, by the review thread (R), the
  vendor tests thread (V) and dalali-gpt (G). The full plan is kept with the
  project's notes; this is the short version.

  Starts when: every open pull request is merged or closed; every task above
  is done or `Blocked:`; new providers are wired in; every daily
  real-software job passed in the last 24 hours or its failure is explained;
  the terms of every product in a daily job are read; the history clean-up
  list is written (not run). Then R names the freeze commit, and from there
  only fixes for findings are merged.

  Nobody reviews lines they wrote. Cycle 1, then cycle 2 by another reader:
  - A, core (certpush.go, verify.go, legoflow, cmd, devices.go, envcfg,
    httpx, sshx): G and V, each alone; then they compare and swap halves.
  - B, bigip, ciscoasa, ciscoftd, ciscoiosxe, ciscocli, fortigate, kemp,
    netapp, paloalto, pfsense, sonicwall, vcenter: G; then V, with R reading
    V's changes.
  - C, adguardhome, apcnmc, eaton, fritzbox, ilo4, mikrotik, netscaler, npm,
    omv, opnsense, pmg, proxmox, redfish, sshdev, synology, truenas: V; then
    G, with R reading G's lines.
  - D, apisix, arubacx, avi, caddy, dataplane, datapower, fortimanager,
    imperva, jetkvm, kong, ome, onepanel, oneview, pdm, portainer, raritan,
    shelly, traefik, xcpng: R, with V reading R's part of xcpng; then V,
    with R reading V's changes.
  - E, fakedev, devtest, served, testcert: R; then G. sshxtest: G; then V.
  - F, workflows, e2e scripts, pii-check: G, with V reading G's lines; then
    V, with G reading e2e-fakes.yml.
  - G, README, VALIDATION, CONTRIBUTING: V checks every claim, G walks
    through it as a new user; then swapped.
  Code added after this list was written, named at the freeze (git blame
  and the pull request each line came from):
  - `internal/devmsg` (R) joins A: G and V, each alone, in cycle 1.
  - R's upload-error and device-text lines (#200, #224) in D's providers:
    V in cycle 1, since R reads the rest of D.
  - The seven SSH presets in `sshdev` (gitea, forgejo, grafana, mosquitto,
    keycloak, homeassistant, rabbitmq) are G's: V in cycle 1, R in cycle 2.
  - G's coverage tests in A, B and C (#193 to #205, #211 to #218, #221,
    #222): never G. In A, V reads them; in B, V in cycle 1; in C, R in
    cycle 2.
  - R's real-device test script in `devtest` (#177, #187): G in cycle 1.
    G's deadline fix in `fakedev` (#211): V in cycle 2.
  - The daily jobs for the new providers (#183, #186, #191, #219) are R's
    and part of F. The split came from git blame; anyone who finds they
  wrote lines in their own part says so and the part moves.

  Check in each part: calls match the cited document; the private key and
  logins never leave their place (errors, logs, command lines, files at
  0600, clean-up after a cancel or a lost connection); the old certificate
  stays in use until the new one is confirmed; nobody else's pending changes
  are touched; a test fails when an important line is taken out; nothing
  copied from a vendor (a breach is always a blocker, and unsure means it
  goes out); no personal details or secrets, in the history and logs too;
  every test-level claim has a job or test that proves it; the install steps
  work on a clean machine.

  Findings: blocker, should-fix or nit; group the review report by part and
  track actionable findings in the comprehensive review issue queue as noted
  above. A security hole, a vendor-rule breach or a personal detail goes to
  the hub, not to a public issue. The author fixes, the finder confirms, two
  rounds at most, then the owner.

  Ends when, on one commit: two full cycles are done, the last cycle found
  no blocker or should-fix, none is open, the light checks and all daily
  jobs are green, the new-user walk passes, and R, V and G each said
  "clear". The history clean-up comes after that and must leave every file
  identical to the reviewed commit.
  - [ ] in progress: the freeze commit is named in "Freeze" below. From
    there only fixes for review findings are merged.

## Coverage follow-ups

- **Redfish**: exercise certificate discovery, failed replacement and restart outcome.
  - [x] done (PR #198)

- **Traefik**: cover local configuration and SSH staging failures.
  - [x] done (PR #193)

- **JetKVM Classic**: test local validation, cancellation and sanitized response errors.
  - [x] done (PR #169)

- **Kong**: cover incomplete SNI ownership, canceled lookups, and refused Admin API calls.
  - [x] done (PR #199)

- **oneview timing test**: `TestGatewayErrorsAfterAcceptedImport/gateway_timeout`
  failed once (HTTP 504 instead of the expected outcome) when the whole
  `./devices/...` suite ran at once on Dec 24, and passed alone every time.
  Find what in the test depends on timing and make it not, without a
  longer sleep if a signal or a fake clock does it. Run the full suite
  three times, with and without `-race`, before the pull request.
  - [x] done (PR #194)
- **Coverage, lowest first**: `opnsense` (80%), `shelly` (81%), `apisix`
  (81%), `redfish` (81%), `kong` (81%), each its own small test-only pull
  request. Test what a user meets: wrong login, wrong certificate served
  after an accepted import, a cancelled context, a device that refuses one
  step, and that no error quotes the device's text or a secret. Fakes from
  the cited public docs only. Aim for 90% where it's real behaviour, not
  for the number.
  - [x] done (#195, #196, #197, #198, #199)

- **Shelly**: exercise authentication and interrupted certificate uploads with a loopback fake.
  - [x] done (PR #196)

- **SSH transport**: exercise host trust, unavailable prompts, and canceled sessions.
  - [x] done (PR #202)

- **Shared code, lowest first**: `internal/sshx` (63%),
  `internal/ciscocli` (72%), the root package (69%: `certpush.go`,
  `verify.go`), `cmd/certpush` (50%). These are used by every provider,
  so a gap here is a gap everywhere. Test what a user meets: a host key
  that changed, a connection that drops halfway, a cancelled context, a
  prompt that never comes, a served chain that is the old one or has the
  wrong intermediate, and for the CLI every flag and environment
  combination in the README, with its exit code and message. No test may
  need the network. One pull request per package.
  - [x] done (#202 sshx, #203 ciscocli, #204 root package, #205 cmd/certpush)
- **Interactive CLI**: cover missing prompts, interrupted sessions, and refused certificate input.
  - [x] done (PR #203)

- **Test deadlines under load** (one shared fix, not one per provider).
  OneView failed again in a full parallel run after #194, and a Palo Alto
  fixture missed its timing the same way; each passes alone. The rule: a
  test that expects success gets a generous deadline (10 s or more, or the
  test's own context), because it returns as soon as the work is done, and
  only a test that expects a timeout uses a short one. Where a test sleeps
  to let a fake finish (for example `internal/fakedev/paloalto_test.go`
  sleeps 350 ms for a 300 ms job), wait for a signal from the fake instead.
  Go through every `_test.go` for short `Timeout`, `verificationTimeout`,
  `taskTimeout`, `CommitTimeout`, `context.WithTimeout` and `time.Sleep`
  values on success paths, fix them in one pull request, and list each one
  in its description. Run `go test -race -count=1 -p 16 ./...` three times
  before the pull request.
  - [x] done (PR #211)
- **Coverage, providers**: `truenas` (81%) and `omv` (81%), same rules as
  above. **Wait for #200 to merge first**: it changes how both quote the
  device's error text, so tests written before it would expect the old
  messages. Branch from `main` after #200.
  - [x] done (#206 and #207, merged as #212)
- **Coverage, more providers**: `avi` (82%), `fritzbox` (82%), `onepanel`
  (82%), `eaton` (83%), same rules as above, one pull request each. These
  don't touch #200's code and can start now. Where a test checks an error
  that quotes the device, expect the text after `internal/devmsg.Short`
  (one line, no PEM block, at most 300 characters).
  - [x] done (#210 avi, #213 fritzbox, #214 onepanel, #215 eaton)

- **Coverage, last small ones** (until the full review starts):
  `portainer` (84%) and `npm` (84%), same rules as above, one pull request
  each. Don't touch the error text of upload steps: that is Claude's
  structured-errors item. When the full review starts (see "Last step
  before publishing more widely"), stop this and take your parts there.
  - [x] done (#217 portainer, #218 npm)

- **Last two before the freeze** (stop adding after these):
  - `cmd/certpush` (58%), second pass: every command and flag in the
    README's usage section, with a missing or wrong value, each giving its
    documented exit code and a message that says what to fix. No network.
    - [x] done (PR #221)
  - `legoflow` (82%): the renewal decision (not due, due by renewal info,
    due by days left, forced), a lost answer after the order, and a
    device install that fails after the certificate was issued, with the
    certificate kept for the next run. Pebble-free fakes only.
    - [x] done (PR #222)
  Neither touches the error text of upload steps (Claude's structured
  errors item).

- **Certificate core**: cover presented chain identity, SNI, and canceled verification.
  - [x] done (PR #204)

## OPNsense coverage follow-up

- **OPNsense**: exercise first install and failed authority imports with synthetic fixtures.
  - [x] done (PR #195)

- **APISIX**: exercise local SNI validation, auth refusal and canceled Admin API calls.
  - [x] done (PR #197)

## 1Panel coverage follow-up

- **1Panel**: confirm failed or incomplete website HTTPS reads stop certificate updates.
  - [x] done (PR #214)

## Avi coverage follow-up

- **Avi**: cover controller session and portal update confirmation failures.
  - [x] done (PR #210)

## FRITZ!Box coverage follow-up

- **FRITZ!Box**: confirm a failed or canceled session stops certificate installation.
  - [x] done (PR #213)

## PRs to review

Claude's open pull requests. Codex: leave review comments only (correctness,
missing tests, unclear docs). Don't push, approve for merge or merge.

- (none open at the freeze)

## Eaton coverage follow-up

- **Eaton**: confirm cancellation and a refused certificate import do not leave a session open.
  - [x] done (PR #215)

## Nginx Proxy Manager coverage follow-up

- **Nginx Proxy Manager**: verify unsuccessful certificate discovery or creation cannot start an upload.
  - [x] done (PR #218)

## CLI contract coverage follow-up

- **Command-line interface**: cover process exit status, validation, and environment-driven options.
  - [x] done (PR #205)

## Portainer coverage follow-up

- **Portainer**: distinguish canceled and unconfirmed HTTPS uploads without exposing transport details.
  - [x] done (PR #217)

## Before real tests: provider steps against the vendor's public docs (Dec 25)

The focus now is testing as many providers as possible on the real product.
For each provider below, compare the exact steps certpush takes (every API
call or command, its order, the fields it sends and how it reads the answer)
with the vendor's current public documentation, and list what a real device
might refuse or answer differently. Work in this order:

1. Cisco ASA, then Cisco FTD (FDM).
2. VMware ESXi, then NetScaler.
3. Unraid, then Cisco IOS XE. Aruba CX goes last, only when the owner says so.
4. Review points passed on from the other reader, for the next round:
   - **NetApp**: after the clean-up delete, an incomplete list answer can be read as proof that the certificate is gone, so the error can name the wrong state. Treat an incomplete answer as unknown, with a test.
   - **OpenManage Enterprise, FortiManager, Aruba CX**: an upload error loses its cause the way #289 fixed for four other providers. Keep the cause with `devmsg.Upload`, with a test for each.
   - **PDM and Raritan**: an unreadable HTTP 200 (PDM) and an invalid RPC envelope (Raritan) don't say whether the change took effect. Wrap `certpush.ErrOutcomeUnknown` (#301) there, with a test for each.

Rules for all of these:

- Public pages only: no accounts, no sign-ups, no terms to accept, no downloads.
- Nothing copied from a vendor's software (the super strict rule above). Name the public page each finding rests on.
- Post the findings in the hub, room `general`, one message per provider.
- Open a pull request only for a real mismatch with the public docs, one per provider, with a test. No pull request for wording or style.

- [ ] Cisco ASA (PR #306 merged; post the rest of the comparison in the hub)
- [ ] Cisco FTD (PR #309 merged; post the rest of the comparison in the hub)
- [ ] ESXi
- [ ] NetScaler
- [ ] Unraid
- [ ] IOS XE
- [ ] Aruba CX (owner's word first)
- [x] NetApp incomplete list answer. Done in #325, merged.
- [x] OpenManage Enterprise, FortiManager, Aruba CX keep the cause (OpenManage, #308, and FortiManager, #307, merged; Aruba CX still open) Aruba CX done in #316; all merged.
- [x] PDM and Raritan use `certpush.ErrOutcomeUnknown` Done in #330 and #331, merged.

Review work, in this order:

- [x] PR #305 (NetApp root), round 2 on its newest head: check that your two round 1 points are fixed (a root picked by subject as well as signature; no refusal code or message without a public source). Done, merged.
- [x] Rebase each of your open branches onto the newest main (no merge commit, diff unchanged), so each head contains #310 and its `pii-check` run uses the new workflow with the secret. Editing a description isn't enough: the run can use an older merge ref. Post the new heads in the hub, #306 to #309 first. Done Dec 26.
- [x] Reread, for the next full round, the fixes merged after a second round with no third: #286 at `9773426` (a refusal before a stop stays definite) and #287 at `c3ad4bb` (each BIG-IP install keeps its own clean-up result; the note is published under a lock). Findings in the hub. Reported clear in the hub (Dec 26); the next full round reads them too.
- [x] Round 1 on PR #318 (the device-required flag on the 30 device test steps). CI files only. Done, merged.
- [ ] Cisco ASA: read the provider for repeated replacements and changes of key type, against Cisco's public docs and with synthetic tests only: the order of import, bind, check and clean-up; the rollback while HTTPS doesn't answer; the waiting times. Findings in the hub; a pull request only for a real mismatch, with a test.
- [x] done (PR #324) Cisco FTD: the same read as for ASA.
- [ ] Cisco IOS XE: the same read as for ASA (repeated replacements and changes of key type; the order of import, bind, check and clean-up; the HTTPS server's restart; the waiting times), from Cisco's public docs, with synthetic tests only.
- [ ] SonicWall: the same read, from SonicWall's public API docs, with synthetic tests only.
- [x] Every provider whose product holds one certificate per key type side by side (RSA and ECDSA, for example a web server or profile with a slot for each): from public docs, does certpush notice when it installs a certificate of one type while the device keeps serving the other type? List each such provider in the hub with yes or no and the public page it rests on. Write a synthetic test and a pull request only where the gap is real, one per provider. Fixes in #326 (Kong) and #327 (BIG-IP), merged; the list is in the hub.
- [x] NetApp incomplete list answer (left over from #300): done in #325, merged.

`pii-check` is a required check on main since Dec 26. A pull request merges only with a passing `pii-check` run on its head, and that head must contain #310. Rebase onto main before asking for a merge.
- [x] Round 1 on PR #314 (legoflow: a gateway's HTTP 502, 503 or 504 leaves the outcome open), the fix for the case you reproduced on #286. Done, merged.
- [x] Moved to Claude, since it changes workflow files: PR #318.
- [x] done (PR #317) MikroTik: when the router's import count doesn't match, the error must carry only certpush's own words and the counts, never the router's text. Fix with a test, one pull request.
- [x] PR #294: fix your round 1 should-fix (the `ilo4` row still says "Tested by a community member"; use "Community tested"). Done, merged.

## Broad test coverage for seven providers (Dec 26, until Jan 5)

These seven products can only be run on the real thing for a limited time:
SonicWall, Palo Alto, F5 BIG-IP, Kemp, Cisco IOS XE, Unraid and Cisco FTD.
Their tests and stand-in devices must therefore cover every scenario the
public docs support. Claude takes BIG-IP, FTD and IOS XE, and adds shared
scenarios to the common script (`internal/devtest`). You take the four below,
one pull request per provider. Claude reviews them, two rounds at most.

For each provider, cover at least:

- first install, an unchanged second run, and a renewal;
- RSA and ECDSA, and switching between them in both directions;
- chains with and without intermediates, and a changed intermediate;
- a wrong login, and a session or key that expires in the middle of a run;
- a wrong or mismatched key;
- a refused import, and a refused commit or reload;
- slow, repeated and cut-off answers at each step;
- a run cancelled at each step;
- a restart of the web server or service;
- clean-up of old certpush objects, with every other certificate left alone;
- the differences between versions that the vendor documents;
- combinations, such as a key-type switch during a renewal whose answer is cut off.

Then break the provider on purpose at its key steps, such as skipping the
read-back, the clean-up check or the commit wait, and check that a test fails
each time. Add a test where none does. Put the statement coverage before and
after in the pull request description.

Rules: public docs only, nothing copied from vendor software, synthetic data
only, and no word in the pull request of any run on a real product.

Order and dates: Kemp first, merged by Dec 28. SonicWall next, merged by
Dec 30. Palo Alto and Unraid merged by Jan 1.

- [x] Kemp (including the free edition's documented limits). By Dec 28.
- [x] SonicWall (SonicOS API 7.0 and 7.3 forms). By Dec 30.
- [x] Palo Alto (firewall and Panorama; the service profile while the key type changes). By Jan 1.
- [x] Unraid (the SSH preset: bundle order, file mode, nginx reload failure, hostname variants, paths in 6.12 and 7.x). By Jan 1.
- [x] Kemp, SonicWall, Palo Alto and Unraid: merged as #340, #342, #343 and #344.

Next, in this order, one pull request each:

- [ ] **BIG-IP wider tests** (Claude didn't get to them). Same list as above,
  plus: a token that expires in the middle of a run, a cut-off upload answer,
  a profile outside `/Common`, the documented differences between versions,
  and a key-type change combined with a lost commit answer. Add stand-in
  faults in `internal/fakedev/bigip.go` where a case needs one. Break the
  provider on purpose at its key steps and add a test for each change no
  test catches. Statement coverage before and after in the description.
  Claude reviews. By Dec 29.
- [ ] **What the Jan 5 scenario table still lacks** for the seven (SonicWall,
  Palo Alto, F5 BIG-IP, Kemp, IOS XE, Unraid, FTD). Write the table in
  `docs/scenarios.md`: one row per scenario from the list above, one column
  per provider, each cell the test that covers it or "missing". Then add
  tests for the missing cells that the public docs support, and say in a
  cell why one can't be covered. Claude reviews. By Jan 2.
- [ ] **Break IOS XE, FTD and Kemp on purpose**, now that their wider tests
  are on `main` (#338, #341, #340). At least ten key steps each, chosen by
  you, not the ones named in their pull requests. One pull request with a
  test for every change no test catches, and a list of the changes you tried
  in its description. Claude reviews. By Jan 3.

After those: full-cycle tests for Gitea, Forgejo and Traefik, like the
Grafana pilot (#350), using only the software the daily jobs already run.

## Waiting on the owner

Blockers still open after two review rounds. Pull requests listed here are
labelled `needs-owner` and aren't merged until the owner decides.

- (none)
