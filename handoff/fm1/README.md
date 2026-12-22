# FINAL-MERGE1 execution

Use the [shared brief](BRIEF.md) and [delivery checks](LANES.md) with [FINALIZE2](../../FINALIZE2.md). The repository preserves the reusable tools and prompts. Board data, questions, receipts and machine state stay local.

The sole lander may use [ordered batches](ORDERED-BATCHES.md) to prepare a later candidate while a frozen parent runs its full checks. Install and test the guarded landing patch first.

[track-new](track-new) preserves the shared launcher for `ROOT/.stack/tools/track-new` (QD-2220).
It creates worktrees and links only the named repositories in FINALIZE2 §2.1. Reopening a track preserves
unrelated entries. Only a requested canonical peer link can become a worktree. Exercise launch and reopen
offline with `python3 -I -B handoff/fm1/test_track_new.py -v` using a temporary directory on Extend.
Check this executable separately from the FM1 script set. Compare the approved preimage, preserve a backup,
replace by rename in the tools directory and compare bytes and executable mode after activation.

Run from the canonical sidecar checkout.

```sh
F=../.stack/scratch/lanes/fm1
"$F/board-progress" --bar
"$F/board-progress" --audit
"$F/board-progress" --ready
"$F/board-progress" --codex
"$F/board-progress" --codex --lane 67-plans
"$F/board-progress" --codex --role lander
"$F/board-progress" --codex --role verifier
"$F/board-progress" --codex --role acceptance
"$F/board-progress" --open --launch
"$F/board-progress" --lane 67-plans
"$F/board-progress" --verify plan-m12-03
"$F/board-progress" --bar --implementation
"$F/board-progress" --bar --pipeline
"$F/board-progress" --json --pipeline
```

Each unique track counts once. Only landed and verified records advance the delivery bar. Track acceptance separately. Deferred, blocked, waiting, queued and claimed tracks remain outstanding. The audit checks every recorded revision against its receiving branch, including older batch receipts. It lists non-code outcomes separately for review. Read the status and check the supporting evidence for each of these. A failed revision check or a malformed receipt needs investigation. Report administrative closures separately from delivered features. A missing receipt is new work. A damaged receipt needs repair before assignment.

The optional `--pipeline` groups every outstanding track once. The bar and the JSON field `close` count tracks with a written handoff and exactly one queued or claimed entry. This count includes provisional handoffs awaiting parent delivery. It leaves all those tracks in the remaining total. Committed tracks have a recorded revision awaiting integration. Waiting tracks with revisions are shown separately because they can have outstanding dependencies or partial work. Review incomplete receipts before continuing. The JSON report names all members. Only the delivery audit verifies receiving branches.

## Submitting revisions

After activation, use the [lane procedure](LANES.md#delivery-and-verification) to submit the handoff and exact revisions together. For example, a prepared single-repository track can use

```sh
revision=$(git -C "$ROOT/.tracks/$track/sidecar" rev-parse --verify HEAD) &&
    "$F/land-enqueue" "$track" "$lane" "$summary" "sidecar@$revision"
```

Supply each submitted repository once, in the same order on retries. The command checks each full lowercase commit hash against the registered worktree on sc/<track> using the installed track-new helpers. It never adds linked peers. It holds the batch lock while recording queued status with done and publishing the queue entry last. A lander can claim the entry immediately.

If interrupted between writes, inspect the receipt and repeat the same command. An identical retry completes a missing entry or retains the existing queue position, claim and receipt. A landed or verified result remains final. Stop on a conflict and reconcile it with the coordinator. Never rewrite a claimed receipt to repair a submission.

Older callers can still omit revisions. That form only enqueues the handoff and requires the original separate done queued call. Until the combined command and lane instructions are released together, coordinate those two steps with the lander to avoid an intervening claim. Preserve the independent installation holds and verify the complete manifest and both lane aliases before activation.

## Continuous execution

### Codex

`board-progress --codex` prints one candidate per ready lane with the requested model, effort, task name and instructions. The command reads the board and starts no jobs. Select one lane with `--lane <id>`. Reuse the assigned worker with the required profile or pass the explicit model and effort to an authorized launch.

| Assignment | Codex profile |
|---|---|
| Local merge, acceptance, running or supervising tests, initial diagnostics and triage | `gpt-6.2-sol` at `low` |
| Implementation, debugging, repairs, tests and fixture authoring, conflict resolution | `gpt-6.3-astra` at `xhigh` |

Follow [QD-2249](LANES.md#work-ownership-qd-2249) even when installed copies still specify older profiles. In a mixed lane Astra takes ready implementation, including work available before delivery. Give the named Sol handoff to the assigned operator in the same lane. A lane with only delivery, queued work, split verification or pending checks ready goes to Sol. Keep outstanding verification with Sol after source delivery. Transfer live supervision directly and preserve every attempt.

1. Check current workers, logs and queue claims. Use one writer per track and one batch lander. Run ready independent checks and profiles concurrently under FINALIZE2 §9 (QD-2254 and QD-2259).
2. Confirm scope, file ownership, dependencies in the notes and any linked brief, and each member's actual status before writing. A grouped item can have a finished first member. Work through its remaining members. Verify handoffs and continue without waiting for their landing.
3. For a dedicated assignment select `--codex --role`. Sol handles `lander`, `server`, `android`, `verifier` and independent `acceptance`. Astra handles `fold`, `tip-0640`, `tip-0710` and `tip-1200`. The role brief is available even after delivery. Supply the exact assigned scope and use the referenced procedure where given. Check existing evidence and continue pending verification without repeating a delivery.
4. The coordinator checks questions, unresolved receipts, shard failures and live resource limits, and assigns newly released work. After a lost reply, inspect the worktree, receipts and live jobs before any further writes. Correct failures, repeat the affected checks and return to previously blocked items as evidence changes.

When no implementation remains, `--codex` can still propose a review for the current lane of a member with a valid pending landing. Check the existing worker before assigning anyone. Follow [Resume verification](LANES.md#resume-verification) on interruption or a delayed reply. Use `--json --verification` for supplemental assignments and receipts needing reconciliation. Keep those with their named owners.

A lane snapshot lists verification separately from its source items. On an idle pass the workflow checks actual ownership and evidence read-only before resuming any check. It remembers each reviewed receipt and its attempt state across board refreshes. An unchanged receipt cannot trigger another start. A named prerequisite outside that receipt can finish independently. After checking other work, the lane may observe that prerequisite once per receipt state, within the configured wait. It requires proof of a distinct release and fresh eligibility before starting. A fresh invocation rechecks current evidence. Keep the same delivery cursor, counts and acceptance requirements.

The lane workflow keeps waiting for delivery after implementation finishes. A prepared item can still
appear ready for implementation. To avoid repeating it, the workflow passes the last lane response’s
`cursor` to `board-progress --lane ID --wait-minutes 9 --after-lane CURSOR`. The board returns when
membership or dependencies change, the lane empties or the interval expires. On an unchanged response,
the workflow renews the wait quietly. It resumes each prepared item when its delivery dependencies clear.
A stalled item cannot prevent a sibling from resuming. Explicit holds and repeated discrepancies go to
the coordinator. Set the workflow argument `waitMinutes` to zero for a single readiness check.

### Implementation before delivery

QD-2121 keeps the two decisions separate. Each lane item retains all delivery dependencies in `waitFor`. The board reports inputs still needed for implementation in `implementationWaitFor`. By default, a pending predecessor with its own substantive branch changes can supply an isolated projection. Check the interface, exact source and ownership before using it. Unknown prerequisites, missing commit ancestry and holds stay blocked. An owner can specify an explicit subset of the delivery dependencies in the lane item when an interface is already available or an input must land first. Keep all original checks and refresh the board before delivery.

Both Codex and the lane adapters identify provisional work. Start implementation and focused tests during unrelated verification. Save the source, pins, results and outstanding inputs. Retain the full [lane checks](LANES.md#acceptance-checks) for acceptance and promptly queue prepared work. Pending delivery normally means waiting. Only the coordinator and sole lander can jointly confirm a [provisional ordinary handoff](LANES.md#provisional-ordinary-handoffs-qd-2167).

### Batch ready checks (QD-2248)

Follow [QD-2254 and QD-2259](../../FINALIZE2.md#parallel-acceptance-checks-qd-2254) for parallel execution.
Start independent isolated trials and broader groups concurrently. The assigned owner verifies inputs, private outputs, fixtures and real safety; routine checks do not need a separate pre-admission review. Group compatible work without delaying independent starts. A single submission can cover several
pinned checkouts if each command has its own verified inputs, working directory and output.
Preserve submitted jobs and their position.

Keep `heavy-slot` around the checks that require it and the compile gate for ordinary builds and
focused tests. Reuse a matching installed runner. Avoid nested reservations. Release any shared
resource before waiting for new inputs, another worker or a service.

Record each command, input pins, profile, selectors, logs, exit status and observed results. Collect
all failures and continue independent work while safe. Identify checks that never ran and why. Stop
on input drift or unsafe conditions. Apply the [repair cycle](LANES.md#acceptance-checks) to affected
checks. Reconcile each member against its required coverage, including skips and missing results.
For common results follow [QD-1993](LANES.md#shared-full-landcheck-qd-1993).

### Run checks in the owning Go module

Use the package's nearest `go.mod` to choose the working directory. The CLI, `smtpproof` and `mlsinterop` have their own modules. Start each check from that module in
the pinned worktree. When a command fails before Go starts any tests, check the package path,
keep the setup result and rerun the original selectors in the correct module.

For example, `TestUrHarnessCacheLonger` belongs to `cli/go.mod`. From the pinned `cli` directory
run `"$T/lowgo" test -v -count=1 -run '^TestUrHarnessCacheLonger$' .` and the same test with
`-tags sidecar_testhooks` concurrently. Use a [separate attempt](#a-check-that-outlives-the-terminal)
for each profile. Check that the fixtures use separate temporary directories. `lowgo` sets
`TMPDIR` itself, so a caller’s override cannot establish isolation.

Confirm the named test passed in each log. Keep the other [acceptance checks](LANES.md#acceptance-checks)
for the affected behavior.

For Go tests running on `js/wasm`, keep variables used only by the wrapper, such
as log paths, local to the shell. Exporting them can exhaust the launcher's space for arguments and
environment before the tests start. Preserve the required test environment.

### Search a scoped workspace path

Use explicit nonempty paths for every search (QD-2207). An empty path expansion must stop before the command can default to its working directory. Validate every path and link target first. For a read-only text search, the checkout helper accepts a pattern and one or more repository, directory or file paths.

```sh
"$ROOT/sidecar/handoff/fm1/scoped-search" -- 'acceptanceWaitFor' "$ROOT/sidecar/handoff/fm1"
```

It rejects workspace roots, blank or missing operands, protected components and aliases, including links through worktrees. It passes resolved paths to ripgrep with normal ignore rules, external configuration disabled and nested links left alone. Explicitly name an ignored file or scratch directory when needed. The helper stays in the checkout and leaves shell and host settings unchanged.

### Recover a batch (QD-2250)

The sole lander checks the journal, live work, claims and handoffs before assigning a batch. Keep
[ordered batches](ORDERED-BATCHES.md#recover-safely) on their named journal path. For an ordinary claim
match the original order and receipt hashes against `BATCH.md` and the pending and landed records.
Account for settled members through their final receipts. The rest must match the remaining claims
in order. Resume only missing steps on that batch and audit all original members. Preserve mixed,
incomplete or conflicting records for reconciliation before writing.

Validate each link and the resolved location before reading a batch record. Return its absolute
logical path under `/Users/builder/urnetwork-sidecar/.stack/scratch/<batch>/` to the workflow,
including when a checked link points to that batch on Extend. The source must be `BATCH.md`,
`verification-QD2204/pending.json` or `verification-QD2204/landed.json`. Reconcile unexpected
aliases or destinations before resuming.

The claim command reports the next free number. Use it only after establishing that a complete
group has no previous batch, including a lost reply before batch creation. Record the ordered members
and receipt hashes in the new `BATCH.md` before integrating them.

### Verify local deliveries separately

Apply [QD-2204 and QD-2205](LANES.md#local-landing-and-acceptance-qd-2204-and-qd-2205) to every prepared queue entry. Use `board-progress --bar --verification` for the live counts and `--json --verification` for named records. Board members and supplemental deliveries appear separately. Review each reconciliation warning and incomplete attempt. This read-only report leaves the queue, current statuses and delivery totals unchanged. A local landing releases ordinary source dependencies after checking receiving ancestry.

Use `acceptanceWaitFor` only for explicit acceptance dependencies. List distinct track names already in `waitFor`. A legacy `verified` status needs its recorded evidence, including receiving ancestry for any commits. A local landing needs its independent acceptance receipt. Keep `commit:REPO:REV` in `waitFor` for ancestry. To require acceptance as well, add the responsible track to both lists.

Keep one `verification-QD2204/` directory in the named batch or direct track’s scratch. Preserve immutable originals and record subsequent attempts separately.

| File | Evidence |
|---|---|
| backups.json | Per repository, before and after objects with ref, revision and tree. Use refs/fm1/qd2204/TRACK/before and /after. |
| pending.json | decision QD-2204, track, ordered members for a batch, targets by repo, backups_sha256, local_only true, verified false, original obligations under pending and the frozen input references. Direct receipts default to the named track. |
| landed.json | Same track, targets and member order, local true, verified false, receipt digest of pending.json and log digest of the batch’s land-1.log or direct track-land.log. Reconcile actual revisions with the receiving branch and board. |
| attempts/NAME/ | Preserve each original command, pinned inputs, result.json and output.log. Link the recorded coverage to the exact candidate and any corrective follow-up. Existing full evidence can be referenced by the final review. |
| accepted.json | After independent review only, record track, members, targets, receipt and landing digests, verified true, coverage summary, full review attempt name under full and every attempt under attempts with result and log SHA-256. The named review needs a terminal finished exit 0 and evidence. |

The verifier preserves each check-run result and log in a fresh attempt directory. Include previous failures, their corrective follow-ups and the final full review. For a lost reporter, retain the logs and the reconciled `incomplete` status without assigning an exit. Preserve the actual replacement evidence separately. Keep running work open.

A `launch-failed` result with exit 127 remains unsuccessful history. Repair the setup and verify
a fresh attempt. A recorded `incomplete` result with `command_active: true` stays unresolved.
Check the exact process identity, descendants, logs and guards. After confirming inactivity, keep
the original files and add `inactive.json` beside them with `command_active` false, the SHA-256
digests of `result.json` and the final `output.log` under `result` and `log`, and a nonempty `evidence`
reference to the inspection. The independent review binds this file’s digest. The original attempt
earns no credit. A later change to any of these files requires reconciliation.

After independent review, draft the receipt outside the ledger. Use the actual batch or direct track, successful full review directory name and a coverage summary referencing exact evidence.

```sh
"$F/board-progress" --draft-acceptance "$track" "$full" "$coverage" > "$fresh_review"
```

The command emits JSON only. Check the draft against every obligation, including prior failures, corrected inputs, companions, both profiles, selectors and the final pass. Only the responsible verifier publishes the reviewed file as `accepted.json` in the same ledger and confirms the result with `--json --verification`. Preserve any stale verdict separately before a replacement review. Missing, malformed or overlapping histories require reconciliation. Leave the queue and status entries unchanged.

An exit code alone cannot establish coverage. Review each obligation against the [integrated plan](LANES.md#shared-full-landcheck-qd-1993) and any distinct original or corrected inputs it requires. Preserve superseded evidence and failed attempts. Further work or receipt drift reopens verification. A named direct fix outside the board has no board members and appears only in the supplemental count.

For a direct delivery use `--verify <track>` for ancestry and `--json --verification` for acceptance.
Keep the landing outstanding until `verification.accepted` names the exact track and its independent
review matches. Leave the merge intact while checks continue. Retain an established legacy `verified`
outcome after checking its evidence and any recorded revisions.

### Reviewing a replacement check plan

Follow the [repair cycle](LANES.md#repair-cycle-qd-2201) and [pending-check procedure](LANES.md#superseded-pending-checks-qd-2202). The optional checkout script compares frozen `go-jobs.json`, `selected.json` and `by-member.json` inventories. Supply the old run directory to reconcile its command, exit, summary and log evidence.

```sh
python3 -I -B handoff/fm1/review_checks.py "$old" "$replacement" --run "$prior_run"
```

Review every changed command, new input and gap. The script recognizes expansions of anchored literal test lists and flags added fixture overlays and environment settings. Inspect other selector changes directly. An exit of zero reports inventory consistency only. Test names come from recorded Go output. Confirm each package, configuration and test against the full logs. Account separately for fixtures, other checks outside the inventory, input identities, admission and complete actual coverage. The script has no job or queue controls.

### Comparing provisional receipts

The optional checkout script `review_provisional.py` compares the lander's frozen QD-2167 JSON report and independently recorded SHA-256 with the ordinary queue and Git. Run it from sidecar with an absolute workspace root. Use the original `verify` report before submission and its `queued` successor to confirm the reservation. For a proposed ordinary claim use the queued report and append `--claim N` with the exact reviewed prefix size. This command takes shared read locks and leaves the queue unchanged.

```sh
python3 -I -B handoff/fm1/review_provisional.py --root "$ROOT" "$report" "$sha256" \
    --companion "$repo@$branch@$head" --atomic "$first,$second"
```

Repeat `--companion` for every companion ref with its full commit and `--atomic` for each required ordered set. For optional history outside `waitFor`, supply `--via "$track=$projection"` for each negative ancestry comparison. The named projection must be an observed, hash-bound TSV of repo, head and tree with verified ancestry. No alternative can satisfy a required dependency.

Keep all board waits exactly as declared. A handoff may bind additional earlier parents and an ordered peer even when the board prerequisites have landed. The checker reads the handoff's queue rows with repository pins, or its numbered member sections with source pins and both receipt and handoff hashes. A referenced owner witness must also match. The output reports unresolved board waits, earlier parents and the ordered peer separately.

For an off-board product supplement only, the lander must classify the exact member as `supplemental-product`. Supply `--supplemental-product "$member"` to match that classification. Administrative, held and dedicated direct work stays outside this comparison. A tracked supplemental source must match the member's current checkout and committed blob.

For a private multi-repo comparison, repeat `--projection "$repo@$head"` for every reviewed aggregate input. The script verifies all original history against those revisions and reconciles every negative comparison with the lander's unqualified evidence. This mode cannot be used for a claim. All outstanding waits remain open.

For prepared work awaiting individual checks, set `individual.verification_pending` to true in the reviewed QD-2167 report. Its observed receipt then binds the track, exact pins, named owner, verified false and a nonempty pending list. Carry those obligations into the landing record. A running check alone cannot substitute for the reviewed plan. All ownership, parent, FIFO, companion and status checks still apply.

The script expects the lander's reviewed `boundary`, `still_needed`, `earlier`, `paired`, `landed`, `individual`, source pins and `observed` receipt hashes. It follows unchanged earlier receipts into `done/` and verifies actual landed revisions before claim. A changed prefix or new member needs a fresh review. Keep both original reports and the evidence. The comparison always returns `authorized=false` on success. The coordinator and lander must still establish eligibility, coverage, group completeness, clean inputs and holds under [QD-2167](LANES.md#provisional-ordinary-handoffs-qd-2167).

### Progress reports

Under QD-2068, read `"$F/board-progress" --bar --verification` when counts change, a meaningful result arrives or a blocker changes. Share a concise bar with board totals, verification pending and the material change. Label provisional work separately. A failed check or a lifted hold can warrant an update even when the count stays the same.

Use `--bar --implementation` for a one-time inventory of open tracks, including those without attributable source evidence. `--json --implementation` gives each track's source and path. This read-only scan checks first-parent changes written on that member’s branch, surviving differences and active edits in its own worktrees. It recognizes source, tests, product assets and actual design deliverables. Receipts alone, preparation notes, merged prerequisites and unreviewed scratch material do not count. Inspection errors remain separate. Missing evidence calls for review, particularly with renamed branches or expired reflogs. No provisional work advances the completion bar.

For an independently reviewed companion or private artifact, pass an optional JSON file after `--implementation`. Map each track name to either `{"repo":"sidecar","commit":"<full revision>"}` or `{"path":"<relative path inside this track’s scratch directory>","sha256":"<digest>"}`. Attribute only work that belongs to that track. The report checks the commit or private content, counts each open member once and never uses this supplement to grant delivery or change dispatch.

Keep full logs and exact results on disk. Workers send short summaries and evidence paths to the coordinator. Use long interruptible waits when no independent work is ready. Resume on completion, new work or an incoming message. The optional `--watch SECONDS` is for local inspection. An unchanged observation needs no message. Continuous execution, autonomous repairs, internal reviews and acceptance checks continue throughout.

### Workflow compatibility

The standalone JavaScript adapters inherit the host model and ignore stale launch settings. The adapters request low effort for Sol operations, including recovered checks and evidence reviews, and xhigh for Astra implementation, folds and repairs. Keep provider-specific model names out of legacy Workflow arguments. Use the explicit Codex assignments above whenever the host supports model selection. If it cannot supply the requested profile, report that limitation and delegate the step through the coordinator. Keep the current job, evidence and owner until handoff.

Use `--launch` for the existing `workflows/fm1-lane-v2.js` argument format. It includes waiting lanes for compatibility. The lane refreshes grouped membership and asks for independent verification. The sole batch lander resumes existing claims first. Empty polls keep it available until every member is delivered or explicitly held. The optional `maxIdle` bounds an observation window. A lost audit retries only the read. A confirmed gap triggers a repair and recheck. Read-retry limits do not limit corrections to distinct gaps. Repeated unresolved evidence returns to the coordinator for diagnosis. Explicit cancellation stops the run.

The five standalone merge and repair scripts share [one source](direct.mjs). After editing it run `node handoff/fm1/direct.mjs --write` from the sidecar worktree. The Workflow suite checks the generated entry points and simulates interrupted writes, read failures, holds and selective repair.

### Instruction inventory

The December 18 review covered these sources for FINAL-MERGE1.

| Source | Purpose |
|---|---|
| FINALIZE2, BRIEF and LANES | Operational reference, standing objectives and acceptance checks. These replace historical session, escalation, scheduling and retry directions. |
| 82 lane files with 470 items and 42 directly linked briefs | Product scope, ownership, grouped and moved tracks, dependencies, pre-existing evidence and required checks. Keep pinned inputs and individual recovery notes. |
| Board selector, eight Workflow scripts and two top-level lane aliases | Current dispatch and recovery. Both aliases use the same lane script. The old lane template and prior run journals are historical. |
| Queue, status, item, wait and check helpers | Preserve receipts, validate eligibility and retain evidence through interruption. The installation check covers these alongside dispatch and the shared briefs. |
| Repository instructions | Keep the deterministic test and author rules in userwireguard and its build submodule. The public ur.io agents pages, harness prompts, installation fixtures and dependency caches belong to their respective products and tests. |

## Verification and installation

```sh
python3 -I handoff/fm1/test_board.py
python3 -I handoff/fm1/test_queue.py
python3 -I handoff/fm1/test_provisional.py
python3 -I handoff/fm1/test_checks.py
FM1_TEST_TOOLS=../.stack/tools python3 -I handoff/fm1/test_chain.py
python3 -I handoff/fm1/test_item.py
python3 -I handoff/fm1/test_answers.py
python3 -I handoff/fm1/test_decisions.py
python3 -I handoff/fm1/test_tip.py
python3 -I handoff/fm1/test_heavy.py
python3 -I handoff/fm1/test_check_run.py
python3 -I handoff/fm1/check_decisions.py ../.stack/decisions/LEDGER.json
node --test handoff/fm1/test_workflow.mjs
python3 -I handoff/fm1/check_workflows.py ../.stack
/bin/bash handoff/fm1/test_keeper.sh
```

The decision check reads the live ledger and matches each post-handoff recommendation to one design entry. Use the existing QD bullet format in the relevant design document. Check the substance against the recorded recommendation and tested behavior.

Tests use isolated boards, a local Git fixture and deterministic Workflow responses. Live builds and the five tip shards remain separate acceptance checks.

### A check that outlives the terminal

Install the executable `check-run` beside `board-progress`. Wrap the whole command sequence so closing the terminal cannot interrupt the next step through a broken output pipe. For example, run the following from the module under test, with `S`, `F`, `T` and `track` set as in LANES.md. Use a new attempt path for each run.

```sh
attempt="$S/scratch/$track/module-vet-1"
"$F/check-run" "$attempt" "$T/lowgo" vet .
"$F/check-run" --status "$attempt"
```

The command runs in the calling directory and uses the normal environment. Use non-sensitive check arguments. The directory records the argument list, process ID, OS start time, combined log and final exit code. `--status` reads the result or checks the process. A command that finishes still needs its exit code, selectors, input revisions and log reviewed. Inspect a missing result before retrying. The wrapper never overwrites an attempt or resubmits a job.

#### Run a finite check without keeping a terminal open

Use QD-2081 for a single noninteractive command or one script that runs all required steps. Place the usual wrappers and gates inside the submitted command. Supply the attempt directory once and keep it for recovery.

```sh
attempt="$S/scratch/$track/module-vet-2"
"$F/check-run" --detach "$attempt" "$T/lowgo" vet .
"$F/check-run" --status "$attempt"
```

A successful submission returns `accepted` after recording both process identities. It releases the caller's pipes and starts a separate session with closed input. The supervisor writes diagnostics to `supervisor.log`, command output to `output.log` and the actual outcome to `result.json`. The launch exit code covers admission only. Require a `finished` result, the expected command exit code and the usual evidence before advancing. Keep the default blocking call in any chain that depends on the command's outcome.

If a process start time is unavailable, the submitter reports `unknown` and exits nonzero. The command has started. Inspect the original attempt and let the supervisor report its actual outcome.

Between events use long interruptible waits and inspect the saved status when needed. If the caller disappears before acknowledgment, check the original attempt and the processes before retrying. An `incomplete` ordinary attempt with `command_active` set to true has a live command without its reporter. Preserve running work and reconcile the missing verdict. Apply the [supersession procedure](LANES.md#superseded-pending-checks-qd-2202) only to evidenced, still-unadmitted work. An inactive child can still have descendants. Check the logs, gates and process identities before any further launch. An attempt directory admits only one command. Generic jobs in different directories are independent. The direct shard protection below also covers different directories and revisions. Neither mode restarts or stops work automatically.

### Shard recovery

A successful tip-shard keeps polling for later revisions. Verify each completed revision against its exact `.green`, `.siblings` and `.log` files. A running supervisor gives no per-revision verdict. A failed shard can exit before a green receipt exists. Preserve its failure evidence.

Under QD-2007 use `"$F/check-run" "$attempt" "$T/tip-shard" "$profile"` directly for each shard. Start from a fresh attempt path. A surrounding shell command hides the profile from check-run. The direct path serializes launches on the profile's scratch directory before inspecting log writers across all revisions. The command inherits that advisory lock. The stock shard retains its real shared-log ownership lock. Independent private checks can launch alongside it.

Read `"$F/check-run" --status "$attempt"` separately. A submitted shard records the reporting process and the command's identity. A completed receipt always retains its exact result. For unfinished attempts, use the following evidence.

| State | Action |
|---|---|
| running | Monitor the recorded live command. |
| shard-active | The profile has an active admission or open log writers. The attempt field describes the original run. Writer PIDs, OS start times and log names describe the whole profile. They may belong to another attempt. Preserve the worktree and continue monitoring. |
| unknown | Resolve failed process inspection, unavailable lsof or uncertain evidence before retrying. |
| incomplete | Reconcile the missing result against the pinned inputs, shard state and logs. Check for surviving commands before a new attempt. |

Profile activity blocks a fresh direct launch, even for a different revision. Missing or unreliable inspection also blocks a fresh launch. None of these states establish a passing test, authorize reusing an attempt directory or create a missing result. Legacy direct attempts with a recorded command can use the same status check.

### Heavy checks and installation

QD-2259 removes ticket ordering and test-slot quotas from heavy-slot. Each process records its own command for observation and waits only for actual kernel pressure to recover. Existing admitted processes, their tickets and evidence retain their original controls. Follow FINALIZE2 §9 for physical safeguards and compiler limits.

Stage the tracked executable `handoff/fm1/heavy-slot` in a private tools directory. Verify the candidate with `FM1_TEST_TOOLS` set to that directory for `test_heavy.py`. Preserve the old wrapper and helper with their exact identities, and reconcile active readers before the authorized atomic replacement of `.stack/tools/heavy-slot`. Preserve executable mode. The tests use private records and verify concurrent launch, cancellation, legacy pool settings, command status and pressure recovery. No old ticket or slot record is changed.

To update the active tools, back up the live files under a new scratch directory. Stage and verify the [installation manifest](check_workflows.py), check that the original files remain unchanged and replace each changed file atomically. Install BRIEF.md in .stack and LANES.md, item.py, board-progress, check-run, done, land-enqueue, landq-batch-claim, claim_chain.py, wait-any and workflows/ under FM1. Preserve executable bits on the commands. Update the older FM1/fm1-lane.js and FM1/fm1-lane-v2.js entry points from workflows/fm1-lane-v2.js. Archive the obsolete per-lane template. Install record-answer as an executable in .stack/tools and record_auto.py in .stack/scratch/lanes. Keep the two versions together so standing recommendations and individual replies retain their correct attribution. Preserve lane files, evidence and state. Confirm the old and new board totals match on the same snapshot. Run check_workflows.py with the installed .stack directory. It compares 20 files, including both aliases, and checks that commands remain executable. Verify exact modes, ownership and the two decision helpers separately.

## Long compiler waits

A waiting compiler can name a work directory without holding an open file there. The disk keeper's `in_use` predicate is preserved in [keeper-in-use.sh](keeper-in-use.sh). Check that the installed predicate matches and is used for the Go work directories and TLC state. The test exercises synthetic process lists, including an early match on a long list, a failed inspection and an idle directory. It never invokes the cleanup loop. Keep the machine's existing thresholds, guards and directory boundaries.

For a quick local diagnostic from a sidecar worktree, the current machine has `ROOT/.stack/scratch/finalize2-decisions/preflight/check` and its Go source and tests. Add `--hooks` for the tagged profile. It reads the native package list and dependency exports through lowgo and checks functions and internal test files with Go's type checker. External tests, linking, vet and runtime behavior still need their respective checks. It provides no acceptance evidence.

## Tip verification

The green record for a tip includes the exact companion revisions. The next check runs if any companion changes, a required file is absent or the previous run failed. The current log, sibling list and green receipt use the sidecar revision as their filename stem. Earlier attempts at that revision stay in directories named `<revision>.previous.*`. Preserve them when diagnosing a retry.

To update older installations, stage copies of `tip-shard` and `tip-check` together with `tip-snapshot.sh` in a new scratch directory. Apply `tip-loops.patch` there with `patch -p0`. Run `FM1_TEST_TOOLS="$stage" python3 -I handoff/fm1/test_tip.py` from sidecar. Confirm the script diff retains all original test commands and resource limits. Install the helper first, then atomically replace each executable in `.stack/tools`. A running script uses its previous version until restarted. The fixture uses temporary local Git repositories and stand-ins for the expensive checks.

SDK checks take detached Android and localization copies with Git LFS downloads disabled. The native root checks read a single published host list from mmm. Each run stages that file from its recorded revision under the tip worktree. The original site checkout remains untouched. A missing tracked host list fails snapshot preparation instead of causing a skipped test.
