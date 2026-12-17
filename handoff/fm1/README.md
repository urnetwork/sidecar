# FINAL-MERGE1 execution

Use the [shared brief](BRIEF.md) and [delivery checks](LANES.md) with [FINALIZE2](../../FINALIZE2.md). The repository preserves the reusable tools and prompts. Board data, questions, receipts and machine state stay local.

Run from the canonical sidecar checkout.

```sh
F=../.stack/scratch/lanes/fm1
"$F/board-progress" --bar
"$F/board-progress" --audit
"$F/board-progress" --ready
"$F/board-progress" --open --launch
"$F/board-progress" --lane 67-plans
"$F/board-progress" --verify plan-m12-03
"$F/board-progress" --bar --pipeline --watch 60
"$F/board-progress" --json --pipeline
```

Each unique track counts once. Only landed and verified records advance the bar. Deferred, blocked, waiting, queued and claimed tracks remain outstanding. The audit checks every recorded revision against its receiving branch, including older batch receipts. It lists non-code outcomes separately for review. Read the status and check the supporting evidence for each of these. A failed revision check or a malformed receipt needs investigation. Report administrative closures separately from delivered features. A missing receipt is new work. A damaged receipt needs repair before assignment.

The optional `--pipeline` groups every outstanding track once. The bar and the JSON field `close` count tracks with a written handoff and exactly one queued or claimed entry. This count describes readiness for integration. It leaves all those tracks in the remaining total. Committed tracks have a recorded revision awaiting integration. Waiting tracks with revisions are shown separately because they can have outstanding dependencies or partial work. Review incomplete receipts before continuing. The JSON report names all members. Only the delivery audit verifies receiving branches.

## Continuous execution

Use one worker per active lane and one batch lander. Assign ready work as capacity permits within the 30-lane limit and the machine guards in FINALIZE2. Recheck dependencies and each grouped track on every pass. No earlier session or cached journal is required.

The JavaScript files use the Claude Workflow runtime. Pass board-progress --launch arguments to workflows/fm1-lane-v2.js. It reads live membership, requests verification separately and retries actionable gaps. A repeated unchanged result or provider interruption returns unresolved evidence for the coordinator. Resolve its cause and relaunch from the live board. Start workflows/fm1-batch-lander.js once. It detects the next free batch number and resumes outstanding claims first. A lost or malformed claim triggers a fresh queue read. A lost audit retries the read-only verification and preserves unresolved members if it cannot recover. Only a concrete discrepancy sends a batch back for correction. Empty polls keep it available until the board contains only completed and explicitly held work. Pass maxIdle for a bounded observation window. The remaining scripts cover dedicated fixes, remaining merges and ordered folds.

For a missing reply, timeout or broken connection, retry the affected read. After an interrupted delivery, check the receipt and actual worktree before resuming anything that can write. An interrupted batch still goes through its original audit. Explicit cancellation stops the run.

Without Workflow, give the same objectives and acceptance checks to local workers per FINALIZE2 §6.5. The coordinator watches the board and claims, inspects stalled work, resolves questions, runs tip checks and reports progress. The watch command only observes state.

## Verification and installation

```sh
python3 -I handoff/fm1/test_board.py
python3 -I handoff/fm1/test_queue.py
python3 -I handoff/fm1/test_item.py
python3 -I handoff/fm1/test_answers.py
python3 -I handoff/fm1/test_decisions.py
python3 -I handoff/fm1/test_tip.py
python3 -I handoff/fm1/test_heavy.py
python3 -I handoff/fm1/test_check_run.py
python3 -I handoff/fm1/check_decisions.py ../.stack/decisions/LEDGER.json
node --test handoff/fm1/test_workflow.mjs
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

The heavy job wrapper gives each pool its own admission queue. New callers reserve the next available slot in registration order. Registration ends as soon as the existing wrapper reserves a slot, so other jobs can use the remaining slots. The kernel releases a cancelled waiter's reservation. Existing processes from before installation finish independently. Slot limits, pressure checks and compile limits are unchanged.

For an older installation, copy the current heavy-slot into a scratch directory and apply heavy-order.patch there using `patch -p0`. Verify the candidate with `FM1_TEST_TOOLS` set to that directory for test_heavy.py. Keep a backup of the current wrapper. Install heavy-order.py beside it in .stack/tools and replace the wrapper by atomic rename. Preserve the wrapper’s executable mode. The test runs on private slot files. It verifies order, cancellation, competing jobs, separate pools, command status and pressure handling.

To update the active tools, back up the live files under a new scratch directory. Install BRIEF.md in .stack and LANES.md, item.py, board-progress, done, land-enqueue, landq-batch-claim, wait-any and workflows/ under FM1. Preserve executable bits on the commands. Update the older FM1/fm1-lane.js and FM1/fm1-lane-v2.js entry points from workflows/fm1-lane-v2.js. Archive the obsolete per-lane template. Install record-answer as an executable in .stack/tools and record_auto.py in .stack/scratch/lanes. Keep the two versions together so standing recommendations and individual replies retain their correct attribution. Preserve lane files, evidence and state. Confirm the old and new board totals match before dispatch.

## Long compiler waits

A waiting compiler can name a work directory without holding an open file there. The disk keeper's `in_use` predicate is preserved in [keeper-in-use.sh](keeper-in-use.sh). Check that the installed predicate matches and is used for the Go work directories and TLC state. The test exercises synthetic process lists, including an early match on a long list, a failed inspection and an idle directory. It never invokes the cleanup loop. Keep the machine's existing thresholds, guards and directory boundaries.

For a quick local diagnostic from a sidecar worktree, the current machine has `ROOT/.stack/scratch/finalize2-decisions/preflight/check` and its Go source and tests. Add `--hooks` for the tagged profile. It reads the native package list and dependency exports through lowgo and checks functions and internal test files with Go's type checker. External tests, linking, vet and runtime behavior still need their respective checks. It provides no acceptance evidence.

## Tip verification

The green record for a tip includes the exact companion revisions. The next check runs if any companion changes, a required file is absent or the previous run failed. The current log, sibling list and green receipt use the sidecar revision as their filename stem. Earlier attempts at that revision stay in directories named `<revision>.previous.*`. Preserve them when diagnosing a retry.

To update older installations, stage copies of `tip-shard` and `tip-check` together with `tip-snapshot.sh` in a new scratch directory. Apply `tip-loops.patch` there with `patch -p0`. Run `FM1_TEST_TOOLS="$stage" python3 -I handoff/fm1/test_tip.py` from sidecar. Confirm the script diff retains all original test commands and resource limits. Install the helper first, then atomically replace each executable in `.stack/tools`. A running script uses its previous version until restarted. The fixture uses temporary local Git repositories and stand-ins for the expensive checks.

SDK checks take detached Android and localization copies with Git LFS downloads disabled. The native root checks read a single published host list from mmm. Each run stages that file from its recorded revision under the tip worktree. The original site checkout remains untouched. A missing tracked host list fails snapshot preparation instead of causing a skipped test.
