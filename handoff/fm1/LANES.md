# FINAL-MERGE1 delivery

The objective is working, tested behavior on the local sidecar branches. ROOT is the parent of sidecar. Let S=ROOT/.stack, F=$S/scratch/lanes/fm1 and T=$S/tools. Use $S/BRIEF.md for product requirements, decisions and operating boundaries. Use FINALIZE2.md §§2, 5, 7–12 for tool details and the takeover sequence. This guide replaces the older scheduling, retry and agent instructions.

## Search safely (QD-2207)

Pass explicit nonempty scoped paths to every workspace search. Check all operands and every resolved link before searching. Reject ROOT/vault, ROOT/.tests.yml and aliases into either. Never search a workspace root, follow nested links or let an empty glob, array or pipeline fall back to the working directory. If there are no operands, skip the search.

## Work ownership (QD-2249)

The owner's current direction takes precedence over older lane notes, installed prompts and launch defaults. Apply it to every step below, including direct work and retries.

- **Sol 6.2 low** runs the acceptance loop, merges, executes and monitors tests, checks results, collects initial diagnostics and triages failures. Preserve one lander and independent acceptance review. A verifier cannot accept their own work.
- **Astra 6.3 xhigh** investigates causes, implements changes, writes and repairs tests and fixtures, and resolves conflicts. Send ready checks immediately to the assigned Sol operator. On a conflict the lander preserves the merge state, coordinates a single writer with Astra and resumes the merge after resolution.

Select the requested model and effort explicitly where supported. If the host cannot do so, disclose the limitation and delegate the affected step through the coordinator. Continue independent work. A handoff transfers the existing assignment and its constraints. Include the track, pins, command, profiles, queued or active attempt, process identity, evidence, reservations, remaining checks and next event. Confirm who is taking over before relinquishing supervision. Keep the job's place in the queue.

## Pick up work

1. Check each covered track in $S/state/fm1/status and $S/state/fm1/landq. Avoid duplicate deliveries. Follow up outstanding tests and repairs even after queueing or landing. Respect moved, deferred and owner-blocked work. For a group, continue with remaining members even if its first member is done. One writer per track. For delivery require landing, verification or demonstrated ancestry on the receiving branch.
2. Read the active lane's scope, domain, item note, linked brief, relevant design and current decisions. Use python3 -I "$F/item.py" <track> and the track's scratch notes including PREP.md. Review git status, git log sidecar..HEAD, branch-audit/AUDIT.md and relevant history. Reuse partial work and evidence that matches the actual tree, companions, profile and toolchain. Sync before changing the track and check incoming changes before handoff.
3. Implement ready code and tests now (QD-2121). Keep every delivery dependency in waitFor. Use board-progress --ready to find additional implementation work. Confirm the exposed interface or private branch actually supplies the required inputs and pin them in an isolated checkout. If an input is missing, name it and continue independent work. Record waiting with exact commits until the handoff is eligible under the delivery rules below. Respect owner and external holds.
4. Build the full assigned outcome. For inventory or split work, locate prior implementations and reconcile missing pieces. For a component, prove a usable path from caller to result. For verification, establish each repo's ancestry or document equivalent code, selectors and matching results. Split verification also writes per-track verdicts in $S/state/fm1/split-verify. Consult LOSS-2026-12-14.md for lost receipts.
5. Run focused deterministic success and refusal controls as soon as the code is ready. Apply the repair cycle below and check sibling paths. Do not weaken tests. Compare unrelated failures against a pinned baseline, record the evidence and coordinate with the responsible track. Resolve conflicts, regenerate shared outputs and retest affected paths. Retry transient failures with backoff. If the same failure repeats, change the approach. Document a real blocker, continue independent work and resume on new evidence. No fixed sitting count or idle wait per item.

For shared lists, include the feature’s own entries and preserve other writers’ entries. This includes Android navigation and localizations (lane 11), server routes and migrations, wire declarations and SDK exports. Add a required repository to the track with track-new before editing it. Identify shared changes in the handoff. After merging and regenerating outputs, run early integration checks on the exact frozen sources, companions and generated inputs (QD-2121). Exercise changed boundaries such as registered routes against their public spec before long checks.

## Resume verification

When implementation runs out, a reply is delayed or a guard clears, continue assigned verification by default. Use `"$F/board-progress" --json --verification`. Check board and supplemental receipts against the named handoff, batch, frozen pins, attempts, logs and current assignments. A pending member identifies a place to look. It grants no job, slot or acceptance authority.

1. Follow the current owner, including moves and explicit assignments outside the source lane. Rejoin an active worker or monitor its existing attempt. Reconcile a missing reply, lost reporter, live child or uncertain receipt before another launch. Leave another owner's assignment with them. Relay actual gaps and continue independent work.
2. Sol runs all ready independent checks concurrently under QD-2254 and sends initial diagnostics to Astra. Astra fixes routine fixture mistakes and prepares matched corrections. Sol retests the exact inputs. Continue without waiting for another routine reply. Preserve all failures and compare the original and repaired fixtures under matching conditions. Use QD-2201. Prepare private QD-2202 comparisons on proven matching inputs, keeping both histories and all required coverage. Keep disqualified work outstanding until the authorized retirement procedure applies.
3. Recheck jobs, pins, capacity and guards immediately before each start. After a guard clears or a prerequisite arrives, retry the affected step on the verified inputs with a fresh receipt. Never retry on silence, elapsed time or an unchanged pending record. If nothing else is ready, wait interruptibly for a real transition. Record the concrete hold, next event, owner and evidence so another session can resume.

Keep shared batch checks with the lander or their named verifier and acceptance with the responsible independent reviewer. Leave claims, delivery, cancellation, resource limits and owner or external approvals under their existing procedures.

## Progress reports

Relay meaningful results and changed blockers to the coordinator. Summarize the log briefly and give the full evidence path. Keep the evidence and all checks, reviews and recovery steps intact. The coordinator owns the combined bar in BRIEF.md. Continue independent work while jobs run. When waiting, use long interruptible waits and resume on a result, a change in dependencies or a message. Skip repeat reports of an unchanged wait.

## Acceptance checks

Record commands, selectors, profiles, actual exit codes and log paths. Confirm expected tests executed. A missing result, skipped test or empty selector provides no evidence.

For Go overlays, build each key from the directory that `"$T/lowgo" list -find -f '{{.Dir}}' <package>` reports in the test environment. A worktree and its physical path can name the same file while Go applies only one spelling. Confirm the intended input with the same target, tags and overlay before interpreting a comparison. Prefer the actual merged checkout when available.

For a finite noninteractive check, use the optional `"$F/check-run" --detach <attempt-directory> <command> ...` to free the terminal. This acknowledges launch only. Wait for the actual result and preserve the blocking default in dependent command chains.

For long checks, persist the entire script’s output and exit status independently of the terminal. Use `"$F/check-run" "$S/scratch/<track>/<attempt>" <command> ...` with a fresh directory, or an existing launcher that records equivalent evidence. Keep the normal wrappers inside the command. After an interruption inspect `"$F/check-run" --status <attempt-directory>`, the live process and the log before continuing. Preserve admitted work through completion. Reconcile uncertain status, descendants and actual results before recovering missing evidence. See the pending-work exception below.

Under QD-2250 keep a failed launch as unsuccessful history. Correct the setup and verify a fresh attempt. When a lost reporter leaves a command active, preserve the original result and log. Follow the checkout’s `handoff/fm1/README.md` to record later proof of inactivity before replay or acceptance.

- In each changed Go module use lowgo build ./..., vet the changed packages and run focused tests with -count=1 -run, both plain and -tags sidecar_testhooks. Include the relevant direct-path selector, success path and refusal cases. Check current tip failures for overlap. Keep sidecar and sdk root suites on the tip shards.
- For sidecar root changes include the selectors printed by "$F/root-rules". For changed root tests add `GOOS=js GOARCH=wasm "$T/lowgo" vet .`. QD-1959 puts the shared repository checks (2c) on the exact combined batch. All individual and merged checks must pass for acceptance. In the handoff, state that the lander owns 2c. Dedicated fixes and direct merges run 2c on their own candidate. Preserve special checks and correct any known failures. Run this selector from the applicable sidecar/check directory. The long advisory scan runs in full rules and applicable landcheck jobs.

      "$T/heavy-slot" "$T/lowgo" test -count=1 -tags sidecar_check -run 'TestBarrierInventory|TestHygiene|TestSupportLogEventsAreDeclared' -skip '^TestHygieneGovulncheck$' .

- Full landcheck applies to go.mod, go.sum, check/ or changes without a meaningful quick check. Run `"$T/heavy-slot" "$T/landcheck" <track>` individually unless the shared procedure below applies. Use heavy-slot for rules, full root suites, gomobile, AAR and Gradle. Ordinary lowgo builds, package vet and focused tests outside those suites use the compile gate directly. The compile gate admits 3 big and 6 small compiles. Run independent tests in both profiles concurrently under FINALIZE2 §9 (QD-2254). Continue independent implementation while long jobs queue or run.
- Use $S/scratch/go-toolchain-1-27-5/durable-test.sh for durable-volume tests. For sdk/build export GOMODCACHE=/Volumes/Extend/urnetwork-sidecar/work/gomodcache. For connect/api/bringyour.yml use PYTHONPATH=/Volumes/Extend/urnetwork-sidecar/pydeps/pyyaml-6.0.4/lib with python3 api/test_spec.py and check-routes.sh. For other repos run their named offline checks. Preserve real-device and external evidence holds in FINALIZE2 §11.2.

When an SDK license inventory needs refreshing, run `"$T/lowgo" run ./licenses -skip maven,swiftpm,npm-web,npm-extension` in the SDK worktree, then `"$T/lowgo" run ./licenses -check sdk`. The skip list names collection origins. Inspect the generated changes and verify the affected packages and notices.

### Repair cycle (QD-2201)

1. Collect every failure in a run. Continue safe independent checks. Separate failed tests from setup and build errors, blocked dependents and missing coverage. Restore prerequisites and run the blocked checks. Preserve each attempt, pins, commands, logs and actual results.
2. Fix disjoint causes in parallel within existing ownership and resource limits. Serialize dependent edits. Before the next full rerun, run each formerly failing test individually until it passes three consecutive times on the corrected inputs in each affected configuration. Count existing comparable passes with identical inputs, tools, settings, profile, selector and coverage. Require distinct executions. Cached, skipped, blocked or unmatched results earn no credit. Reset the affected count on failure or relevant change.
3. Run all applicable combined and final checks to success. Keep genuine blockers open. Apply this cycle going forward and preserve completed and running work.

### Superseded pending checks (QD-2202)

The coordinator may retire a pending check when an evidenced failure disqualifies the exact candidate and a checked replacement covers every original and new obligation. Compare and archive both sets of pins, generated inputs, companions, commands, profiles, selectors and coverage, including fixtures and checks outside the command list. Keep all logs and actual outcomes. Record blocked, interrupted, pending and unrun work accurately. Retirement earns no acceptance credit. Do not rerun obsolete inputs merely to reproduce a known failure.

Only the verified owner may withdraw the specifically authorized pending request. Immediately recheck its exact process identity and confirm it is still waiting without admission. Stop on ambiguity, drift or admission. Protect running work and leave gates, slots, locks, ordering and receipts untouched. Recheck affected paths and fully qualify the replacement.

### Shared full landcheck (QD-1993)

Run an eligible common expensive check once on an identical merged input. Reuse only passing results with matching inputs, settings, tools, profile, selectors and proved coverage for each member. Preserve all track-specific evidence and every mandatory gate, including the final pass. After repairs repeat affected coverage and any required full qualification.

Related ordinary product tracks changing check/ or module dependencies may share a full landcheck on the exact merged candidate. Each must pass the individual QD-1959 builds, vet, focused tests and root selectors in both profiles plus applicable WebAssembly, generated, platform, service and special checks. Each handoff declares the pending full check and required coverage. Queueing remains provisional. Dedicated fixes, direct merges and separately mandated checks remain independent.

1. Freeze receiving bases, member commits, merged heads, generated inputs and companion pins. Keep the batch 2c selector. Run heavy-slot landcheck including all rules and the QD-1934 advisory scan.
2. Compare actual coverage with the union of member and merged requirements, including blob checks, affected packages in both profiles, dependent-module vet and design readers. Fill gaps on the same candidate. Use individual full checks whenever coverage cannot be proved.
3. Apply the repair cycle before repeating full verification on changed inputs, candidate or membership. Link each member to QD-1993, its pins, coverage, commands, logs and results in BATCH.md and the delivery receipt. Keep verification pending until all required checks have passed.

## Local landing and acceptance (QD-2204 and QD-2205)

Merge every prepared FIFO group locally as soon as integration is safe, including incoming work. Continue required checks and disjoint repairs in parallel. Test completion on this or an earlier batch does not gate local landing. Keep explicit acceptance dependencies, owner holds and all service, external and release restrictions.

For new plans, pin guidance at admission only when it affects how a check runs (QD-2255). Record the rule, an immutable file or Git revision and its digest. Require the live path only when the check uses or verifies the installed guide. Honor existing pins through readback and preserve every attempt. Only unstarted work may use a separately reviewed successor. Current owner directions take precedence over archived instructions.

1. The sole lander preserves FIFO order, whole groups, locks and the existing journal. Before movement, archive original member revisions, receipt and handoff hashes, receiving heads, generated inputs, companion pins and exact merged heads. Verify clean state, conflict resolution, ancestry, regeneration and preservation of all changes. Retain per-repo before and after Git refs and a recoverable journal. Stop at genuine drift, missing inputs, unsafe generation, unresolved conflicts or risk of losing work. Resolve the cause in order.
2. In the batch or named direct track’s scratch, keep verification-QD2204/backups.json and pending.json before movement. Link exact targets, pins, evidence, owners, known failures and all unrun checks. Use the guarded local delivery path. Reconcile actual heads, receipts, drafts and journal after each move. Preserve landed.json separately with the pending and delivery log digests. Resume from actual Git state and the journal after interruption. Never replay a completed step or discard later changes.
3. Report **local landing, verification pending**. Actual receiving ancestry releases source dependencies. Explicit acceptance dependencies stay open. Preserve the frozen checkout, including its companions, while subsequent deliveries advance. Keep every original result, failure, incomplete run and outstanding obligation. Follow QD-2201 and QD-2202. Carry corrections forward, invalidate affected evidence and requalify changed inputs and affected descendants.
4. Record **acceptance verified** separately only after reviewing all affected pins, members, individual and merged requirements, both profiles, readers, special checks and complete final evidence. Keep every attempt. Use board-progress --bar --verification for progress and --json --verification for receipt details. Resolve inconsistencies against the originals.

After interruption resume the exact batch and original order, including settled members in its audit (QD-2250). Resolve mixed or uncertain claims before writing. Use a fresh number only for a complete group with no prior batch. Keep a direct landing open for verification until its exact member appears in `verification.accepted`. Preserve established legacy verified results with matching evidence.

## Delivery and verification

Wait for delivery dependencies before enqueueing unless the coordinator and sole lander jointly confirm the QD-2167 exception below. Follow the same ordinary queue and acceptance procedure for either handoff.

- Lane workers commit prepared work and write $S/scratch/<track>/LAND-HANDOFF.md with repo heads, checks, outcomes, outstanding work and its owners, dependencies, task-draft lines, landcheck applicability, regeneration steps and likely conflicts. Run "$F/land-enqueue" <track> <lane> "<summary>" repo@fullhash ... with each submitted repository once and its full 40-character lowercase HEAD on sc/<track>. This records queued status before the queue entry becomes visible. Omit a separate done queued call. After a lost response, inspect the evidence and retry the identical command if needed. Refer a conflicting receipt to the coordinator. Check "$F/board-progress" --verify <track> against the actual evidence. Reconcile discrepancies and take the next ready member without waiting for the batch.
- If already present, use "$F/done" <track> verified "<proof>" repo@commit ... . For a pending prerequisite outside an approved handoff, record waiting with exact track names or commit:<repo>:<rev>. Use blocked for an external hold and committed-not-landed for saved work needing recovery. An interrupted check is still outstanding. Resume assigned checks under the procedure above. Relay ownership gaps to the coordinator.
- One lander claims queued members in order per FINALIZE2 §7. Integrate complete prepared members. Run 2c on every exact sidecar Go batch in parallel with continued delivery. Link each member to its logs and profile results in BATCH.md. Rerun affected checks if the candidate changes. If any part of a member must be dropped, rebuild without all of its changes. Preserve failures and return dropped work for repair. Dedicated fixes and main merges use the direct path in §8 and §12.
- For either landing path, use "$T/track-land" --merge <track>. Diagnose exit 3 without disturbing unrelated changes. On 4 sync and retest, on 5 retry the transient failure, on 6 fix the build. Confirm each intended commit reached its repo's sidecar with git merge-base --is-ancestor before recording landed. Run task-draft for the Provides that landed. Keep the receipt and queue consistent.
- The coordinator checks actual board counts, pending verification, failures, questions, disk and memory and restarts affected tip shards after fixes. Completion requires all eligible work delivered and accepted, holds itemized, all five shards green at the final tips and a final tip-check. Report the exact remaining work and push state.

### Provisional ordinary handoffs (QD-2167)

1. For GPLAN, M13-02 or an individually reviewed equivalent, the coordinator and sole lander must verify individual coverage, recorded outcomes and outstanding checks, exact source and companion pins and absence of owner or external holds. Exclude direct fixes, deferred work and any missing or unverified dependency. A worker may propose a handoff and cannot approve it.
2. Freeze the handoff and input hashes. List every pending parent, its earlier queued or claimed receipt and revisions, and all required same-batch members. Check the planned FIFO boundary keeps all earlier parents in separate groups and each atomic group whole within 30. Use one writer and the ordinary queue. Keep waitFor unmet, count the member as queued and outstanding, and restrict preparation to private work until the parents land.
3. Before the ordinary claim, recheck FIFO order, hashes, group boundaries, holds and each earlier parent's actual landing, receipt and receiving ancestry. Stop at the first affected group on drift. Split only after a complete earlier group. Preserve evidence, reassemble and requalify. Apply QD-1999 separately for ordered claims. Keep QD-1959, QD-1993, regeneration, both profiles, the union of required checks, receiving proof and the final pass.
