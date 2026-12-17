# FINAL-MERGE1 delivery

The objective is working, tested behavior on the local sidecar branches. ROOT is the parent of sidecar. Let S=ROOT/.stack, F=$S/scratch/lanes/fm1 and T=$S/tools. Use $S/BRIEF.md for product requirements, decisions and operating boundaries. Use FINALIZE2.md §§2, 5, 7–12 for tool details and the takeover sequence. This guide replaces the older scheduling, retry and agent instructions.

## Pick up work

1. Check each covered track in $S/state/fm1/status and $S/state/fm1/landq. Skip moved, landed, verified, queued, claimed, deferred and owner-blocked work. For a group, continue with remaining members even if its first member is done. One writer per track. A prerequisite is satisfied only on landing, verification or demonstrated ancestry on the receiving branch.
2. Read the active lane's item note, relevant brief and design. Use python3 -I "$F/item.py" <track> and the track's scratch notes including PREP.md. Review git status, git log sidecar..HEAD, branch-audit/AUDIT.md and relevant history. Reuse partial work and evidence that matches the actual tree, companions, profile and toolchain. Sync before changing the track and check incoming changes before handoff.
3. Build the full assigned outcome. For inventory or split work, locate prior implementations and reconcile missing pieces. For a component, prove a usable path from caller to result. For verification, establish each repo's ancestry or document equivalent code, selectors and matching results. Split verification also writes per-track verdicts in $S/state/fm1/split-verify. Consult LOSS-2026-12-14.md for lost receipts.
4. Diagnose failures, repair their cause, rerun the failing checks, then check related behavior. Preserve failures alongside fresh evidence. Do not weaken tests. Compare unrelated failures against a pinned baseline, record the evidence and coordinate with the responsible track. Resolve conflicts, regenerate shared outputs and retest affected paths. Retry transient failures with backoff. If the same failure repeats, change the approach. Document a real blocker, continue independent work and resume on new evidence. No fixed sitting count or idle wait per item.

## Acceptance checks

Record commands, selectors, profiles, actual exit codes and log paths. Confirm expected tests executed. A missing result, skipped test or empty selector provides no evidence.

- In each changed Go module use lowgo build ./..., vet the changed packages and run focused tests with -count=1 -run, both plain and -tags sidecar_testhooks. Include the relevant direct-path selector, success path and refusal cases. Check current tip failures for overlap. Keep sidecar and sdk root suites on the tip shards.
- For sidecar root changes include the selectors printed by "$F/root-rules". For changed root tests add `GOOS=js GOARCH=wasm "$T/lowgo" vet .`. For sidecar Go changes run the following from the track's sidecar/check directory. This selects the barrier, hygiene and declared-event families. The long advisory scan runs in full rules and applicable landcheck jobs.

      "$T/heavy-slot" "$T/lowgo" test -count=1 -tags sidecar_check -run 'TestBarrierInventory|TestHygiene|TestSupportLogEventsAreDeclared' -skip '^TestHygieneGovulncheck$' .

- Run "$T/heavy-slot" "$T/landcheck" <track> for go.mod, go.sum, check/ or changes without a meaningful quick check. Use heavy-slot for rules, full root suites, gomobile, AAR and Gradle. Keep root profiles sequential within an item. The compile gate admits 3 big and 6 small compiles. A queued compile may wait.
- Use $S/scratch/go-toolchain-1-27-5/durable-test.sh for durable-volume tests. For sdk/build export GOMODCACHE=/Volumes/Extend/urnetwork-sidecar/work/gomodcache. For connect/api/bringyour.yml use PYTHONPATH=/Volumes/Extend/urnetwork-sidecar/pydeps/pyyaml-6.0.4/lib with python3 api/test_spec.py and check-routes.sh. For other repos run their named offline checks. Preserve real-device and external evidence holds in FINALIZE2 §11.2.

## Delivery and verification

- Lane workers commit tested work and write $S/scratch/<track>/LAND-HANDOFF.md with repo heads, checks and outcomes, dependencies, task-draft lines, landcheck applicability, regeneration steps and likely conflicts. Run "$F/land-enqueue" <track> <lane> "<summary>" then "$F/done" <track> queued "<summary>" repo@commit ... . Move on immediately. Report queued as queued.
- If already present, use "$F/done" <track> verified "<proof>" repo@commit ... . For unmet prerequisites record waiting with exact track names or commit:<repo>:<rev>. Use blocked for an external hold and committed-not-landed for saved work needing recovery. An interrupted check is still outstanding. The coordinator revisits failed or interrupted work.
- One lander claims queued members in order per FINALIZE2 §7. Integrate only complete members, rebuild the combined result and record every member and check in BATCH.md. If any part of a member must be dropped, rebuild without all of its changes. Preserve failures and return dropped work for repair. Dedicated fixes and main merges use the direct path in §8 and §12.
- For either landing path, use "$T/track-land" --merge <track>. Diagnose exit 3 without disturbing unrelated changes. On 4 sync and retest, on 5 retry the transient failure, on 6 fix the build. Confirm each intended commit reached its repo's sidecar with git merge-base --is-ancestor before recording landed. Run task-draft for the Provides that landed. Keep the receipt and queue consistent.
- The coordinator checks actual board counts, failures, questions, disk and memory and restarts affected tip shards after fixes. Completion requires all eligible work delivered, holds itemized, all five shards green at the final tips and a final tip-check. Report the exact remaining work and push state.
