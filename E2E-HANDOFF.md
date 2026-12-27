# Handoff to the integration test developer: new end-to-end tests

*2026-12-04. For the developer who writes INTEGRATION.md section 10's tests in `server/sidecare2e`. No code has changed. The implementation developer's note for the same design is [MODES-HANDOFF.md](MODES-HANDOFF.md).*

## What's new

Section 10 now plans 124 tests, up from 121. Three are new, and one gained a hold.

| Test | What it proves | Priority | Milestone | Legs | File |
|---|---|---|---|---|---|
| [BOT-7](INTEGRATION.md#bot-7) | A lean model's long run: lean mode's first request, the meter, `tools_load`, `context_edit` with the record kept whole, the budget as the turn cap, no reminders, and a tainted fetch that still asks | P1 | M11; a live lean model from M12a, the fetch at M13a | stack (ScriptedModel, lean in a test policy); live (one model the harness bench measured lean) | `user_bot_test.go` |
| [BOT-8](INTEGRATION.md#bot-8) | Guided runs: a local model with the full prompt, compaction, reminders and the 100-turn cap. A model with no mode runs guided, then lean once a new policy names it | P1 | M11; the policy's modes from M12a | stack (fake engine, ScriptedModel); live (one model's harness bench result) | `user_bot_test.go` |
| [PROG-3](INTEGRATION.md#prog-3) | Each program's progress bar and busy dot: `work_plan` and `work_items`, the time-left guess, Needs you, open-ended programs, the limits, and a plan reaching the phone within a minute | P1 | M11; programs at M13a | stack (hosted, store) | `user_program_test.go` |
| [ENC-2](INTEGRATION.md#enc-2) | Its new hold: `bash`'s `timeout_s` on a 20-minute suite, a command stopped at its limit and marked `timed_out`, 120 seconds when unset, and limits out of range refused | P0, as before | M14 | stack | `user_enclave_test.go` |

The map in 10.5 now has rows for CO-56, CO-57, UI-27 and UI-28. The screens table maps T25 to T27 and D4 to PROG-3. All of these gate version 0, as every test in section 10 does (10.9, decision 1).

## Where the design is

- **The Harness's modes:** DESIGN-COMPUTE.md §7.4 from "Modes", §7.5's rows for `bash`, `context_edit` and `tools_load`, and §20.6. MODES-HANDOFF.md lists what the implementation developer builds.
- **Program progress:** DESIGN-UI.md's "Program progress and activity" has the tool shapes, the sdk object and the limits. PROGRESS-HANDOFF.md lists what gets built. `work_plan` and `work_items` aren't in DESIGN-COMPUTE.md §7.5 yet, so take their shapes from DESIGN-UI.md.

## What the tests need

- **A scripted model that calls the new tools.** BOT-7 and PROG-3 drive the Harness with ScriptedModel. It has to call `tools_load`, `context_edit`, `work_plan` and `work_items` and read their results.
- **Test policies with modes.** BOT-7 needs ScriptedModel marked lean. BOT-8 needs a model with no mode, then a second policy that names it lean.
- **The fake engine** for BOT-8's local model on the phone, as MODEL-1 uses.
- **A slow suite and a hung command** for ENC-2: one that runs for 20 minutes, and one that never returns.
- **Program fixtures** for PROG-3: one whose entry agent migrates 500 named items, one open-ended, and one with no goal.
- **A second device.** In PROG-3, the phone reads the plan from the status file within a minute, and at once over a live link.
- **A page that taints the run** for BOT-7's fetch (M13a), with the approval answered on the phone.

## What to compare against

- **The meter's line.** Its form is §7.4's example: `[sidecar] turn 12 | context 48.7K of 200K | in 1.21M (cached 0.94M) out 41K | $1.84 | budget left $8.16 (run) | 23 min`.
- **The record after `context_edit`.** A dropped result is still in the session record, on its own branch.
- **Privacy.** No URnetwork server sees a goal, a step or a count. 10.3's checks apply to these tests as to every other.

## Rules

- Every test runs from Go, and stays entirely in Go (10.9, decision 3).
- The live legs share the owner's monthly limit of $300 across model and search providers, plus $50 in each cloud and at each enclave provider (10.9, decision 2).
- Section 10 is generated on the design side, so a hand edit there is lost at the next regeneration. Send changes to the design owner.
- No AI attribution in commits.

## When

- BOT-7, BOT-8 and PROG-3 are in wave 5 (M11 to M13), and ENC-2 is in wave 6 (10.7).
- Their stack legs can be written once the modes land in M11 (MODES-HANDOFF.md items 1 to 9) and the plan tools land (PROGRESS-HANDOFF.md items 1 to 4).
- The live legs wait for a lean model, which first arrives with M12a's plan models, and for the bench's first measurement.

## Related work that isn't yours

- **The harness bench** (DESIGN-COMPUTE.md §18.1) is the implementation developer's. It needs fakes like yours: a CalDAV server, a saved web, and a scripted person who approves or refuses. Share them where you can. Its fixtures, keys and checkers are in this repository, under `bench/` ([owner decision 1137](DESIGN.md#od-1137), 2026-12-23; this note first said a private repository).
- **`TestIntegrationMapCoversTheDesign`** (10.9, decision 8) isn't written yet. When it is, the map already covers CO-56, CO-57, UI-27 and UI-28.
