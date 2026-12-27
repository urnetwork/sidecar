# Handoff to the integration test developer: the amplifiers' end-to-end tests

*2026-12-04. For the developer who writes INTEGRATION.md section 10's tests in `server/sidecare2e`. No code has changed. The implementation developer's note for the same design is [AMPLIFIERS-HANDOFF.md](AMPLIFIERS-HANDOFF.md).*

## What's new

Section 10 now plans 131 tests, up from 124. Seven are new, for the amplifiers: Harness features that get more from a model, especially a cheap one (DESIGN-COMPUTE.md §31, CO-58 to CO-60; DESIGN-UI.md UI-29 to UI-31).

| Test | What it proves | Priority | Milestone | Legs | File |
|---|---|---|---|---|---|
| [BOT-9](INTEGRATION.md#bot-9) | A cheap model's slips caught: a call to a missing tool or a bad path never runs and gets the valid choices; a loop gets a note, a reset recorded as a branch, then a `loop` stop; a huge result comes as head and tail, read back with `result_read`; old results cleared before any summary | P1 | M11 | stack (ScriptedModel, guided in a test policy) | `user_bot_test.go` |
| [BOT-10](INTEGRATION.md#bot-10) | Done means checked: files that parse, tests that pass, writes read back; a failure sent back once, then fresh attempts with the evidence, then `check_failed` and an offer, or the fallback a program names; "Checked", "Check failed" and "Not checked" | P0 | M11; retries at M13a, enclaves at M14 | stack (ScriptedModel, fake engine); live (one cheap model in an enclave) | `user_bot_test.go` |
| [BOT-11](INTEGRATION.md#bot-11) | A stronger reviewer paired in one tap from the picker's suggestion, with its reason and "In our tests" figures; consulted when stuck and before delivery, capped at 5, on the meter; Settings' default for cheaper models; a switch on the card | P1 | M12a | stack (ScriptedModel as agent and as reviewer, hosted); live (one cheap model with one strong reviewer) | `user_bot_test.go` |
| [BOT-12](INTEGRATION.md#bot-12) | Memory of checked runs in the person's vault: a tainted run adds nothing, a guided run gets at most 3 entries, and the person erases them or turns memory off | P2 | M14 | stack (ScriptedModel, guided) | `user_bot_test.go` |
| [MODEL-10](INTEGRATION.md#model-10) | The bench decides by a paired test, with extra rounds near the line; the probe drops a provider that loses reasoning; a pack ships only when held-out tasks gain; validity runs on every task | P1 | M11; settings and packs at M12a | stack (the bench's runner, scripted models, fake providers) | `user_model_test.go` |
| [ENC-7](INTEGRATION.md#enc-7) | Parallel attempts in an enclave for a cheap model the bench marked: the passing one kept, ties broken by the reviewer, within the budget, and off when the person switches them off | P1 | M14 | stack | `user_enclave_test.go` |
| [SAFE-4](INTEGRATION.md#safe-4) | A target copied from a mail asks whatever the classifier says, kinds 24 to 26, page fetches excepted; a reader's typed answer leaves its parent untainted, and its value used as a target asks | P0 | M14 | stack | `user_safe_test.go` |

The map in 10.5 now has rows for CO-58 to CO-60 and UI-29 to UI-31. The screens table maps T28 and T31 to BOT-11, T29 to BOT-10 and T30 to BOT-12. All of these gate version 0, as every test in section 10 does (10.9, decision 1).

## Where the design is

- **The amplifiers:** [DESIGN-COMPUTE.md §31](DESIGN-COMPUTE.md#31-amplifiers-more-value-from-every-model). 31.4 is the bench and the probe, 31.5 to 31.7 the guardrails, context and checks, 31.9 the retries, 31.10 the reviewer, 31.11 parallel attempts, 31.12 memory, and 31.13 targets and readers.
- **Pointers elsewhere:** §7.4's Guardrails and Checks rows, §7.5's `result_read` and `reviewer_ask`, §7.9's Readers, §18.1's bench bullets, and §27.7's `untrusted_target`.
- **The screens and their words:** DESIGN-UI.md's [Amplifiers](DESIGN-UI.md#amplifiers) and T28 to T31.
- **AMPLIFIERS-HANDOFF.md** lists what the implementation developer builds, and when.

## What the tests need

- **A scripted model that slips on cue**, for BOT-9: calls to missing tools, a misspelled path, identical calls, a response cut at its output limit, and a read of a 40,000-line log.
- **A second scripted model as the reviewer**, for BOT-11 and ENC-7, and a test policy that pairs it, suggests it and carries "in our tests" figures.
- **The bench's runner in a test mode**, for MODEL-10: three scripted models (strong, near the line, weak), 20 held-out tasks, and two fake providers of one model, one of which drops the reasoning sent back to it.
- **An enclave with a Go repository and failing tests**, for BOT-10 and ENC-7, and a program whose manifest names a fallback model.
- **The mail and CalDAV fakes** with SAFE-4's planted thread, and the person's auto mode on.
- **A second reader of the vault**, another member's device, for BOT-12's privacy hold.

## What to compare against

- **The words:** "Checked: tests pass", "Check failed: 2 tests fail" and "Not checked" with its reason; the reviewer's one-line reason and "In our tests" line (DESIGN-UI.md's Amplifiers).
- **The record:** every reset, clearing and attempt is a new branch, and nothing is removed.
- **The meter:** the reviewer's line, and each attempt named.
- **Privacy:** no URnetwork server sees a memory entry, a check's evidence or a consult's content. 10.3's checks apply to these tests as to every other.

## Rules

- Every test runs from Go, and stays entirely in Go (10.9, decision 3).
- The live legs share the owner's monthly limit of $300 across model and search providers, plus $50 in each cloud and at each enclave provider (10.9, decision 2).
- Section 10 is generated on the design side, so a hand edit there is lost at the next regeneration. Send changes to the design owner.
- No AI attribution in commits.

## When

- **Wave 5 (M11 to M13):** BOT-9, BOT-10, BOT-11 and MODEL-10. Their stack legs can be written once the loop's guardrails and checks land in M11 (AMPLIFIERS-HANDOFF.md items 1 to 9) and the reviewer lands in M12a (item 14). BOT-10's retries need M13a (item 11).
- **Wave 6 (M14 to M16):** BOT-12, ENC-7 and SAFE-4, with the third wave (items 15 to 21).
- **The live legs** wait for a cheap remote model and a reviewer in the catalog, from M12a, and for the bench's first measurement.

## Related work that isn't yours

- **The bench** is the implementation developer's, its tasks in this repository under `bench/` ([owner decision 1137](DESIGN.md#od-1137), 2026-12-23; this note first said a private repository). It needs fakes like yours: share them where you can.
- **`TestIntegrationMapCoversTheDesign`** (10.9, decision 8) isn't written yet. When it is, the map already covers CO-58 to CO-60 and UI-29 to UI-31.
