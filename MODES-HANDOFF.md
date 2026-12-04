# Handoff: the Harness's guided and lean modes

*2026-12-04. For the build. The design is in DESIGN-COMPUTE.md §7. No code has changed.*

## What was decided

On 2026-12-04 the owner asked what the Freehand paper could teach the Harness (CO-56). The paper is "Freehand: The Bitter Lesson Comes to Agent Harnesses", [arXiv 2612.02442](https://arxiv.org/abs/2612.02442). The owner then answered eight questions one at a time (CO-57, Q-HARN-26 to Q-HARN-33).

- **Two modes.** Each model runs guided or lean.
  - Guided is today's Harness: Pi's prompt and tool rules, the profile's tools, compaction, 100 turns per prompt, and reminders.
  - Lean gives a short prompt and a small tool set, and loads the other tools when the model asks. The agent trims its own context. The run's budget limits its turns, and it gets no reminders.
- **The harness bench picks each model's mode.** It runs about 50 tasks in both modes, 3 rounds each. A model runs lean if lean costs less and scores no more than 1 point below guided. A model the bench hasn't measured runs guided.
- **A meter for every model.** After each turn that called a tool, the model sees one line: the turn, context, tokens, cost, budget left and time.
- **`bash` takes `timeout_s`.** The model sets it, from 1 second to 24 hours, with 2 minutes as the default.
- **The same safety in both modes.** Approvals, taint, budgets, profiles and the record don't change. A mode changes how an agent works, not what it may do.

Also on 2026-12-04, the release keys became RSA-4096 and ML-DSA-87 instead of ML-DSA-65 ([owner decision 822](DESIGN.md#od-822)). See item 9 of SIGNATURES-HANDOFF.md.

## Read first

1. [DESIGN-COMPUTE.md §7.4](DESIGN-COMPUTE.md#74-the-loop), from "Modes" to the section's end: the table, the lean prompt, the meter and the harness bench.
2. [§7.5](DESIGN-COMPUTE.md#75-tools): the rows for `bash`, `context_edit` and `tools_load`.
3. D-HARN-28 to D-HARN-31, Q-HARN-26 to Q-HARN-33 with the owner's answers, the last three risks in [§7.16](DESIGN-COMPUTE.md#716-risks), and the modes paragraph in §7.17.
4. [§20.6](DESIGN-COMPUTE.md#206-status-and-summaries) (no reminders in lean mode) and DESIGN-UI.md's Q-UI-101 (plan reminders only in guided mode).

## Build this

| # | What | In the design | In the code |
|---|---|---|---|
| 1 | Each model's mode, `guided` or `lean`, kept in the signed policy, or in the release's manifest for a local model. A model with no mode runs guided | §6.3, §7.4 | `infer_catalog.go`'s `InferCatalogEntry` |
| 2 | The meter: one line the Harness adds, as trusted text, to the last tool result of each turn that called a tool, in both modes. `budget left` shows the smallest of the run, day and month budgets and says which one it is. A local model's line says `local, no charge`, and a plan's model's says `on your plan` | §7.4, "The meter" | where tool results are built, `harness_tools_run.go`; the numbers the `usage` event already carries (`harness_event.go`) |
| 3 | Lean mode's prompt: §7.4's text word for word, then the sidecar skill's core | §7.4, §20.9 | `harness_agent.go`, where the system message is built |
| 4 | Lean mode's tools up front: the small set, `bash` in an enclave, `context_edit` and `tools_load` | §7.4's tool budget row | `harness_tool_set.go` |
| 5 | `tools_load(names)` adds the profile's other tools from the next turn. Each keeps its own tier, approvals and taint, and the record keeps the change as a patch message | §7.5, §24.4 | `harness_tool_set.go`, `harness_tool_registry.go` |
| 6 | `context_edit(op, ids?, summary?)` takes `drop`, `shorten` and `summarize`. It never touches the system prompt, the skill, the person's messages or an approval's outcome, and never separates a call from its result. Each edit is a new branch of the session record, which keeps what the edit replaced. The run's taint and `private` mark stay | §7.5, §24.4 | a new tool file; branches through the entries' `parentId` (`harness_pi_entry.go`, `harness_record.go`) |
| 7 | Compaction stays as lean mode's backstop, at the same threshold | §7.4's compaction row | `harness_compact.go`, `harness_settings.go` |
| 8 | Turn caps: 100 per prompt in guided mode. In lean mode, the run's budget, with 1,000 turns per prompt as a backstop | §7.4's max turns row | `harness_agent.go` (`maxTurns`), `harness_turn.go` |
| 9 | No reminders in lean mode. When a summary is due, the Harness writes the mechanical one at once. Plan reminders are for guided mode only too | §20.6; DESIGN-UI.md Q-UI-101 | `agents_summary.go`; PROGRESS-HANDOFF.md item 6 |
| 10 | `bash`'s `timeout_s`: 1 to 86,400 seconds, 120 by default. A command still running at its limit is stopped, and its output so far is returned, marked `timed_out` | §7.5 | arrives with the enclave profile. The Harness has no `bash` tool yet |
| 11 | The harness bench: about 50 tasks of the kinds of work the Harness does, run in an enclave with test accounts and fakes. It runs both modes, 3 rounds each, and writes each model's mode. It runs again at each model release and at each Harness release that changes a mode | §7.4, "The harness bench" | not written yet. Keep its results with §18's conformance runs |

Items 1 to 9 and 11 arrive with the loop in M11. Item 10 arrives with the enclave profile. A model runs guided until the bench measures it, so lean mode's code can land before the bench does.

## Rules

- Approvals, taint, budgets, profiles and the record are the same in both modes.
- The bench sets a model's mode. The person doesn't pick it (Q-HARN-27).
- The meter is about 30 tokens of the Harness's own trusted text. It reports numbers and never says what to do.
- `context_edit` adds a branch to the record and never removes anything from it (I-7, I-8).
- The local profile still has no shell, and lean mode keeps the typed tools (R-HARN-4).
- No AI attribution in commits.

## Tests to write

- The meter's line: which budget it names, and the local and plan cases.
- `timeout_s` at 1 and at 86,400, outside that range, and a command stopped at its limit.
- `context_edit` refusing the system prompt, the skill, the person's messages, an approval's outcome, and a call without its result. Also a run that stays tainted after its tainted result is dropped, and a record that keeps what was dropped.
- `tools_load` keeping each tool's tier and approvals.
- The turn caps in each mode.
- No reminders in lean mode, with the mechanical summary written at once.
- A model with no measured mode running guided.

No existing test reads the changed sections, so none should fail. No Go test was run for this change.

## Not done yet

- The harness bench's tasks.
- INTEGRATION.md has no map rows or section 10 tests for CO-56 and CO-57, or for UI-27 and UI-28. The owner's rule of 2026-12-02 says a design change adds its map row and test in the same change. `TestIntegrationMapCoversTheDesign` isn't written yet, so nothing fails today.
- An estimate of the work.
