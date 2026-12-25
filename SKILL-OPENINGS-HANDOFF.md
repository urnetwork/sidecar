# Handoff to the implementation developer: skills, opened and helping

*2026-12-23. For the developer who builds the eval suite's worker and the harness bench. The design is entry 3 of [DESIGN-THIRD-PASS.md](DESIGN-THIRD-PASS.md#3-skills-opened-and-helping-co-184), to become DESIGN-COMPUTE.md §54. Line numbers are at 160ad8e79.*

**Step 1 is built (2026-12-24).** The detector and the opening check are in the code, and [DESIGN-COMPUTE.md §54](DESIGN-COMPUTE.md#54-skills-opened-and-helping) says how they work, which governs where this note differs. Still to do in step 1: the run on real models, one pair first, and new descriptions where a skill misses the goal. Steps 2 to 4 are as they were.

## In short

A model decides for itself whether to open a skill. Today we measure whether a skill helps, but not whether it was opened, so a good skill with a poor description looks useless. You are adding four things, in this order:

| Step | What | Design | Waits for |
|---|---|---|---|
| 1 | Detect an opening, and run the opening check on our own 14 skills | §54.2, §54.4 | built; its real runs come before launch |
| 2 | Openings in the eval suite and the bench, with the verdict *rarely opened* | §54.3 | the third pass |
| 3 | Drafts that see which practice runs failed, and whose commands are run first | §54.5 | the third pass |
| 4 | A first skill for a library the person names | §54.6 | steps 2 and 3 |

**Only step 1 starts now** (CO-186): the opening check runs before launch. Steps 2 to 4 are approved for the third pass. The owner answered the last questions on 2026-12-24 (CO-205, which is CO-211 in the other documents): a missed goal is fixed and holds no release (Q-SKO-5), the check uses the six pairs (Q-SKO-6), a skill is *rarely opened* below half (Q-SKO-4), a drafting model sees which practice runs failed (Q-SKO-2, which refines Q-HIMP-5), and "Teach your agents this library" is built after steps 2 and 3 (Q-SKO-3). Run one pair first and report what it cost before running the other five. This note estimated all six at about $177; by the check's own measure they come to about $88.

Steps 2 to 4 are being written since 2026-12-25, and the first release doesn't wait for them ([owner decision 1353](DESIGN.md#od-1353)). DESIGN-COMPUTE.md §54 has them.

## Read first

1. Entry 3's "What we have today", then §54.2 to §54.6.
2. §41.19 (the eval suite), §31.14.1 from "The eval suite's drafts", and §20.9 (our skills).
3. The paper's notes in factury, research/papers/acumen-2612.27552.md. Its prompts, on the PDF's pages 26 to 33, are a good model for step 3's.

## Change this

**Step 1. The opening check**

| What | Where |
|---|---|
| One detector: a run's transcript and a skill's name in; *opened*, *not opened* or *not known* out. The eval suite and the bench share it, so it belongs in the root package, which the bench already imports | new, beside `program_template_eval.go` |
| Its fixtures: one recorded transcript per harness release with an opening, a failed read, another skill's opening, and none | `testdata/` |
| The check: requests, the six pairs, the stop rule, the two halves and the report | new, in `sidecartest/conformance/harnessbench/`. The requests go in `bench/openings/`, in this repository. **Amended 2026-12-23 ([owner decision 1137](DESIGN.md#od-1137)):** this note first said the bench's private repository, not here |
| Better descriptions, where the check shows a miss. There are two texts per skill, and both change together | the front matter in `skill/<name>/SKILL.md`, and `WhenToRead` in `skill_set.go:96-139`, which `skill_text.go:149` prints in the core skill. The goldens are in `testdata/skill/` |

**Step 2. Openings in every measurement**

| What | Where |
|---|---|
| The worker places a skill's folder where the CLI reads it. Today it receives one string for each arm, and only a test implements it, so change the interface before building the real one | `templateEvalWorker`, `program_template_eval.go:97`; the call at line 236 |
| Each arm records runs opened and runs known | `ProgramTemplateEvalArm`, `program_template_eval.go:65` |
| The verdict *rarely opened*, tested after *helps* and *hurts* and before *costs more for nothing* | `cluster`, `program_template_eval.go:302-309`; the drafts' copy, `program_eval_drafts.go:363-372` |
| The report view recomputes the rate and refuses one that doesn't match, as it does for the interval. It refuses a removal beside *rarely opened* | `view`, `program_template_report.go:63` |
| The bench's run evidence gains the skills opened | `TaskRun`, `harnessbench/scoring.go:93` |

**Step 3. Drafts from failures**

| What | Where |
|---|---|
| Each practice run carries passed or failed, opened or not, and whether it hit a limit. Failed runs come first | `ProgramEvalTrajectory`, `program_eval_drafts.go:54`; `Drafts`, line 184. Its comment, "A proposal gets no tests, outcomes, measurements", changes with it |
| When the skill was opened in fewer than half the practice runs, one draft edits the description alone | the two scopes in `Drafts` |
| A draft lists its commands. Each runs in a fresh snapshot with egress `none`; one failure sends it back once, a second drops it | before `Compare`, line 287 |

**Step 4** is a new choice in the `evals` template, with DESIGN-UI T51 and T53. Its limits are in §54.6.

## How an opening looks

| Harness | In its transcript |
|---|---|
| Claude Code | a `tool_use` block named `Skill` whose `input.skill` is the name, or a `Read` of its SKILL.md, with a result that isn't an error |
| Codex | **Corrected 2026-12-24:** any tool's answer in its rollout file that holds the skill's text. This note first said an item with `status: "completed"` whose `command` names the file, as `codex exec --json` prints it. That also counts a cut answer, and misses a command that failed after it had printed the text |
| sidecar's Harness | `skill_read` with the name, answered, or an answer that holds the text. `ur skills read <name>` isn't built |
| Any, through MCP | the `ur` server's `skill_read` with the name, answered |

The Claude Code and Codex rows start from acumen's detector (`src/acumen/runner.py`, `_skill_fired`, at 6ef2513). It counts a `Skill` call without checking its result; ours checks. Confirm both against a real transcript of each pinned release before relying on them.

## Easy to miss

- **Never paste a skill into the prompt to test it.** It would count as opened every time.
- **Place the whole folder.** A skill may have files beside SKILL.md, and an arm that drops them measures something else.
- **A missing transcript is *not known*, not zero.** Leave it out of the rate, and show how many there were.
- **Don't read openings from our hooks.** For Claude Code's `Skill` tool, `hookFillTool` (`mcp/hook.go:274`) keeps the tool's name and a hash of its arguments, so it can't say which skill. Read the CLI's own transcript inside the test's home or enclave. Add nothing that watches people's sessions.
- **The rate on opened runs decides nothing.** The model chose those runs. The verdict still compares every run.
- **Eight tasks or fewer still give no verdict** (`program_template_eval.go:299`). The report shows the opening rate anyway.
- **An older gap, not part of this work.** §41.19 and TMPL-15 also propose removing a rule that *costs more for nothing*, but the report view accepts a removal only with *hurts* (`program_template_report.go:73`). Raise it with whoever owns TMPL-15; don't settle it here.
- **The bench's search keeps its tripwire.** Step 3 is for a person's drafts alone; D-HIMP-11 is unchanged.
- **Whoever rewrites a description sees half the requests.** If the other half leaks, write new ones.
- **The caps stay:** 300 characters for a description, each skill's word limit, and 8 KB.
- **Rule files have no rate.** AGENTS.md and CLAUDE.md are always read; the report says so.

## Done when

- SKO-1 to SKO-9 in entry 3 pass. SKO-1, SKO-4 and SKO-5 gate step 1; SKO-2, SKO-3 and SKO-9 gate step 2; SKO-6 and SKO-7 gate step 3; SKO-8 gates step 4.
- Step 1 has also run once for real, and its report gives each skill's rate on each pair and what the first pair cost. No pair has been run in full yet (2026-12-24), so nobody knows how our skills do today.
- Every skill that missed the goal has a new description, judged on the requests its writer didn't see.
