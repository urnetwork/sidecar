# Handoff to the implementation developer: the Harness's amplifiers

*2026-12-04. For the developer who builds the Harness and its screens in the apps. The design is DESIGN-COMPUTE.md §31, with pointers in §7, §18.1, §20.9 and §27.7, and DESIGN-UI.md's "Amplifiers". No code has changed. The end-to-end tests are the integration test developer's: [AMPLIFIERS-E2E-HANDOFF.md](AMPLIFIERS-E2E-HANDOFF.md).*

## What was decided

On 2026-12-04 the owner asked how to make the Harness better, and whether it can make a cheap model much better (CO-58). The research is [design/reports/Harness improvements for cheap models.md](design/reports/Harness%20improvements%20for%20cheap%20models.md), checked against every paper it cites. Its answer: a harness can't close the gap to frontier models on hard work, but it can raise a cheap model's floor and cut its cost per solved task on routine work, check its results, and bring a stronger model in when that pays.

The owner chose to build all four of the research's waves, answered ten questions one at a time (CO-59), and asked that pairing a reviewer be easy to set up and explained, and that the Harness lean into these "amplifiers" (UI-29 to UI-31, CO-60). An amplifier is a Harness feature that gets more from a model. The answers:

- **The bench decides** (Q-AMP-1). A model runs lean only when lean costs less per solved task and a paired test is 90% sure it scores at most 3 points lower. A model near that line gets up to 3 more rounds. This replaces the 1-point rule.
- **Checks** (Q-AMP-2). The Harness checks every run's result itself, sends a failure back once, and shows "Checked", "Check failed" or "Not checked". The agent's own "done" never counts.
- **Retries** (Q-AMP-3). Up to 3 fresh attempts with the failure's evidence, then an offer of another model, or the fallback model the person named in advance.
- **The reviewer** (Q-AMP-4, Q-UI-107, CO-60). The person pairs a stronger model with an agent, a program, or every agent on a cheaper model. It's suggested in the model picker and paired in one tap, and the screen says why it pays.
- **Tuning per model** (Q-AMP-5). URnetwork builds teacher packs and tunes guided prompts per model family, only from the bench's tasks, capped at about $1,000 per family each release.
- **Parallel attempts** (Q-AMP-6). On by default for cheap models the bench shows gaining from them. This was not the recommendation, which was opt-in. The person can turn them off.
- **Memory** (Q-AMP-7). On, from checked, untainted runs only. Each entry can be seen and erased.
- **Targets** (Q-AMP-8). In a tainted run, an action of kind 24, 25 or 26 whose target was copied from untrusted text always goes to the person. Page fetches keep their rules.
- **Readers** (Q-AMP-9). A sub-agent's typed answer, checked against its parent's schema, leaves the parent untainted.
- **Training open models** (Q-AMP-10). A costed proposal after M13b, nothing before.

Also fixed today: MODES-HANDOFF.md's rule on `context_edit` cited I-7 and I-8. It now cites §24's R-CTXH-1 and R-CTXH-2, as does DESIGN-COMPUTE.md §7.13.

## Read first

1. [DESIGN-COMPUTE.md §31](DESIGN-COMPUTE.md#31-amplifiers-more-value-from-every-model), all of it. 31.4 to 31.14 are what you build; 31.3 is why.
2. §7.4's table: the Length stop, Compaction, Retry and Max turns rows, and the new Guardrails and Checks rows. §7.5's `result_read` and `reviewer_ask`, §7.8's "Targets and readers" bullet, and §7.9's "Readers" paragraph.
3. §18.1's changed bullets: Score and cost, How sure, What it costs, Valid tasks, Held-out tasks and Injection tasks.
4. §20.9's new `untrusted text` line in the skill, and §27.7's `untrusted_target` rule.
5. DESIGN-UI.md's [Amplifiers](DESIGN-UI.md#amplifiers), screens T28 to T31, and Q-UI-107. The copy there is the owner's direction (UI-31).
6. INTEGRATION.md's BOT-9 to BOT-12, MODEL-10, ENC-7 and SAFE-4: the end-to-end tests your code has to pass.

## Build this

| # | Wave | What | In the design | In the code |
|---|---|---|---|---|
| 1 | 0 | The bench's paired rule with its extra rounds; pass^3, cost per solved task, results by size and per-call rates; the do-nothing and oracle runs; 20 held-out tasks | §31.4, §18.1 | the bench: its tasks in this repository under `bench/` ([owner decision 1137](DESIGN.md#od-1137), 2026-12-23; first a private repository), and its writes into the policy and the manifests |
| 2 | 0 | The probe for each model at each provider; the router sends no Harness run of a model to a provider whose probe failed | §31.4 | the bench; `infer_router.go` |
| 3 | 1 | Each call checked against the agent's tools and the tool's schema before its tier, approvals and taint, answered with the valid choices in at most 1 KiB | §31.5 | `harness_tools_run.go`, `harness_tool_registry.go` |
| 4 | 1 | Loops: a note, then a reset to before the loop as a branch of the record, then a `loop` stop; in lean mode only the stop, at 5 | §31.5 | `harness_turn.go`, `harness_record.go` |
| 5 | 1 | A cut response's failure says so; a cut final answer is continued, at most twice | §31.5 | `harness_turn.go` |
| 6 | 1 | Results over the model's cap shown as head and tail with a notice and the record id; `result_read`, in the small set | §31.5, §7.5 | `harness_tools_run.go`, `harness_tool_record.go`, `harness_tool_set.go` |
| 7 | 1 | Compaction in two stages, the summary in fixed sections, clearing batched for the cache; `tools_load` with a provider's deferred tool definitions where it has them | §31.6 | `harness_compact.go`, `harness_settings.go`, `harness_tool_set.go` |
| 8 | 1 | The skill's `untrusted text` line, in both modes | §20.9 | the skill's text |
| 9 | 1 | Outcome checks by kind: tests, parsing, read-backs, the report's claims against the record; `check` on `agent_end`; the words in the apps and `ur harness` | §31.7; DESIGN-UI.md T29 | a new check file beside `harness_turn.go`; `harness_event.go`; the apps |
| 10 | 2 | The catalog's settings per model: edit format (with `apply_patch` and whole-file `write`), working budget, reasoning effort, compaction policy, meter wording, parallel attempts, a suggested reviewer, and each amplifier's "in our tests" figures | §31.8, §31.4, §6.3 | `infer_catalog.go`'s `InferCatalogEntry`; `harness_tool_files.go` |
| 11 | 2 | Verify-then-retry, `check_failed`, and the person's fallback | §31.9 | `harness_retry.go`, which today retries transport errors only; `harness_turn.go`; the spec's `Fallback` |
| 12 | 2 | Early stops, parse gates on `edit`, `write` and `bash`, the environment note in an enclave, tool descriptions that state their return shapes | §31.9 | `harness_turn.go`, `harness_tool_files.go`, each tool's `Description()`, the enclave profile |
| 13 | 2 | Teacher packs and per-family prompt tuning: the pipeline, the policy's fields, admission on the held-out tasks, the cap | §31.10 | the bench's pipeline; the policy pipeline (M12a) |
| 14 | 2 | The reviewer: its two gates, `reviewer_ask`, the cap of 5, the meter line, `Reviewer` and `Fallback` in `HarnessAgentSpec` and a program's manifest, `harness.default_reviewer`, `ur harness reviewer`; in the apps, the picker's suggestion, Settings' default and the cards' Amplifiers, with their copy | §31.10; DESIGN-UI.md Amplifiers, T28, T31 | `harness_agent.go`, `harness_launch.go`, a new reviewer file; the apps |
| 15 | 3 | Parallel attempts: sub-runs in copies of the workspace, the check picking, the reviewer breaking ties, the budget's gate and the person's switch | §31.11 | `harness_launch.go`, `harness_workspace.go` |
| 16 | 3 | Rubric judges for research and file tasks | §31.11 | a judge sub-agent beside the check file |
| 17 | 3 | Long runs: a status-only list, progress notes, fresh sessions with a handoff | §31.11 | §24.7's continue; `work_items` |
| 18 | 3 | Memory: entries in the vault, what gets in, 3 most like the task, Settings › Memory | §31.12; DESIGN-UI.md T30 | a new memory file beside `harness_record.go`; the apps |
| 19 | 3 | `untrusted_target` for kinds 24 to 26 | §31.13, §27.7 | the classifier's always-ask rules; `harness_untrusted.go` for what the run read |
| 20 | 3 | Readers: `answer_schema` on `agent_launch`, the schema check, the parent left untainted, each value's origin kept | §31.13, §7.9 | `harness_tool_agents.go`, `harness_untrusted.go` |
| 21 | 3 | Injection tasks in the bench, their results in the catalog | §31.13, §18.1 | the bench; `infer_catalog.go` |
| 22 | 3 | Harness search per model family, within the cap | §31.14 | the bench's pipeline |

Waves 0 and 1 come with the loop in M11. Wave 2's items 10, 13 and 14 come in M12a, and items 11 and 12 in M13a, except the environment note, which comes with the enclave profile. Wave 3 comes in M14. Until the bench has measured a model, it runs guided with no pack, setting or reviewer, so nothing here waits on the bench.

## Rules

- Approvals, taint, budgets, profiles and the record keep their rules. An amplifier changes how an agent works, not what it may do.
- URnetwork's packs, tuning and search use only the bench's tasks and made-up ones, never anyone's runs (R-AMP-7).
- A check is never an outward action. The agent's own "done" never counts as success.
- Only the person pairs a reviewer or sets a fallback, never an agent. A reviewer reads and advises; it never acts.
- An "in our tests" figure is the bench's, from held-out tasks, rounded, and shown only where measured. No figure compares URnetwork with anyone else.
- Memory takes entries only from checked or approved runs that read nothing untrusted, and never from the cheap model's own free summary.
- `untrusted_target` covers kinds 24, 25 and 26. Page fetches keep their rules. An action whose target is a value from a tainted reader is treated as tainted for that action alone.
- No AI attribution in commits.

## Tests

The end-to-end tests are the integration test developer's ([AMPLIFIERS-E2E-HANDOFF.md](AMPLIFIERS-E2E-HANDOFF.md)). They drive the Harness through the sdk with scripted models, so a scripted model's slips, a scripted reviewer and test policies with settings and figures must work like real ones.

Unit tests are yours:

- Each guardrail: a call to a missing tool, a bad argument, the nearest path; each loop stage; a cut call and a cut final answer; a capped result and `result_read`.
- The paired rule at its edges: an interval spanning -3, the extra rounds, a model still undecided.
- A check of each kind, `check`'s three values, and a claim the record contradicts.
- Retries: three attempts, `check_failed`, a fallback set by the person, and none settable by an agent.
- The reviewer: no consult unless paired, the cap, the delivery consult kept as the budget runs low, a tainted consult.
- Memory: a tainted run adds nothing; erasing an entry removes it from the next run.
- `untrusted_target`: a target only in untrusted text asks; one in the person's words doesn't, even when a mail repeats it.
- Readers: a free string or more than 32 values refused at launch; a value used as a target asks.

No existing test reads the changed sections, so none should fail. No Go test was run for this change.

## Estimate

About 15 to 21.5 engineer-months ([DESIGN-COMPUTE.md §19.4](DESIGN-COMPUTE.md#194-effort-and-staffing)): 3.75 to 5.5 in M11 for waves 0 and 1, 3.5 to 5 in M12a, 1.75 to 2.25 in M13a, and 6 to 8.75 in M14. The whole build is now about 113 to 156.5 engineer-months.

The first release's path grows by about two thirds of a month to one month in M11, and about half a month in M13a, unless track H grows. Wave 0's bench work stays off the path, since a model the bench hasn't measured runs guided, and the M12a and M14 parts fall outside the first release.

## Not done yet

- The bench itself, its tasks in this repository under `bench/` ([owner decision 1137](DESIGN.md#od-1137)): its paired rule, the probes, the held-out tasks and the injection tasks are build work.
- `work_plan` and `work_items` still need their rows in DESIGN-COMPUTE.md §7.5, as before (UI-28's fold).
- The apps' mockups don't show T28 to T31 yet. DESIGN-UI.md describes them, as it does T25 to T27.
