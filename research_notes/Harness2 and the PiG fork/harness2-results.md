# 03. Results, costs and how it fails

Sources: arXiv 2610.14224v1 (pages are the PDF's; figures read from the PDF rendered at 300 dpi where the text layer lacks numbers), the repository's issues (fetched 2026-12-11), and arXiv 2607.12227v4 for the matched-budget comparison.

## How the paper measured

- **Benchmarks** (pp. 18 to 20): WorkBuddy-Bench test halves of 40 code, 35 web and 25 office tasks; JobBench's 34 test tasks; LAB's 100-task test set. "Each reported score is the mean over three independent streams" (p. 20), each with a shuffled task order (p. 7).
- **Executors:** Gemini 3.5 Flash and GLM-5, each under stock OpenCode and stock Codex: four configurations. **Editor and selector:** Claude Opus 4.8 at high effort (p. 21). **Judges:** Gemini 3.5 Flash with deterministic checks (WorkBuddy), Claude Opus 4.8 (JobBench), Claude Sonnet 4.6 (LAB) (pp. 19 to 20).
- **Baselines** (p. 20), all run by the authors with Opus 4.8 for revision: ReasoningBank (retrieved memory), Meta-Harness (offline search on the train halves, the only method to use them), Harness Scaling (per-task revision with no scopes, composition or library), and best-of-k with Harness2's own selector.
- **No significance tests;** means and standard deviations over three streams.

## Gains

One step (k = 1) against the unmodified harness, means over three streams with standard deviations (Tables 1 and 2, pp. 8 to 9):

| Executor, harness | WorkBuddy avg. | JobBench | LAB Partial |
|---|---|---|---|
| Gemini 3.5 Flash, OpenCode | 72.4 → 77.5 (+5.1) | 31.5 → 36.0 (+4.5) | 79.9 → 81.9 (+2.0) |
| Gemini 3.5 Flash, Codex | 74.5 → 77.5 (+3.0) | 33.9 → 35.3 (+1.4; SDs 2.6, 3.5) | 71.6 → 75.6 (+4.0; SD 4.5) |
| GLM-5, OpenCode | 64.2 → 75.7 (+11.5) | 20.6 → 24.2 (+3.6) | 59.6 → 71.4 (+11.8) |
| GLM-5, Codex | 64.4 → 75.3 (+10.9) | 23.6 → 24.8 (+1.2; SD 2.3) | 58.1 → 65.9 (+7.8) |

- All twelve pairs rise; two JobBench gains are smaller than a run-to-run standard deviation, and one LAB gain is about one.
- Parallel recursion at k = 5 adds 2.9 to 3.9 points on WorkBuddy, 3.0 to 4.2 on JobBench, 2.6 to 6.7 on LAB (p. 9).
- "Weaker executors benefit more on WorkBuddy-Bench and LAB" (p. 8): GLM-5 with one step passes unmodified Gemini.
- Against the baselines: best on WorkBuddy and JobBench in all four configurations; on LAB, Meta-Harness leads for Gemini 3.5 Flash under Codex, 76.5 against 75.6 (Table 2). "Harness Scaling underperforms the base in seven of the twelve benchmark-configuration pairs." "ReasoningBank falls as much as 6.6 points below the base harness on coding tasks." (p. 8)

### What drives them

- **Ablation** (Table 3, p. 10; Gemini 3.5 Flash, OpenCode, k = 1; WorkBuddy, JobBench): full 77.5, 36.0; without the library 74.4, 34.2; without the two scopes (two generic editors instead) 74.6, 32.3; without composition (the probe the evidence favors, unmerged) 75.9, 34.1.
- **Components** (Table 6, p. 23; WorkBuddy, k = 5, removing a group from the improved harness without re-running improvement): full 80.8 average; without skills 75.5; without scripts 77.1; without the prompt-related group 79.3. "Removing skills causes the largest loss on Code and Web (3.6 and 6.9 points), while removing scripts has the largest effect on Office (7.4 points)." The always-on prose mattered least.
- **Where edits land** (Figure 10, p. 23): skills and scripts are roughly half of all edits; 22% (LAB, WB-office) to 47% (JobBench) of modified files trace to the library, and only 2 to 10% keep half their lines from an entry.
- **Editing without running** (Figure 7 left, pp. 10 to 11): rewriting the base harness with no reference run, no probes and no library cut WB-code from 73.4 to 63.2 and WB-web from 69.9 to 65.0 (WB-office rose, 74.0 to 77.1, read off the chart). With a library built at k = 5, the same unprobed rewrite gained 0.9, 4.4 and 5.1. So editing on reflection alone hurt in two of three domains, and a library built by probing made a cheap rewrite pay.
- **Library transfer** (Figure 7 right, p. 11): a JobBench library helped WorkBuddy one-step refinement by 0.6, 0.5 and 2.9. The leave-one-out re-run (Figure 11, p. 24) gained 1.9 and 1.7, but "This retrospective test uses later-task experience to evaluate cross-task reuse, not online adaptation." (p. 11)
- **Same model as executor and editor** (Figure 8, p. 11; OpenCode, k = 2): "All five models, from GLM-5 to Claude Opus 5, improve on every benchmark." Read off the chart: WorkBuddy +2.1 to +5.9; JobBench +0.9 to +5.5; LAB +1.7 to +13.7. Gemini 3.5 Flash editing itself gained 0.9 on JobBench at k = 2, against 4.5 at k = 1 with Opus 4.8 as editor. No model smaller than Gemini 3.5 Flash was tried.
- **Cross-model transfer** (Figure 12, p. 24): a harness refined for Gemini 3.5 Flash, run unchanged, lifted GLM-5 17.3 points on WB-code, Gemini 3.7 Flash 0.3 on code and 6.4 on office, Opus 4.8 2.6 and 1.1. Transfer varies a lot by model.
- **Tool use** (Table 7, p. 25): tool-error rates fell on all three benchmarks (JobBench 14.4% to 9.1%); calls fell on WorkBuddy and rose on JobBench and LAB.

## Costs

The paper reports compute only as tokens, in Figure 6 (p. 10), "counting all tokens spent before the final deliverable is submitted", executor and improver together, on log axes. Read off the rendered figure (Gemini 3.5 Flash, OpenCode; values approximate):

| | JobBench tokens per task | gain | WorkBuddy tokens per task | gain |
|---|---|---|---|---|
| Base | about 4.7 M | 0 | about 0.31 M | 0 |
| Harness2, k = 1 | about 27 M (about 6 times base) | +4.5 | about 2.4 M (about 8 times) | +5.1 |
| Harness2, k = 5 | about 140 M (about 30 times) | +7.5 | about 12 M (about 39 times) | +8.4 |
| Meta-Harness | about 250 M | about +4.3 | about 20 M | about +4.0 |

- The paper reports no dollars and no wall-clock time. Raw tokens understate the money: the improver's tokens are Claude Opus 4.8's, the executor's Gemini 3.5 Flash's or GLM-5's.
- Structure sets a floor on latency: at k = 1, three executor runs in sequence (reference, probe, final) and two improver sessions between them (propose, compose). The authors: "Parallel sessions can reduce latency when resources permit, but do not eliminate this additional computation." (p. 29). One user's report: a sweep "takes from a few minutes to tens of minutes" (issue #149, anecdote).
- Both Harness2 points lie on the empirical Pareto frontier in Figure 6. That compares methods at their own budgets, not at equal spend.

## Against plain sampling at equal spend

- **Harness2's own chart** (Figure 5, p. 9, WorkBuddy code and office, Gemini 3.5 Flash) plots best-of-k with the same selector as grey bars. At the same k, Harness2 leads by about 3 to 6 points. But Harness2 at k spends 4k executor runs and 3k improver sessions; best-of-k spends k runs and one selector session. At four runs each, read off the chart: Harness2 k = 1 about 76.5 against best-of-4 about 77.1 on code, about 79.5 against about 78.3 on office; Harness2 still spends three improver sessions more. Issue #243 makes the same point.
- **Best-of-k fell from k = 4 to k = 5** on code (about 77.1 to 74.9), the selector failing to use the extra sample, which fits the selection failures below.
- **Independent study** (arXiv 2607.12227v4, Allen Institute for AI and University of Washington, Terminal-Bench 2.1, three frontier models, budget K = 5 for every method): without tests, harness evolution averaged 67.4 and per-task harness revision 71.8, against 68.2 for the unmodified harness and 72.3 for parallel sampling with self-selection (Table 1, p. 6); "iterative harness revision can actively hurt a strong model when the revision process is guided only by the agent's own judgment" (p. 6). With tests, parallel sampling reached 82.0 pass@1, per-task revision 75.5, harness evolution 69.7 (Table 2, p. 6). On 34 held-out tasks an evolved harness averaged 63.2, the same as the unmodified harness (Table 3, p. 7). Where it did pay: long-horizon games with rich, verifiable feedback, ARC-AGI-3 and EdgeBench, by 80% and 11% relative (pp. 8 to 9).

## How it fails

The paper's own failure analysis (§E.6, pp. 25 to 26, Figure 14) groups nine regressions, scored after the fact:

1. **The blind selector picks a weaker output.** "on WB-code, an output scoring 55 is chosen over one scoring 95" (p. 25), on the grounds "the complete, plainest implementation"; on LAB 54 to 26, because "Coverage is what the criteria reward; the selector ranked precision." (p. 26)
2. **A wrong premise spreads to every candidate.** A rule "keep key = name storage; it must not be 'fixed'" capped all four candidates (50 to 42); a cache the editor's own checker passed three times lost 11 points: "A checker written by the editor cannot catch the editor's assumption." (p. 26). A LAB skill "pre-decides a position on every adjustment": "Distilled from stock trajectories it cannot score, a prior becomes a rule." (p. 26)
3. **Neither the edit nor the pick:** sampling on all-or-nothing criteria; a judge that crashed; and "The edit worked and bought nothing; 85 of 132 steps went into it." (p. 26)

The authors' limits: "Without ground-truth supervision, refinement relies on behavioral contrasts and model judgment ... They do not guarantee correctness or establish that an adopted change will transfer to a different task." (p. 29)

From outside the paper:

- **No gain in an independent port** (issue #201, 2026-11-12): 80 paired WorkBuddy tasks, two executors, k = 1: 0.890 to 0.877; 28 tasks filtered for headroom at k = 3: 0.827 to 0.824 (p = 0.523). Adopted edits changed the process (fewer exploratory subagents, verification scripts) while "the delivered file — and its score — stay the same"; repeats of a task under an unchanged harness differed by 0.036 in the first round and had a standard deviation of 0.038 in the second, the size of the effects sought. The executors were others than the paper's, and the port was the reporters' own.
- **The library stays empty at k = 1** in another port (issue #197): 30 of 30 reflections returned `NO_ENTRY`, mostly `confounded`, since at k = 1 a skill ships with its trigger line in one candidate, run once. The paper never reports how often entries were written.
- **Benchmark leakage risk:** a Codex rollout fetched its own rubric in validation (docs/EXPERIMENTS.md L98); the release does not restrict the network.
- **Confounds the paper doesn't discuss:** JobBench is judged by the model that edits and selects (Opus 4.8); the selection criteria are hand-written per benchmark and reward what each benchmark rewards (JobBench's "material beyond what was asked costs nothing here"); the release's JobBench prompts are not the paper's Appendix H; "Historical paper runs may have used different tasks, model deployments, and additional local tooling" (PINNED.md L40).

## What is unknown

- Dollar cost and wall-clock time per task, at any k.
- How often the library got an entry, and the library's size per domain.
- Whether the gains survive a compute-matched best-of-k (best-of-4k with a selector), or a selector from another model family.
- Any result for models small enough to run on a laptop or phone, for tasks with private data, untrusted input or outward actions, or for runs a person waits on.
- Whether the released code reproduces the paper's tables.
