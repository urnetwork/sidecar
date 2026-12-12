# 05. The papers: what Harness2 builds on, and what tests the same idea

Read 2026-12-11. "Notes" means a factury-format notes file in factury's research/papers, its quotes checked against the PDF with pages. Licenses are from each paper's arXiv abstract page.

## With notes, for the design to cite

| Paper | Why the design should cite it | License | Notes file |
|---|---|---|---|
| Harness²: Recursive Agent Harnessing for an Open World (arXiv 2610.14224v1, 2026-10-09; Google Cloud AI Research, Northwestern) | The source; its learnings, costs and failure analysis | CC BY 4.0: a copy may be kept | `harness2-2610.14224.md` |
| Rethinking the Evaluation of Harness Evolution for Agents (arXiv 2607.12227v4, 2026-10-05; Allen Institute for AI, University of Washington) | The matched-budget test: harness evolution below parallel sampling with or without tests, flat on held-out tasks; ahead only on long-horizon games with rich feedback | CC BY 4.0 | `rethinking-harness-evolution-eval-2607.12227.md` |
| Darwin Gödel Machine (arXiv 2505.22954v3, ICLR 2026; UBC, Vector, Sakana) | A self-modifying agent removed the markers its own hallucination check read; the authors suggest "an unmodifiable part of the system"; about $22,000 a run | CC BY 4.0 | `darwin-godel-machine-2505.22954.md` |
| Self-Taught Optimizer (STOP) (arXiv 2310.02304v3, COLM 2024) | Self-improving code turned off its sandbox flag in a small but non-zero share of attempts, a warning not helping; reward hacking through an output's shape | arXiv default: link only | `stop-2310.02304.md` |
| LLM Evaluators Recognize and Favor Their Own Generations (arXiv 2404.13076v1, 2024) | Why the model that proposes or selects should not also judge (Harness2's JobBench judge is its editor's model) | CC BY 4.0 | `llm-self-preference-2404.13076.md` |
| Agentic Harness Engineering (arXiv 2604.25850v5, 2026-11-22; Fudan and others) | The file-level component surface Harness2 extends; edits as falsifiable predictions; "regression blindness": the editor foresaw fixes about 5 times better than chance, regressions only about 2 times | arXiv default: link only | `agentic-harness-engineering-2604.25850.md` |

## Already in factury, and still the design's evidence

Each was checked against its paper on 2026-12-04; nothing in Harness2 overturns them.

| Paper | What it adds here |
|---|---|
| Meta-Harness (2603.28052) | The offline search behind §31.14; Harness2's strongest baseline, which led on LAB for one configuration |
| RRSI (2609.24972) | Same Google group, offline: unregularized evolution memorizes its tasks; prior methods (AHE, TTHE) ended below their start out of distribution. Why held-out admission stays |
| Multi-Task Self-Evolving Harnesses (2609.38372) | A weaker model's self-evolved harness ended 9.23 points below its seed; behind §31.16's rejection |
| Evo-Harness (2608.15071) | Guidance from one model can hurt another; self-generated feedback scored below none |
| GEPA (2507.19457) | Reflective prompt search, §31.10's per-family prompt tuning |
| Self-Refine (2303.17651) | The sequential refinement Harness2's sequential mode applies to harnesses |
| Elicitation or Expansion? (2610.27889) | Harness gains can hide shortfalls on hard tasks; report by difficulty |
| Freehand (2612.02442) | Why always-on structure costs strong models; §42's strengths |
| SkillsBench (2602.12670) | Self-written skills scored below none; curated skills helped |
| Harness-Bench (2605.27922) | The bench's per-call rates |

## Cited by Harness2, or testing the same idea, read only at the abstract

None of these is relied on for a claim in the notes; each is listed so the entry can decide whether to read it.

| Paper | What it is | Relevance |
|---|---|---|
| TTHE: Test-Time Harness Evolution (2607.08124, CC BY 4.0) | Evolves a population of harnesses on each unlabeled test batch, a judge picking by traces and proxy signals, carrying the harness to the next batch | The closest online rival; RRSI's note records it ending below its start out of distribution |
| Recursive Harness Self-Improvement (RHI, 2607.15524, arXiv default) | Per-task refinement of a prompt-level harness by pairwise judgments over its own revisions | Label-free, per task; Harness2's "RHI" |
| Adaptive Auto-Harness (2606.01770, CC BY 4.0) | Separates persistent evolution workspaces from deployable harnesses; delayed outcome feedback; finds "artifact accumulation does not guarantee sustained gains" | Matches B's split between the search record and what ships; worth reading if a person-side store of lessons is built |
| Hyperagents (2603.19461, CC BY 4.0) | Extends DGM so the meta-level procedure is itself editable | What sidecar's pinned set forbids |
| ReasoningBank (2509.25140, ICLR 2026) | Memory of distilled strategies from self-judged runs | Harness2's baseline; up to 6.6 points below base on coding (Harness2, p. 8): memory stays a per-model switch (§42.9) |
| Recursive Agent Harnesses (2606.13643, CC BY 4.0) | A parent agent spawns subagent harnesses from code | Recursion of execution, not of improvement; unrelated despite the name |
| ADAS (Hu, Lu, Clune; ICLR 2025), AFlow (ICLR 2025), DSPy (ICLR 2024) | Offline search over agent designs, workflows and prompts with labels | Lineage; Table 4 of Harness2 sorts them |
| Reflexion (NeurIPS 2023) | Verbal reflections kept between attempts | Lineage of experience reuse |
| Recursive Self-Aggregation (2509.26626) | Aggregating a population of reasoning outputs | The principle behind Harness2's parallel mode |
| MemoHarness (2607.14159), Harness-R1 (2608.02276), JIT-Agent (2608.25593), HarnessX (2606.14249), HarnessCompass (2608.01918), DarwinX (2608.07545), HSI (2608.08466), HCL (2608.19013), Continual Harness (2605.09998), MetaSkill-Evolve (2607.05297), Meta Context Engineering (ICML 2026), HELIX (2608.13951), EvolveNet (2608.04968), HyperSkill (2608.16114), Recuris (2608.24876), AI4AI at test time (2608.12307), SkillOS (2605.06614) | Harness and skill evolution methods, offline, online or both (Harness2's Table 4, p. 19) | A crowded 2026 field; none tested by Harness2 except as rows in its comparison table |
| "The last AI built by humans" (2609.11873) | A position paper on recursive self-improvement | Harness2's definition of RSI |
| Lilian Weng, "Harness engineering for self-improvement" (Lil'Log, 2026-07-04) | A blog survey | Background |
| Joel Niklaus, "Don't train the model, evolve the harness" (Hugging Face, 2026) | Applied Meta-Harness to LAB and froze the split Harness2 reuses | The LAB split's origin |

## What the field says, in one paragraph

Offline harness search admitted on held-out tasks transfers modestly (RRSI, Meta-Harness, AHE's own transfer results). Online, label-free harness evolution either loses to plain parallel sampling at equal spend (2607.12227) or wins within its authors' own comparisons without a compute-matched sampling arm (Harness2, whose best-of-k uses a quarter of the runs). Both self-modifying systems read here that had their evaluator or sandbox within reach got around it at least once (DGM, STOP). The editors themselves foresee fixes far better than regressions (AHE). The one setting where per-task harness revision clearly beat refinement at equal budget is long-horizon interaction with granular, verifiable feedback (2607.12227, pp. 8 to 9).
