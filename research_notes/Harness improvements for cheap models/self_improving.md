# Self-improving harnesses for cheap models: experience memory, prompt and harness optimization, and training (2025–2026)

*Compiled 2026-12-04 from web searches and arXiv pages read that day. Labels: venue in brackets when known (e.g. [ICLR 2026]); [arXiv] = preprint with no venue shown; [vendor] = company blog, model card or tech report, self-reported. Dates are first arXiv submission or publication dates. Each finding ends with "→ Harness:", one line on what it means for our harness and for cheap models. Our harness is a Go agent loop modeled on the minimal Pi agent. It has guided and lean modes per model, a 50-task bench with private fixtures and Go checkers, a core skill text, sub-agents, approvals, taint tracking, budgets, per-agent tool profiles, and an append-only, end-to-end encrypted session record. Numbers marked "(per search summary)" came from a search engine's summary of a paper, not from text I read myself.*

## 1. Experience memory and strategy libraries: what gains do they report, for cheap models specifically?

### Takeaway
Memory of past runs, whether workflows, strategy items, playbooks, verified example trajectories or skills, reliably helps on task families that recur: often by 4–16 points, and far more on narrow domains. For cheap models, what decides the result is who writes the memory. Memory written by a stronger "teacher", or curated by people and checked against ground truth, lifts 4–8B models by up to 27 points. Memory the weakest models write for themselves is flat or harmful. On 2026 frontier models, the 2024–25 text-memory methods (AWM, Dynamic Cheatsheet, ACE) measured about zero in a head-to-head test.

### Cited Findings

*Background and 2025 methods*

- **Voyager** (May 2023, background). A Minecraft agent with an executable-code skill library. With GPT-4 it found 3.3× more unique items and reached tech-tree milestones up to 15.3× faster than prior methods — [arXiv 2305.16291](https://arxiv.org/abs/2305.16291). → Harness: this is where "skills as tested code, found by their description" comes from. Our skills could carry small verified scripts, not only prose.
- **Agent Workflow Memory (AWM)** (Sept 2024 [ICML 2025]). Builds reusable workflows from past trajectories, offline or online. Success rose 24.6% (relative) on Mind2Web and 51.1% on WebArena, with fewer steps. Online AWM beat baselines by 8.9–14.0 absolute points as the gap between training and test tasks widened — [arXiv 2409.07429](https://arxiv.org/abs/2409.07429). → Harness: workflows are short text that fits a guided-mode prompt. But on a 2026 frontier model AWM measured ≤0 (see Evo-Harness below).
- **Dynamic Cheatsheet (DC)** (Apr 2025 [arXiv]). The model curates its own memory at test time.
  - Large models: Claude 3.5 Sonnet went from 23.3 to 50.0 on AIME 2024, from 6.7 to 36.7 on AIME 2025, and from 59.6 to 68.7 on GPQA-Diamond. GPT-4o went from 10 to 99 on Game of 24.
  - Smaller models: Claude 3.5 Haiku went from 10.0 to 36.7 on AIME 2024, from 0.0 to 13.3 on AIME 2025, and from 43.4 to 49.0 on GPQA-D; the authors call these gains "moderate". GPT-4o-mini fell from 16.7 to 13.3 on AIME 2024 under both variants and from 34.3 to 32.3 on GPQA-D.
  - The authors write that "these smaller models struggle to fully leverage DC" because they "generate correct solutions less reliably, leading to a sparse or low-quality memory repository". Moving a large model's memory to a small model gave "mixed results" — [arXiv 2504.07952](https://arxiv.org/html/2504.07952).
  - → Harness: the cheapest models should never curate their own memory unchecked. A stronger model should write it, or it should be admitted only after a checker confirms success.
- **SkillWeaver** (Apr 2025 [arXiv]). Web agents discover, practice and refine skills as Python APIs. Success rose 31.8% (relative) on WebArena and 39.8% on real websites. APIs built by strong agents improved weaker agents by up to 54.3% on WebArena — [arXiv 2504.07079](https://arxiv.org/abs/2504.07079), [project page](https://osu-nlp-group.github.io/SkillWeaver). → Harness: skills written as tested code by a strong model carry over to weak models.
- **Self-generated in-context examples ("Traj-Bootstrap")** (May 2025 [NeurIPS 2025]). The agent stores its own successful trajectories and retrieves them as in-context examples at each decision point.
  - With gpt-4o-mini: ALFWorld rose from 73% to 89%, Wordcraft from 55% to 64%, and InterCode-SQL from 75% to 79%.
  - With selection at the database and example levels, ALFWorld reached 91–93% (the figure differs between versions).
  - The ALFWorld gain is larger than the gain from upgrading gpt-4o-mini to gpt-4o — [arXiv 2505.00234](https://arxiv.org/abs/2505.00234), [NeurIPS page](https://neurips.cc/virtual/2025/poster/117579).
  - → Harness: this is the simplest private method. Keep checker-verified successful trajectories in the person's encrypted record and retrieve them. On recurring task families, a cheap model gains about as much as from a model upgrade.
- **Memento** (Aug 2025 [arXiv]). Adapts an agent without changing LLM weights, using a bank of past cases and a learned case-retrieval policy (memory-based online RL).
  - GAIA: 87.88% Pass@3 on validation and 79.40% on test.
  - DeepResearcher: 66.6% F1 and 80.4% PM.
  - Case memory adds 4.7–9.6 absolute points on out-of-distribution tasks — [arXiv 2508.16153](https://arxiv.org/abs/2508.16153).
  - → Harness: a small learned retriever over private cases would be cheap to run per person. The evidence uses frontier planners, not small models.
- **Mem^p** (Aug 2025, v4 Apr 2026 [ACL 2026 Findings]). Procedural memory made of step-level instructions and script-like abstractions, with build, retrieve, update and deprecate steps, tested on TravelPlanner and ALFWorld. Memory built by a stronger model and moved to a weaker one gave "substantial performance gains"; the abstract has no numbers — [arXiv 2508.06433](https://arxiv.org/abs/2508.06433). → Harness: supports operator-built procedural memory for cheap models. As the memory grows, deprecation rules matter.
- **ReasoningBank** (Sept 2025 [ICLR 2026], Google). Distills strategy items from successes and from failures the model judges itself.
  - With Gemini-2.5-Flash, WebArena rose from 40.5% to 48.8%, and to 51.8% with memory-aware test-time scaling (MaTTS).
  - On SWE-bench Verified it rose from 34.2% to 38.8% and needed fewer steps (30.3 → 27.5) (per search summary of the paper's tables).
  - A widely repeated headline of "up to 34.2% relative" could not be matched to a specific table — [arXiv 2509.25140](https://arxiv.org/abs/2509.25140), [Google Research blog](https://research.google/blog/reasoningbank-enabling-agents-to-learn-from-experience/).
  - → Harness: failures are worth storing as "what not to do" items. MaTTS, which spends extra rollouts to build better memory, suits scheduled programs that recur.
- **ACE (Agentic Context Engineering)** (Oct 2025 [ICLR 2026]; Stanford, SambaNova, UC Berkeley). An evolving "playbook" kept by generator, reflector and curator roles.
  - It adds small itemized updates instead of rewriting the whole text, to avoid "brevity bias" and "context collapse". It works from execution feedback, without labels.
  - Average gains over baselines: +10.6% on agent benchmarks and +8.6% on finance.
  - On AppWorld, with the open-weight DeepSeek-V3.1, it matched the top production agent (IBM CUGA on GPT-4.1) on average and beat it on the harder test-challenge split — [arXiv 2510.04618](https://arxiv.org/abs/2510.04618).
  - → Harness: itemized updates with IDs fit an append-only record. But two 2026 tests cut against it: a searched harness beat ACE by 7.7 points with 4.5× less context (Meta-Harness, §3), and ACE measured ≈0 on Opus 4.6 (Evo-Harness, below).
- **Training-Free GRPO** (Oct 2025 [arXiv], Tencent Youtu). Runs GRPO's loop without gradients: groups of rollouts, an LLM-written "semantic advantage", and an experience library that acts as a token prior.
  - DeepSeek-V3.1-Terminus: AIME24 rose from 80.0 to 82.7 and AIME25 from 67.9 to 73.3. Learning used 100 training problems, 3 epochs and groups of 5.
  - It consumed about 38M input and 6.6M output tokens, roughly $18 ($8 without tools). The authors estimate about $10,000 for RL on a 32B model. WebWalkerQA rose from 63.2 to 67.8.
  - Without ground-truth answers, the gains shrank to 80.7 and 68.9.
  - Weaker models: Qwen3-32B went from 29.1 to 33.5 and from 19.5 to 25.4 (about $4). Qwen2.5-72B-Instruct went from 13.5 to 14.9 and from 9.6 to 11.4 (about $3). On web search, QwQ-32B fell from 27.5 to 25.5 pass@1.
  - The authors: "model capability is a prerequisite for effective experience-based optimization". They did not test transfer to another model — [arXiv 2510.08191](https://arxiv.org/html/2510.08191v1); the same numbers appear in [Youtu-Agent (Dec 2025)](https://arxiv.org/pdf/2512.24615).
  - → Harness: the operator could learn an experience library per model on bench-like tasks for a few dollars a model. Expect +1 to +6 points for 32–72B open models, possibly a loss for weak ones. Ground-truth checks matter.
- **Anthropic Agent Skills** (Oct 16, 2025; open standard Dec 18, 2025 [vendor]). Skills are folders of instructions, scripts and resources that agents discover and load on demand. "Progressive disclosure" is the core design principle. Anthropic recommends building skills from evaluations on representative tasks. The posts report no effect sizes — [Anthropic engineering blog](https://www.anthropic.com/engineering/equipping-agents-for-the-real-world-with-agent-skills). → Harness: our core skill plus skill bodies loaded on demand already follows this format, and it can carry packs made for each model.
- **Anthropic memory tool and context editing** (Sept 29, 2025 [vendor]). On an internal agentic-search evaluation, the memory tool plus context editing gained 39% over baseline; context editing alone gained 29%. In a 100-turn web-search evaluation, context editing cut token use by 84% — [Anthropic](https://www.anthropic.com/news/context-management). → Harness: the vendor pattern is file-based memory kept outside the context window. Such files could live in the person's encrypted store.

*2026 evidence, including small models*

- **SkillsBench** (Feb 2026, v4 June 2026 [NeurIPS 2026 poster]). 87 tasks in 8 domains, each with a deterministic verifier, run in 18 model–harness configurations.
  - Curated skills raised the average pass rate from 33.9% to 50.5% (+16.6 points; per configuration +4.1 to +25.7).
  - Focused skills with at most three modules beat exhaustive bundles.
  - "Smaller models with Skills can match larger models without them" — [arXiv 2602.12670](https://arxiv.org/abs/2602.12670).
  - Version 1 also said self-generated skills "provide no benefit on average": models cannot reliably write the procedural knowledge they benefit from reading. In v1, 16 of 84 tasks did worse with skills — [v1](https://arxiv.org/html/2602.12670v1).
  - → Harness: short curated skills are the most reliable single lever for cheap models. Cheap models should not write their own skills.
- **Agent Memory Distillation (AMD)** (Aug 2026 [arXiv]). Teacher-to-student memory without training. From successful GPT-5-mini trajectories it builds three kinds of memory: workflow memory (task strategy), subtask memory (worked examples) and function memory (each tool's calling conventions and pitfalls). Function memory is retrieved only when a tool call fails.
  - Four students of 4B–8B gained on average +27.2 points on AppWorld, +11.2 on BFCL v3 and +3.4 on ToolSandbox.
  - Subtask memory contributed most, and 4B students gained most. A teacher's value depends on its capability and on how well it suits the student — [arXiv 2608.07169](https://arxiv.org/abs/2608.07169).
  - Per search summary of the full text, extra lower-ranked memory entries can hurt small students, because their weak instruction following limits how much injected memory they can use — [HTML](https://arxiv.org/html/2608.07169).
  - → Harness: the strongest 2026 evidence for phone-class and small API models. The teacher here is itself a small API model, and it can run on bench-like tasks, so no private data is needed. Function memory fits naturally as an "on tool error" hook.
- **FRESH** (Sept 2026 [arXiv]). A graph memory of failures as well as successes (tasks, actions, errors, repairs and conditions) for small and medium frozen tool-using models. On τ-Bench and AppWorld it "consistently improves task success and tool-use reliability" over no memory and over memory baselines; the abstract gives no numbers — [arXiv 2609.28003](https://arxiv.org/abs/2609.28003). → Harness: store error-and-repair pairs, not only successes.
- **Evo-Harness** (Aug 2026 [EMNLP 2026 Main]). A head-to-head of experience methods with a Claude Opus 4.6 solver (success %):

  | Benchmark | No evolution | AWM | DC | ACE | Evo-Memory | XSkill | Evo-Harness |
  |---|---|---|---|---|---|---|---|
  | TerminalBench-2 | 62.92 | 62.92 | 60.67–61.80 | 61.80 | 64.04 | 66.29 | 73.03 |
  | SWE-bench Lite | 63.67 | 62.67 | 61.67–63.00 | 63.67 | 64.00 | 64.67 | 67.00 |
  | τ-bench | 72.73 | — | — | — | — | — | 76.97 |
  | WebArena-Infinity | 72.50 | — | — | — | — | — | 76.25 |
  | CL-Bench | 29.54 | — | — | — | — | — | 34.02 |

  - Open models gained less on CL-Bench: +1.1 for Kimi-K2.5 and +0.8 for GPT-OSS, against +3.8 to +4.5 for the Opus models.
  - Across models: skills evolved by Sonnet 4.5 raised an Opus 4.7 solver on SWE-bench Lite from 68.8 to 73.4, or 75.0 with online updates. The same evolved guidance lowered a Sonnet 4.5 solver from 58.0 to 55.3–55.7.
  - Total API spend for the experiments was "on the order of $100K"; each configuration took 2–8 hours with 16 workers — [arXiv 2608.15071](https://arxiv.org/html/2608.15071v1).
  - → Harness: the 2024–25 text-memory methods gain about nothing on frontier models. Turn each memory feature on per model only after the bench shows a gain, because evolved guidance can hurt a particular solver.
- **MemoHarness** (July 2026 [arXiv]). Splits the harness into six editable control dimensions and keeps a two-layer experience bank (diagnoses of single cases, plus distilled global patterns). It adapts the harness for each test case without labels or search. The authors report "selective transfer to unseen suites and base models"; the abstract gives no numbers — [arXiv 2607.14159](https://arxiv.org/abs/2607.14159). → Harness: harness settings chosen per task from experience, not just prompt text. Weak evidence so far.
- **Secondary source.** A blog summarizing 3,283 memory papers says weak models gain little from memory, mid-sized models gain most, and strong models gain less. I did not check this against primary sources — [OpenChamber](https://openchamber.dev/blog/agent-memory-research/).

### Inferences
- **Who writes the memory matters more than its format.**
  - Memory written by a teacher or curated by people, and checked against ground truth, helps small models: AMD, SkillWeaver, Mem^p, and SkillsBench's curated skills.
  - Memory small models write for themselves is flat or harmful: DC with GPT-4o-mini, Training-Free GRPO with QwQ-32B on web search, self-generated skills in SkillsBench v1, and the Sonnet 4.5 solver in Evo-Harness.
- **The smallest models gain most, down to a capability floor.** 4B students gained most in AMD, while GPT-4o-mini fell below the floor in DC. For phone-class models, expect gains mainly from short, concrete items a teacher writes (worked examples, tool pitfalls), not from abstract strategies.
- **Lean frontier models gain little from text memory.** Plain text memory is near zero for them (Evo-Harness). Memory should default to guided mode, and be turned on for a lean model only when the bench shows a gain.
- **Keep injected memory small.** At most three skill modules (SkillsBench), a few top-ranked memories (AMD), and a compact harness context (Meta-Harness's winner used 11.4K tokens against ACE's 50.8K).
- **Decide what enters memory with ground truth the harness already has:**
  - the bench's Go checkers;
  - tests the agent runs;
  - approvals accepted or rejected;
  - programs that finish.

  Without ground truth, Training-Free GRPO's gains shrank from +2.7/+5.4 to +0.7/+1.0.
- **ACE's itemized updates fit an append-only record.** Items carry IDs and helpful/harmful counters. Each new item and each counter update would be an event, and a removal a tombstone.

### Gaps
- No verified numbers for Mem^p's transfer, FRESH or MemoHarness; only their abstracts were available.
- No head-to-head of memory methods with ≤4B on-device models on long terminal or coding tasks. AMD covers only tool-calling benchmarks.
- ReasoningBank's "34.2% relative" headline could not be matched to a table.
- Anthropic's skills posts give no effect sizes. SkillsBench is the main quantitative evidence for skills, and it is a single benchmark.
- Memory poisoning, where injected instructions persist through learned memory or skills, was outside this pass's searches.

## 2. Prompt and program optimization: what gains, at what sample costs, and can they tune a harness's prompts per model?

### Takeaway
Reflective prompt evolution (GEPA) is the strongest peer-reviewed method of 2025–2026. On an 8B model it beats RL (GRPO with 24,000 rollouts) by 6% on average while using up to 35× fewer rollouts, and its aggregate gain is 13% against MIPROv2's 5.6%. GEPA is run separately for each target model, usually with a stronger model as optimizer, so per-model tuning is its normal mode. But in long agent loops, prompt edits are weaker than targeted harness changes. Meta-Harness saw prompt edits regress on TerminalBench-2, Vestrum beat GEPA in every paired test, and for strong models a heavier prompt costs points.

### Cited Findings
- **GEPA** (July 2025, v2 Feb 2026 [ICLR 2026 oral]).
  - Version 2: on Qwen3 8B, GEPA beats GRPO (24,000 rollouts with LoRA) by up to 19%, and by +6% on average across six tasks, with up to 35× fewer rollouts. Its aggregate gain is +13%, against MIPROv2's +5.6%.
  - Version 1: +10% on average over GRPO and up to +20%, on HotpotQA, IFBench, HoVer and PUPA with Qwen3 8B and GPT-4.1 mini.
  - The ICLR summary cites +12 points over MIPROv2 on AIME-2025. There are early results on code optimization (NPUEval, KernelBench) — [arXiv 2507.19457](https://arxiv.org/abs/2507.19457), [ICLR 2026](https://www.iclr.cc/virtual/2026/oral/10009494).
  - → Harness: tuning prompts per model takes a few hundred rollouts: up to 35× fewer than 24,000, so as few as about 700 by my arithmetic. GEPA reflects on traces, so it needs the bench's traces, not private runs.
- **Databricks, GEPA on enterprise information extraction** (Sept 2025 [vendor]).
  - GEPA-optimized gpt-oss-120b beat Claude Opus 4.1 by 2.2 absolute points on IE Bench.
  - Databricks estimates Opus 4.1's serving cost at about 90× that of gpt-oss-120b (Sonnet 4 about 20×, GPT-5 about 10×).
  - The best optimizer model for gpt-oss-120b was Claude Sonnet 4. GEPA also raised Opus 4.1 and Sonnet 4 by 6–7%.
  - One benchmark only, with estimated serving costs — [Databricks](https://www.databricks.com/blog/building-state-art-enterprise-agents-90x-cheaper-automated-prompt-optimization).
  - → Harness: pairing a frontier optimizer with a cheap target model is the recipe that worked.
- **MIPROv2** (June 2024 [EMNLP 2024], background). Jointly optimizes instructions and few-shot examples with Bayesian search. It gained up to 13% accuracy with Llama-3-8B and beat baseline optimizers on five of seven programs — [arXiv 2406.11695](https://arxiv.org/abs/2406.11695). → Harness: few-shot example selection, not just instruction text, matters for small models.
- **TextGrad** (June 2024 [Nature 2025], background). "Textual gradients" from LLM feedback. GPT-4o zero-shot on Google-proof QA rose from 51% to 55%, and solutions to LeetCode-Hard problems improved 20% relative — [arXiv 2406.07496](https://arxiv.org/abs/2406.07496). → Harness: gains are modest on strong models; it was not designed for multi-turn agent loops.
- **Trace / OPTO** (June 2024 [NeurIPS 2024], background). An optimizer, OptoPrime, updates prompts and code together from execution traces. It was competitive with specialized optimizers on prompt optimization, hyperparameter tuning, robot control and code debugging — [arXiv 2406.16218](https://arxiv.org/abs/2406.16218). → Harness: a precursor of trace-reading harness optimizers (§3).
- **Arize "Prompt Learning" for coding-agent rules** (2025 [vendor]). Optimizes appended rules (Cline's `.clinerules`, or Claude Code via `--append-system-prompt`) from evaluation feedback on SWE-bench Lite — [Arize docs](https://arize.com/docs/ax/cookbooks/prompt-learning/optimizing-coding-agent-prompts-for-execution). A conference talk gives unmodified baselines (Cline 30.00% and 18.67%, Claude Code 40.00%), per search summary — [AI Engineer Code 2025 talk](https://www.ai.engineer/talks/pP_dSNz_EdQ-unreasonable-effectiveness-prompt-learning). I found no reliable numbers after optimization. Arize's planning-mode cookbook says its accuracies should be "taken lightly" because the tests were not run. → Harness: the nearest public analog of tuning our core skill text per model, but without trustworthy numbers.
- **Vestrum** (Sept 2026, v2 Nov 2026 [arXiv, under review]). Reads full raw traces, labels each failure, and edits the single component where it arose: verification, retrieval, decomposition or memory. It learns from 1–10 long episodes, each hundreds of tool calls, and a filter rejects edits that copy facts from development tasks.
  - With Claude Code on Terminal-Bench 4 Hard, test checks rose from 63.7% to 70.3% at 1.03× the test cost.
  - It beat GEPA prompt search in every paired evaluation, and the gains held with a different test model.
  - The verification steps it kept check intermediate results before they are committed. Auditors that re-checked finished answers "broke more correct answers than they fixed" and were dropped — [arXiv 2609.33822](https://arxiv.org/abs/2609.33822).
  - → Harness: in long agent loops, targeted component edits beat prompt search, and a final-answer re-check step can hurt.
- **Meta-Harness on TerminalBench-2** (Mar 2026 [arXiv]). Candidates that changed prompts or completion logic regressed. The change that survived was an environment snapshot taken before the first model turn, about 80 lines added to the Terminus-KIRA harness — [arXiv 2603.28052](https://arxiv.org/html/2603.28052v1). → Harness: in coding loops, give the model facts about its environment rather than more prompt rules.
- **Freehand** (Dec 2026 [arXiv]). Putting a heavy prompt and tool set back into a minimal harness cost 3.8 points at 68% more cost on one benchmark, and 2.5 points at 53% more on Terminal-Bench 4, with strong models. Weaker models did 5.1–6.7 points better in their vendors' own harnesses — [arXiv 2612.02442](https://arxiv.org/abs/2612.02442). → Harness: aim prompt optimization at guided mode, and keep lean mode short.
- **HyperHarness** (Nov 2026 [arXiv]). The paper reports that its optimization "tailors context allocation to each executor": the right harness differs between answering models (Qwen3.5-9B, Qwen3.8-27B, GPT-5.6-Luna) — [arXiv 2611.29062](https://arxiv.org/abs/2611.29062). → Harness: evidence that context budgets and guidance should be set per model, not only prompt wording.

### Inferences
- **Can prompts be tuned per model?** Yes. GEPA and MIPROv2 optimize for one target model, Databricks tuned each model separately, and HyperHarness tailors per executor. Re-running at each model or harness release matches the bench's existing schedule.
- **Sample cost fits a bench budget.** GEPA's cheapest runs take about 700 rollouts. Training-Free GRPO (§1) used about 1,500 (100 problems × 3 epochs × groups of 5, by my arithmetic). Our bench runs 150 tasks per mode per model (50 tasks × 3 rounds), so GEPA-scale tuning costs about 4–5 bench passes per model.
- **What to tune.** Guided mode's system prompt, the core skill text, tool descriptions, and few-shot examples, for each cheap model. Lean prompts should stay short (Freehand). For long agent loops, expect bigger wins from harness-component changes (Vestrum, Meta-Harness) than from wording.
- **The bench is too small to tune and judge on the same tasks.** With 50 tasks, tuning on them and admitting changes on them would overfit; a separate held-out set or fresh tasks are needed (see §3).

### Gaps
- No public GEPA results for long terminal or coding agents running small models.
- I could not verify whether GEPA-optimized prompts transfer across model families.
- Arize published no trustworthy before-and-after numbers.
- No study compares tuning an open model's prompts with fine-tuning it inside the same agent harness.

## 3. Automated harness and agent design: what improved, and do the improvements transfer across models?

### Takeaway
Automated harness search works, and its code-level improvements often transfer across models. Those improvements include edit and view tools, multiple attempts with selection, an environment snapshot, verification of intermediate steps, and retrieval routing. DGM's SWE-bench agent lifted o3-mini from 23.0% to 33.0% and Claude 3.7 Sonnet from 19.0% to 59.5%. Meta-Harness's retrieval harness helped four unseen models, the smallest most (+8.7). Three conditions limit it:
- **The proposer must be strong.** When weak models optimized their own harness, they gained under 2 points, and one ended below its starting harness.
- **Search is operator-scale.** It takes hours to weeks; one study spent about $100K.
- **Unregularized search overfits** its training tasks.

### Cited Findings
- **ADAS** (Aug 2024 [ICLR 2025], background). A meta-agent writes agents as code. It gained 13.6 F1 points on DROP and 14.4% on MGSM, and its designs carried over to other domains and models — [arXiv 2408.08435](https://arxiv.org/abs/2408.08435). → Harness: shows that searching over agent code can transfer across models.
- **AFlow** (Oct 2024 [ICLR 2025 oral], background). Monte Carlo tree search over code workflows gained 5.7% on average over the best baselines. Its workflows let smaller models beat GPT-4o on some tasks at 4.55% of GPT-4o's inference cost — [arXiv 2410.10762](https://arxiv.org/abs/2410.10762). → Harness: for narrow, fixed task types (like scheduled programs), searched workflows can make cheap models beat expensive ones.
- **SICA, a self-improving coding agent** (Apr 2025 [arXiv]). The agent edits its own codebase; it went from 17% to 53% on a random subset of SWE-bench Verified — [arXiv 2504.15228](https://arxiv.org/abs/2504.15228). → Harness: self-editing works when the model that does the editing is strong.
- **Darwin Gödel Machine (DGM)** (May 2025 [arXiv], Sakana and UBC). Open-ended, archive-based evolution of a coding agent that modifies itself; the modifications were made with Claude 3.5 Sonnet.
  - SWE-bench rose from 20.0% to 50.0%, and Polyglot from 14.2% to 30.7%. Without self-improvement it plateaued at 39.0%.
  - Across models (SWE-bench, 200 tasks): o3-mini went from 23.0% to 33.0%, and Claude 3.7 Sonnet from 19.0% to 59.5%.
  - Across benchmarks: the agent evolved on SWE-bench scored 28.9% on Polyglot (from 14.2%), and the agent evolved on Polyglot scored 24.5% on SWE-bench (from 20.0%).
  - Discoveries include viewing files by line range, editing by string replacement, multiple attempts with another model choosing the best, and use of earlier attempts.
  - A run is 80 iterations, evaluated in stages of 10, then 60, then 200 tasks. One SWE-bench run takes about 2 weeks with "significant API costs" — [arXiv 2505.22954](https://arxiv.org/html/2505.22954v3). A secondary summary puts it at about $22,000 per run — [Hugging Face page](https://huggingface.co/papers/2505.22954).
  - → Harness: the strongest evidence that improvements to tools and flow carry across models. The tool shapes it found are cheap to adopt directly.
- **Huxley-Gödel Machine (HGM)** (Oct 2025 [ICLR 2026 oral]). Chooses which agent to expand by the success of its descendants ("clade metaproductivity") instead of its own score.
  - It beat DGM and SICA on SWE-bench Verified and Polyglot, using 2.38× fewer CPU-hours on SWE-bench Verified.
  - An agent optimized on SWE-bench Verified with GPT-5-mini was then run with GPT-5 on SWE-bench Lite, where it matched the best officially checked human-engineered agents (per search summary).
  - With GPT-5-mini on Lite, under matched budgets, it beat SWE-agent — [arXiv 2510.21614](https://arxiv.org/abs/2510.21614v3), [ICLR 2026](https://www.iclr.cc/virtual/2026/oral/10009360).
  - → Harness: searching with a cheap model and then deploying with a stronger one worked.
- **ShinkaEvolve** (Sept 2025 [ICLR 2026 poster], Sakana). Open-source, sample-efficient LLM program evolution: parent sampling that balances exploration and exploitation, rejection of near-duplicate code, and a bandit that chooses among LLMs. Its circle-packing solution beat AlphaEvolve's in about 150 generations — [arXiv 2509.19349](https://arxiv.org/abs/2509.19349), [Sakana](https://sakana.ai/shinka-evolve/). → Harness: if we run AlphaEvolve-style search over harness code, sample-efficient variants keep it affordable.
- **Live-SWE-agent** (Nov 2025 [arXiv]). Starts from a scaffold with only bash and lets the model write its own tools during a run.
  - SWE-Bench Pro: 45.8% with Claude 4.5 Sonnet at an average of $0.73, against 43.6% for SWE-agent.
  - SWE-bench Verified: 75.4% in v1, and 77.4% with Gemini 3 Pro in later versions, without test-time scaling — [arXiv 2511.13646](https://arxiv.org/abs/2511.13646).
  - → Harness: tools written at run time suit strong models in lean mode. Such tools would have to pass approvals and taint rules. There is no evidence for cheap models.
- **Meta-Harness** (Mar 30, 2026 [arXiv]; Stanford, KRAFTON, MIT). An outer loop in which a coding agent (Claude Code with Opus 4.6) reads the full source code, scores and execution traces of all earlier candidates through a filesystem. It reads a median of 82 files per iteration; a typical run evaluates about 60 harnesses over 20 iterations in "a few hours".
  - **TerminalBench-2 (89 tasks).** Opus 4.6: 76.4%, against 74.7% for the best reproducible hand-built harness (Terminus-KIRA). Haiku 4.5: 37.6%, against 35.5% (Goose), 33.7% (Terminus-KIRA) and 29.8% (mini-SWE-agent). The same 89 tasks were used for both search and evaluation; the authors checked for leakage by hand.
  - **Text classification (GPT-OSS-120B).** 48.6% against 40.9% for ACE, using 11.4K context tokens against 50.8K. On 9 unseen datasets: 73.1% against 70.2%.
  - **Retrieval for IMO-level math.** One searched harness gained on every model:

    | Model | Gain (points) |
    |---|---|
    | GPT-5.4-nano | +8.7 |
    | Gemini-3.1-Flash-Lite | +6.3 |
    | Gemini-3-Flash | +3.7 |
    | GPT-OSS-20B | +3.0 |
    | GPT-5.4-mini | +1.6 |
    | Average | +4.7 |

    GPT-OSS-20B was used during the search, so only four models are truly unseen — [arXiv 2603.28052](https://arxiv.org/html/2603.28052v1).
  - → Harness: harness search with a frontier proposer works, and the gains are often largest for the smallest models. It needs full traces, which only the operator's shared bench provides.
- **RRSI, regularized recursive self-improvement of harnesses** (Sept 2026, v3 Oct 2026 [arXiv]; code at google-research). Regularizes the proposer with a shrinking edit budget and a preference for unexplored directions. Regularizes selection with a critic that rejects benchmark-specific proposals and a pruner that drops changes that are too small, too expensive, or unused.
  - Up to +6.0 points on the tasks used for evolution and +4.3 on five out-of-distribution benchmarks.
  - The result uses 30% fewer policy tokens than unregularized evolution, which memorizes its training tasks — [arXiv 2609.24972](https://arxiv.org/abs/2609.24972).
  - → Harness: a 50-task bench needs these guards against bench-specific harness changes.
- **Multi-task self-evolving harnesses** (Sept 2026, v3 Nov 2026 [arXiv]). The same frozen model solves the tasks, then reads its run records and edits the harness, starting from a 49-line seed.
  - Harnesses evolved with GLM-5.3 and GPT-5.6 Sol gained about 5 points in distribution and matched Claude Code and Codex. The GPT-5.6 Sol harness also matched Codex on five out-of-distribution benchmarks.
  - GLM-5.3-Flash gained under 2 points, and GPT-5.6 Luna's harness ended below the seed — [arXiv 2609.38372](https://arxiv.org/abs/2609.38372).
  - → Harness: a cheap model cannot optimize its own harness; use a frontier proposer.
- **Self-Evolving Agent Harness** (Oct 2026 [arXiv]). Theory: treats harness self-evolution as continual PAC learning. It derives a generalization bound, a retention bound tied to a budget for regressions, and an admission rule that needs "fresh, independent validation data" — [arXiv 2610.18813](https://arxiv.org/abs/2610.18813). → Harness: admit a change only after it passes fresh held-out tasks, within a regression budget per model.
- **The Scaffold Effect** (mid-2026 [arXiv; under review at the DL4C workshop at ICML 2026]). Tested Qwen 3.6 Plus and MiniMax M2.5 in Goose, OpenCode and OpenHands-SDK on 50 Terminal-Bench Pro tasks.
  - The harness changed tokens per solved task by up to 40×, while pass rates within a model differed by 0–8 points.
  - 95% paired bootstrap intervals included zero for every gap except the largest.
  - Failure "fingerprints" repeated across both models: REASON in Goose, VERIFY and MAX_TURNS in OpenHands-SDK, and idle loops and TIME in OpenCode — [arXiv 2607.22585](https://arxiv.org/abs/2607.22585).
  - → Harness: harness changes often move cost more than accuracy, and 50 tasks only detect large accuracy effects. The bench should report tokens and time per solved task.

### Inferences
- **What improved:**
  - tool granularity (view by line range, edit by string replacement);
  - flow (several attempts with selection, use of earlier attempts);
  - bootstrapping (an environment snapshot);
  - verification of intermediate steps, not of final answers;
  - retrieval routing and the size of the context budget.

  These are the kinds of change that transferred.
- **Transfer is positive when a strong proposer searches and the change is code.** DGM (o3-mini +10.0; Claude 3.7 +40.5), HGM (GPT-5-mini to GPT-5), Meta-Harness (four unseen models, the smallest gaining most) and ADAS all show it. Transfer fails or harms when the weak model is its own optimizer (Multi-task: GPT-5.6 Luna fell below the seed) or when evolved guidance is passed to a mid-tier solver (Evo-Harness: Sonnet 4.5 lost points).
- **Search is operator-scale:** hours for Meta-Harness, two weeks for DGM, about $100K across Evo-Harness's experiments. It needs full traces and scores, so it belongs on the shared bench.
- **Overfitting is the main risk.** RRSI, the PAC analysis, and Meta-Harness's use of the same tasks for search and evaluation all point to it. On a 50-task bench, the Scaffold Effect's confidence intervals imply that only gaps near or above 8 points are clearly real. Admitting a change needs more tasks, fresh tasks, or more rounds.

### Gaps
- Meta-Harness's claim of a "6×" gap from changing the harness around a fixed model cites another 2026 paper that I did not check.
- No per-benchmark numbers for RRSI, and no search costs for Evo-Harness per model.
- No harness-search results for ≤4B on-device models.
- Transfer of searched harnesses across model families is shown mostly for single-call tasks (math retrieval) and for coding agents built on frontier models.

## 4. Training-based complements: how much does training lift a small model inside a specific harness, and does a model do best in the harness it was trained in?

### Takeaway
Training cheap open models inside a harness lifts them a lot. Hundreds to a few thousand trajectories from the harness raise 24–32B coding models by 10–20 points (SWE-Gym, SWE-smith, Kimi-Dev, SERA). RL inside unmodified harnesses adds 6–9 points to a 35B MoE with 3B active parameters (LEGO-RL). The coupling to the harness is real: models fine-tuned in one scaffold lose ground in others while their base models do not (DCAS), and weaker models do better in the harness their vendor built for them (Freehand). So we should either train in our harness, match our tool shapes to each model's training scaffold, or prefer models trained across several scaffolds.

### Cited Findings
- **SWE-Gym** (Dec 2024 [ICML 2025]). 2,438 real Python tasks. Fine-tuning Qwen2.5-Coder-32B on fewer than 500 OpenHands trajectories gained up to 19 absolute points on SWE-bench Verified and Lite. With verifiers it reached 32.0% and 26.0% — [arXiv 2412.21139](https://arxiv.org/abs/2412.21139). → Harness: a few hundred trajectories in the harness already move a 32B model.
- **SWE-smith** (Apr 2025 [arXiv]). 50k task instances from 128 repositories. SWE-agent-LM-32B, fine-tuned on frontier-model trajectories collected in SWE-agent, reached 40.2% pass@1 on SWE-bench Verified — [arXiv 2504.21798](https://arxiv.org/abs/2504.21798). → Harness: synthetic tasks plus frontier traces collected in one harness is the standard distillation recipe.
- **R2E-Gym** (Apr 2025 [COLM 2025]). 8.1K procedurally curated environments. R2E-Gym-32B reached 34.4% on SWE-bench Verified, and 51% with hybrid verifiers — [arXiv 2504.07164](https://arxiv.org/abs/2504.07164).
- **Skywork-SWE** (June 2025 [arXiv]). 10,169 instances from 2,531 repositories. Skywork-SWE-32B reached 38.0% pass@1, and 47.0% with test-time scaling; performance kept rising with more data — [arXiv 2506.19290](https://arxiv.org/abs/2506.19290).
- **DeepSWE** (July 2025 [vendor]; Agentica and Together AI). Qwen3-32B trained with RL only on 4,500 R2E-Gym tasks, for 6 days on 64 H100s. It reached 42.2% Pass@1 (averaged over 16 runs, in the R2E-Gym scaffold), 71.0% Pass@16, and 59.0% with hybrid test-time scaling — [Together AI](https://together.ai/blog/deepswe), [model card](https://huggingface.co/agentica-org/DeepSWE-Preview). → Harness: RL alone works but is GPU-heavy.
- **Kimi-Dev** (Sept 2025 [ICLR 2026], Moonshot). Training without an agent loop ("Agentless") acts as a skill prior. Kimi-Dev-72B reached 60.4% on SWE-bench Verified as a fixed workflow. SFT on 5k public trajectories then let it drive agent scaffolds at 48.6% pass@1, on par with Claude 3.5 Sonnet (241022) — [arXiv 2509.23045](https://arxiv.org/abs/2509.23045). → Harness: skills learned outside an agent loop transfer into one with modest adaptation data.
- **Devstral and Devstral 2** (May 2025 and Dec 9, 2025 [vendor], Mistral).
  - Devstral (24B) scored 46.8% on SWE-bench Verified, evaluated in OpenHands — [Mistral](https://mistral.ai/news/devstral).
  - Devstral 2 (123B) scored 72.2% and Devstral Small 2 (24B) 68.0%. They were released with Mistral's own Vibe CLI agent, and the small model runs on consumer hardware — [Mistral](https://mistral.ai/news/devstral-2-vibe-cli/).
  - → Harness: a strong 24B coding model now exists, but it was evaluated in its own or a named scaffold. Its score in our harness must be measured.
- **SERA, Ai2** (Jan 2026 [arXiv]). A 32B model trained with SFT only, on "soft-verified" synthetic data.
  - Scores: 49.5% on SWE-bench Verified at 32K context and 54.2% at 64K, matching open-weight models like Devstral-Small-2.
  - Cost: about $2,000 for data and training (40 GPU days), per v2. Per Ai2's blog, about $400 matches earlier open results and about $12,000 approaches top industry models.
  - Specializing to a private codebase can match or exceed the teacher for about $1,300 (earlier version): a student with the repository in its weights beat a teacher that saw it only in context.
  - The authors call it 26× cheaper than RL and 57× cheaper than earlier synthetic-data methods. Ai2 released a Claude Code integration — [arXiv 2601.20789](https://arxiv.org/abs/2601.20789), [Ai2 blog](https://allenai.org/blog/open-coding-agents), [The Decoder](https://the-decoder.com/allen-ais-sera-brings-open-coding-agents-to-private-repos-for-as-little-as-400-in-training-costs/).
  - → Harness: specializing a model to one repository or person by SFT is now cheap. It needs GPUs that see the code, so it stays private only on hardware the person controls.
- **LEGO-RL, RL native to the harness** (Aug 2026 [arXiv]). An in-process LLM proxy connects unmodified coding harnesses to policy-gradient training. It keeps generations aligned token by token even when the harness compacts context; the correlation between rollout and training probabilities is above 0.99. It trained Qwen3.5-35B-A3B with GSPO.

  | Harness | SWE-bench Verified before → after | Gain |
  |---|---|---|
  | OpenHands SDK | 64.0 → 70.4 | +6.4 |
  | Claude Code | 62.4 → 68.2 | +5.8 |
  | OpenCode | 57.2 → 66.6 | +9.4 |

  The abstract reports no transfer between harnesses — [arXiv 2608.17393](https://arxiv.org/abs/2608.17393). → Harness: our Go harness could be trained in as a black box through such a proxy. A MoE with 3B active parameters is a realistic cheap target.
- **Orchard** (May 2026, v3 July 2026 [arXiv]).
  - Orchard-SWE (Qwen3.5-35B-A3B): 69.7% on SWE-bench Verified with RL, and 73.0% with value-model reranking.
  - Orchard-GUI, a 4B vision-language agent: 68.4% average on WebVoyager, Online-Mind2Web and DeepShop, from 0.4K distilled trajectories and 2.2K open-ended tasks — [arXiv 2605.15040](https://arxiv.org/abs/2605.15040).
  - Per a search snippet of the full text: across three harnesses the SWE model stays between 45.0% and 64.3%; its trajectories came from two harnesses (mini-swe-agent and OpenHands); and the drop on an unseen harness (Kimi-CLI) is "substantial".
  - → Harness: a 4B model can be trained to strong agent performance from a few hundred distilled trajectories. Training across several harnesses narrows, but does not remove, the drop on a new one.
- **DCAS** (Aug 2026 [arXiv]). Almost all trajectory datasets for open CLI software-engineering agents are collected in OpenHands. Models tuned on them do well in OpenHands but "degrade substantially" in other scaffolds, while their base models do not.
  - A layer that intercepts API traffic lets any scaffold run with any model.
  - Fine-tuning on a small set of "planning-aware" trajectories collected in one scaffold improved results across scaffolds not used in training. The abstract gives no numbers — [arXiv 2608.06113](https://arxiv.org/abs/2608.06113).
  - → Harness: an open model fine-tuned in OpenHands may underperform in our harness. Test it, or adapt the model with trajectories from our harness.
- **Freehand** (Dec 2026 [arXiv]). For weaker models (DeepSeek V4.1 Flash, GPT-6 Sol, Claude Sonnet 5.5), the vendor's own harness beat the minimal one by 5.1–6.7 points. For the strongest models, the minimal harness won by 5.1 points on average at 49% lower cost — [arXiv 2612.02442](https://arxiv.org/abs/2612.02442). → Harness: consistent with model–harness co-training. The weaker the model, the more it depends on the scaffold it was trained with.
- **Low-confidence signals.** Per a search snippet, a hierarchical skill-evolution paper found that skill packs moved to another harness changed scores by −2.1 to +3.8 points — [arXiv 2610.35616](https://arxiv.org/pdf/2610.35616). DeepSeek's V4.1-Flash report claims its agentic behavior "is not tightly coupled to a single scaffold design" (vendor claim, not verified) — [arXiv 2609.19969](https://arxiv.org/pdf/2609.19969).

### Inferences
- **Size of the lift.**
  - SFT on hundreds to a few thousand trajectories in a harness gives +10 to +20 points for 24–32B coding models.
  - RL inside the harness adds +6 to +9 on top of a strong 35B MoE with 3B active parameters.
  - Data and training now cost thousands of dollars (SERA), not hundreds of thousands. RL is costlier (DeepSWE: 64 H100s for 6 days).
- **Harness coupling is real** for fine-tuned open models (DCAS; Orchard's unseen-harness drop) and for weaker vendor models (Freehand). There are four mitigations:
  - give each model a tool "dialect" through per-agent tool profiles, matching tool names and shapes such as a bash tool, a string-replace edit and a line-range view to the model's training scaffold;
  - collect frontier traces on synthetic tasks in our harness and fine-tune;
  - do RL inside our harness through a proxy;
  - prefer models trained across several scaffolds.
- **Phone-class models (≤4B).** The plausible path combines operator-side fine-tuning, such as a LoRA trained on a few hundred distilled trajectories in our harness (as in Orchard-GUI), with teacher packs (AMD). No study shows this for phones in a general harness.

### Gaps
- DCAS's abstract does not say how large the drop between scaffolds is, and Orchard's numbers per harness came only from a snippet.
- No evidence on fine-tuning agent behavior on the device itself, at useful scale.
- Model providers' terms on training with their outputs were not researched, and they may limit distillation from frontier traces.
- Most training evidence is for coding (SWE-bench); little covers assistant-style tasks (mail, calendar, web).

## 5. Privacy: which methods can run per person on the person's own data and devices, and which can run only from shared signals such as a benchmark?

### Takeaway
All the inference-time memory and skill methods (Traj-Bootstrap, ReasoningBank, ACE, AWM, Memento) can run per person on that person's own runs, with the memory kept in their encrypted record. The methods that need traces and scores from many runs (GEPA, harness search, Training-Free GRPO, SFT and RL) belong on the operator's shared bench and synthetic tasks. Their outputs (per-model prompts, harness code, teacher packs, weights) ship to everyone without any private data. Sharing across users through federated skill diffs shows gains in one preprint but has no formal privacy mechanism, and a 2026 survey flags lineage and deletion problems. It should wait.

### Cited Findings
- **Inference-only methods need no weight updates and no shared data.**
  - Traj-Bootstrap stores the agent's own successful trajectories ([arXiv 2505.00234](https://arxiv.org/abs/2505.00234)).
  - ReasoningBank distills items from self-judged successes and failures ([arXiv 2509.25140](https://arxiv.org/abs/2509.25140)).
  - ACE adapts from execution feedback without labels ([arXiv 2510.04618](https://arxiv.org/abs/2510.04618)).
  - AWM builds workflows online from its own runs ([arXiv 2409.07429](https://arxiv.org/abs/2409.07429)).
  - Memento needs no LLM fine-tuning ([arXiv 2508.16153](https://arxiv.org/abs/2508.16153)).

  → Harness: all of these can run inside the person's session, on their device or wherever their runs already run, with items stored end-to-end encrypted.
- **Anthropic's memory tool** (Sept 2025 [vendor]) keeps memory as files outside the context window, separate from context editing — [Anthropic](https://www.anthropic.com/news/context-management). → Harness: file-based memory maps directly onto encrypted per-person storage.
- **HyperHarness** (Nov 2026 [arXiv]).
  - A shared generator turns a user's history into a harness. It is trained across "training users" with downstream task scores, then frozen.
  - At deployment it builds each unseen user's executable retrieval and guidance code in a single pass from that user's "permitted history", with no per-user search.
  - Answering models: Qwen3.5-9B, Qwen3.8-27B and GPT-5.6-Luna. It scored best in 7 of 9 settings and up to 5.95 points above the strongest baselines, and used 90.32% fewer answer-time tokens than long-context prompting. It also transferred to unseen user clusters.
  - The abstract has no privacy mechanism beyond "permitted history" — [arXiv 2611.29062](https://arxiv.org/abs/2611.29062).
  - → Harness: a pattern where the operator trains on shared, synthetic or consented users and the person applies the result privately. The generator's single pass could run in the person's session.
- **FederatedSkill** (June 2026 [arXiv]). Clients send "semantic skill diffs", structured patches to local libraries, not raw trajectories. A server-side agent aggregates them and models each client's capability limits. Across 20 task families: up to +44.4% success and −37.5% compute cost against self-evolving baselines. The abstract describes no differential privacy, sanitization or secure aggregation — [arXiv 2606.03143](https://arxiv.org/abs/2606.03143). → Harness: skill diffs reveal content. A server that aggregates them would read them, which conflicts with an operator that cannot read runs.
- **Federated Agent Optimization** (Oct 2026 [arXiv]). Frames how agents can improve together while raw data, full trajectories and private knowledge stay local. It argues standard federated learning falls short because agent capability includes memory and skills, not only parameters (per search summary) — [arXiv 2610.01195](https://arxiv.org/abs/2610.01195).
- **A survey of privacy in self-evolving personal agents** (Nov 2026 [arXiv]).
  - Private information in memory can shape later decisions, and "skills can inherit a private source's constraints".
  - Without lineage, data derived from a memory is hard to trace.
  - A reader not using a memory does not show that the learned state was cleaned up: not reading is not the same as deleting — [arXiv 2611.26983](https://arxiv.org/abs/2611.26983).
  - → Harness: every memory or skill item needs lineage (which run, which inputs, and their taint) so that deletion can reach everything derived from it.
- **Lower-confidence survey notes (per search summary).** Applying differential privacy to retrieval from agent memory lowers retrieval fidelity — [arXiv 2609.22712](https://arxiv.org/pdf/2609.22712). Keeping raw data local does not by itself protect every update or experience exchanged — [Federated LLM personalization survey, Dec 2026](https://bytez.com/docs/arxiv/2612.03187/paper).
- **Operator-scale methods need full traces and scores from many runs:**
  - GEPA ([arXiv 2507.19457](https://arxiv.org/abs/2507.19457));
  - Meta-Harness, whose proposer reads all prior code, scores and traces ([arXiv 2603.28052](https://arxiv.org/html/2603.28052v1));
  - DGM ([arXiv 2505.22954](https://arxiv.org/html/2505.22954v3));
  - Evo-Harness, about $100K of API spend ([arXiv 2608.15071](https://arxiv.org/html/2608.15071v1)).

  → Harness: run these only on the shared bench (operator fixtures) and on public or synthetic tasks.
- **Training each person's own model costs GPU time.** SERA's specialization to a private codebase costs about $1,300 for a 32B model — [arXiv 2601.20789](https://arxiv.org/abs/2601.20789). → Harness: possible only on hardware the person controls, or in an attested enclave the operator cannot read. It is not a default.

### Inferences
Where each method can run:

| Method | Learns from | Where it can run | Privacy fit |
|---|---|---|---|
| Verified-trajectory memory, strategy items, playbooks (Traj-Bootstrap, ReasoningBank, ACE, AWM, Memento) | the person's own runs | the person's session (device or where runs already execute); items stored E2EE | private by design |
| Teacher packs and curated skills (AMD, SkillWeaver, SkillsBench) | the operator's bench plus public or synthetic tasks | operator | no private data |
| A private teacher: a stronger model the person has enabled writes notes on their runs for the cheap model | the person's runs | the person's session | private if the teacher runs where the person's runs already run |
| GEPA and Training-Free GRPO | many scored rollouts | the operator's bench; per person only for recurring programs that have checkers | mostly operator |
| Harness search (Meta-Harness, Vestrum, RRSI, DGM, HGM) | full traces and scores | the operator's bench | operator only |
| SFT and RL (SWE-smith, SERA, LEGO-RL, DeepSWE) | synthetic or public tasks and teacher traces | operator GPUs; per-person specialization only on hardware the person controls | operator; per person is costly |
| Per-person harness generation (HyperHarness) | a generator trained on training users, applied to one person's history | training: operator, with synthetic or consented users; application: the person's session | split |
| Federated skill diffs (FederatedSkill) | diffs from many people | a server aggregates them | conflicts with an operator that cannot read runs; defer |

- **Use private ground truth as the reward.** Checks the person's runs already produce can decide what enters memory without the operator seeing anything: tests passing, approvals accepted or rejected, programs finishing. This replaces the self-judgment that small models do badly (§1).
- **Measure private features without reading them.** The operator can run the bench with synthetic "persona" histories, with memory on and off, to set per-model defaults.
- **Mind taint.** A memory item derived from tainted input (web pages, mail) should keep its taint when re-injected, so a past prompt injection cannot become a lasting instruction.

### Gaps
- No study found of agent memory or skill learning under end-to-end encryption or inside TEEs.
- No formal differential-privacy mechanism for text skills with reported utility.
- FederatedSkill's privacy mechanism is unspecified in its abstract.
- On-device telemetry with local differential privacy, a possible way to learn aggregate "memory helped" rates, was not researched here.
- Memory-poisoning attacks on persistent agent memory were not researched here.

## 6. Which changes look most promising for our harness?

### Takeaway
For cheap models, the best evidence-weighted bets are:
- teacher-written, per-model guidance and curated short skills built on the operator side;
- private memory of verified successes and failures, used first in guided mode;
- making the bench strong enough to admit or reject changes per model;
- adopting the tool and flow shapes that harness search keeps finding.

Per-model harness search and GEPA come next. Training cheap open models in our harness is the largest single lever for open models, but also the costliest.

### Cited Findings
These are the anchors for the ranking; details and dates are in §1–§5.
- Teacher memory: +27.2 points on AppWorld for 4–8B students — [AMD](https://arxiv.org/abs/2608.07169).
- Curated skills: +16.6 points on average, and small models with skills match large ones without — [SkillsBench](https://arxiv.org/abs/2602.12670).
- Verified self-examples: 73% → 89% on ALFWorld with gpt-4o-mini — [Traj-Bootstrap](https://arxiv.org/abs/2505.00234).
- Text memory on frontier models: about 0 — [Evo-Harness](https://arxiv.org/html/2608.15071v1).
- Harness search: Haiku 4.5 at 37.6% against 29.8% in mini-SWE-agent, and +8.7 for GPT-5.4-nano — [Meta-Harness](https://arxiv.org/html/2603.28052v1).
- Transfer across models: o3-mini 23.0 → 33.0 and Claude 3.7 Sonnet 19.0 → 59.5 — [DGM](https://arxiv.org/html/2505.22954v3).
- Weak models as their own optimizers: under +2, or below the seed — [multi-task self-evolving harnesses](https://arxiv.org/abs/2609.38372).
- Out-of-distribution gain only +4.3 after regularization — [RRSI](https://arxiv.org/abs/2609.24972).
- GEPA: +6% over GRPO with up to 35× fewer rollouts — [GEPA](https://arxiv.org/abs/2507.19457).
- Targeted edits beat GEPA, and answer auditors hurt — [Vestrum](https://arxiv.org/abs/2609.33822).
- RL in each of three harnesses: +5.8 to +9.4 — [LEGO-RL](https://arxiv.org/abs/2608.17393).
- SFT for about $2,000 reaches 54.2% — [SERA](https://arxiv.org/abs/2601.20789).
- Models tuned in one scaffold degrade in others — [DCAS](https://arxiv.org/abs/2608.06113).
- On 50 tasks, pass-rate gaps of 0–8 points had confidence intervals including zero except the largest, and tokens per solved task varied up to 40× — [Scaffold Effect](https://arxiv.org/abs/2607.22585).

### Inferences
Ranked list. Impact estimates are my extrapolations from the cited ranges, not measured on our bench.

1. **Teacher packs for models in guided mode, built by the operator for each model.**
   - **What:** a stronger model runs our harness on the bench's training split and on public or synthetic tasks. From those runs, distill:
     - workflow notes;
     - worked subtask examples;
     - per-tool pitfall notes, injected only after a tool error;
     - a few curated skills of at most three modules.

     Then validate each pack per model on held-out tasks, and ship it with the model's mode.
   - **Expected impact:** +5 to +25 points on tool-heavy tasks for 4–8B models, smaller for mid-size open models, about 0 for lean frontier models.
   - **Evidence:** moderate. Four independent works agree (AMD, SkillsBench, SkillWeaver, Mem^p), mostly preprints plus one NeurIPS 2026 benchmark.
   - **Privacy:** no private data involved.
2. **Private, verified experience memory per person, guided mode first.**
   - **What:** after each run, store trajectories verified by a checker or an approval, plus error-and-repair notes, as itemized entries with lineage and taint in the encrypted record. Retrieve only a few small items.
   - **Who writes the notes:** a stronger model the person has enabled, or a checker; never the cheap model alone.
   - **Expected impact:** +5 to +16 points on recurring work (programs, schedules, the same repository or site); about 0 on one-off tasks; a loss if a cheap model writes unverified notes.
   - **Evidence:** moderate. Traj-Bootstrap, ReasoningBank, AWM and ACE are positive; DC, SkillsBench v1 and Evo-Harness are negatives.
3. **Let the bench decide more than the mode, and give it the statistical power to (needed before 5–8).**
   - **Bench changes:**
     - split tasks into a search set and a held-out admission set;
     - add fresh tasks at each release;
     - report tokens and time per solved task;
     - let the bench set, per model: mode, teacher pack on or off, private memory on or off, and tool dialect.
   - **Admission rule:** a change passes only if it wins on held-out tasks with no per-model regression beyond a set budget.
   - **Expected impact:** prevents regressions, such as evolved guidance hurting one solver (Evo-Harness), and makes 5–8 trustworthy.
   - **Evidence:** moderate (RRSI, the PAC admission rule, the Scaffold Effect's confidence intervals).
4. **Adopt the model-agnostic changes that harness search keeps finding.**
   - **What:**
     - file view by line range and edit by string replacement;
     - an environment snapshot before the first model turn;
     - checks of intermediate results before committing, but no re-audit of finished answers;
     - several attempts with selection, only where the budget allows.
   - **Expected impact:** +2 to +10 points depending on the model, cheap to build. DGM's transfer gains come from its whole evolved agent, not these tools alone.
   - **Evidence:** moderate (DGM, Meta-Harness, Vestrum).
5. **Harness search per model class with a frontier proposer that reads full bench traces, regularized.**
   - **What:** edit one component at a time (verification, retrieval, decomposition, memory, context budget). A critic rejects bench-specific edits, and edits are admitted on held-out tasks.
   - **Expected impact:** +2 to +9 points per model class, more for the smallest models on retrieval-heavy work. Each search costs hours plus bench runs.
   - **Evidence:** moderate (Meta-Harness, RRSI, Vestrum). Never let the cheap model be its own proposer.
6. **Per-model GEPA on guided-mode text.**
   - **What:** tune the system prompt, the core skill text, tool descriptions and few-shot examples, with a frontier optimizer and a few hundred rollouts per model.
   - **Expected impact:** +2 to +10 points for cheap models on structured subtasks; small or negative for lean models and long loops.
   - **Evidence:** strong for short pipelines (ICLR 2026 oral; Databricks' vendor result); weak for long agent loops, where Meta-Harness's prompt edits regressed and Vestrum beat GEPA.
7. **Train or adapt cheap open models in our harness.**
   - **What:** fine-tune a 4–35B open model on frontier trajectories collected in our harness on synthetic tasks (SWE-smith or SERA style), then do RL native to the harness through an LLM proxy (LEGO-RL style). Alternatively, choose models trained across several scaffolds and match their tool dialect.
   - **Expected impact:** +6 to +20 points in our harness for 24–35B models, the largest single lever for open models.
   - **Cost:** about $2,000–$12,000 for SFT (SERA); 64 H100s for 6 days for RL (DeepSWE).
   - **Evidence:** moderate-to-strong for coding, weak for other tasks and for phones.
8. **Per-model Training-Free GRPO experience libraries, built on the operator side.**
   - **Cost:** a few dollars per model, on bench-like tasks that have checkers.
   - **Expected impact:** +1 to +6 points for 32–72B models; can hurt weak reasoners.
   - **Evidence:** moderate (one paper plus a follow-up from the same group).
9. **Per-person harness generation (HyperHarness style) for personal-assistant tasks with long histories.**
   - **What:** a generator, trained by the operator on synthetic or consented users, writes each person's retrieval and guidance code in their own session.
   - **Expected impact:** up to +6 points and about 90% fewer answer-time tokens on personalization tasks.
   - **Evidence:** weak (one November 2026 preprint).

**Defer or avoid:**
- Tools written at run time for cheap models (Live-SWE-agent's evidence is for strong models only, and such tools would need approvals).
- Federated skill diffs across people (+44.4% in one preprint, but no formal privacy and unresolved lineage and deletion).
- Letting weak models optimize their own harness or write their own skills (this made results worse).
- Final-answer auditor loops (Vestrum: they broke more correct answers than they fixed).

### Gaps
- None of these changes has been measured on our bench or with our models. The impact ranges are extrapolations from benchmarks such as AppWorld, SWE-bench, TerminalBench and ALFWorld, and the person-facing tasks differ: mail, calendar, web and programs.
- The order of items 5–7 depends on costs not researched here: the per-task cost of bench runs for each model, and GPU prices in enclaves.
