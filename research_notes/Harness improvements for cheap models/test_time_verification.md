# Test-time compute and verification for cheap agent models (evidence from 2025–2026)

Scope: extra attempts, checking and selection, with one model or a model plus a verifier. Single-trajectory scaffold design and cheap/strong model mixing are covered in other notes. Research date: 2026-12-04. Each source is tagged with its date and type: **[peer-reviewed]** (venue named), **[preprint]** (arXiv, venue not confirmed), **[vendor blog]** (a lab or tool maker reporting on its own system) or **[industry blog]**. SWE-bench numbers are % resolved. A number marked "(search summary, unconfirmed)" came from a search engine's summary of a paper's full text, not from the abstract or text I fetched. Each "Harness:" line is my reading of what the finding means for our harness and for cheap models. Our harness is a minimal Go agent loop with guided/lean modes per model, a 50-task harness bench, run/day/month budgets, a per-turn meter, sub-agents, Linux VM enclaves where tests can run, and approvals and taint tracking. Today it makes one attempt per task and has no verifier.

## 1. Best-of-N and parallel sampling: which selectors work, and how do gains scale with N and cost?

### Takeaway
Parallel attempts raise coverage fast, but the realized gain depends on the selector. For code, an execution filter (drop candidates that break existing or generated tests) followed by a trained or LLM verifier lifts open 8B–32B models by about +6 to +17 points at N = 8–16 and frontier models by about +2 to +8. A model choosing among its own samples recovers little and can get worse as N grows. Most of the gain comes by N ≈ 4–8, selection typically recovers only 25–60% of the pass@1→pass@N gap, and when the verifier can be fooled the best N is small.

### Cited Findings

**Coverage versus selection**
- General AgentBench (CMU, 22 Feb 2026, [preprint]) tested 10 models on a mixed suite: BrowseComp, WebVoyager, a SWE-bench Verified subset, Terminal-Bench, MathHay, τ²-bench and MCP-Bench. Going from K=1 to 4 raised pass@K by "roughly 50%" on average, with DeepSeek-V3.2 near 2× on coding and reasoning. The models' own point-wise and pair-wise self-choice "consistently lags pass@K" and sometimes degrades as K grows. Using GPT-5 as an external verifier was generally worse than the models' own judgment. The authors call this the "verification gap". The parallel-scaling experiments cost $29,576. — [arXiv 2602.18998](https://arxiv.org/abs/2602.18998)
  - Harness: "sample N and let the same cheap model pick" is not worth shipping. A selector needs outside evidence (tests, state checks) or a verifier validated on our bench.
- Large Language Monkeys (Jul 2024, [preprint], background): with repeated sampling, DeepSeek-Coder-V2-Instruct's coverage on SWE-bench Lite rose from 15.9% (1 sample) to 56% (250 samples), above the single-attempt state of the art at the time (43%). Where no automatic verifier existed, majority voting and reward models plateaued beyond several hundred samples. — [arXiv 2407.21787](https://arxiv.org/abs/2407.21787)
  - Harness: cheap models can often solve a task in some attempt; picking that attempt is the hard part, and that is where a verifier pays off.
- Inference Scaling fLaws, retitled "The Limits of Inference Scaling Through Resampling" (Nov 2024; v3 Mar 2026; [peer-reviewed] ICLR 2026): with imperfect verifiers (unit tests on HumanEval+/MBPP+), resampling has an accuracy ceiling. Weaker models produce more false positives, and false-positive rate correlates strongly with lower single-sample accuracy. So "no amount of inference scaling of weaker models" matches a strong enough model's single-sample accuracy. When false positives cost something, the best sample count is often small (K ≤ 5 in their Fig. 4). — [arXiv 2411.17501](https://arxiv.org/abs/2411.17501); [ICLR 2026 poster](https://iclr.cc/virtual/2026/poster/10007907)
  - Harness: keep N low (3–5) for cheap models unless the verifier's false-positive rate has been measured as low; escalate instead of sampling more.
- SPLIT, "Sample, Mix, or Verify?" (16 Oct 2026, [preprint]) gives an exact formula for the chance of submitting a correct answer under accept/reject and top-score selection. The formula covers task difficulty, blind spots shared across models, and correlated verifier errors, and is fitted by empirical Bayes on a small labelled pilot. The study spans 7 benchmarks (including code and SWE agents), 26 models, 175 agent systems and 6 verifier types. Its allocations land within 0.02–0.8 points of the best in hindsight, while every fixed rule loses ≥2.5 points somewhere. It also explains when adding LLM judges lowers precision. — [arXiv 2610.23255](https://arxiv.org/abs/2610.23255)
  - Harness: our 50-task bench is exactly such a "small labelled pilot". It could set N, the verifier and escalation per model, the way it already sets guided/lean mode.

**Execution filters plus a scorer (coding)**
- Anthropic Claude 4 launch (22 May 2025, [vendor blog]): SWE-bench Verified rose from 72.5% to 79.4% (Opus 4) and from 72.7% to 80.2% (Sonnet 4) with "parallel test-time compute". The method: sample multiple parallel attempts, "discard patches that break the visible regression tests", then "use an internal scoring model to select the best candidate". N is not disclosed. — [Anthropic](https://www.anthropic.com/news/claude-4)
  - Harness: the recipe maps onto enclaves directly. Run each attempt in its own VM, run the repo's existing tests, drop regressions, and score the rest.
- Kimi K2 model card (Jul 2025, [vendor], self-reported): SWE-bench Verified rose from 65.8% single attempt to 71.6% with parallel test-time compute, "selecting the single best via an internal scoring model". — [GitHub](https://github.com/MoonshotAI/Kimi-K2)
  - Harness: about +6 points for a large open-weight model, but the scoring model is private, so we would need our own.
- CodeMonkeys (Stanford, Jan 2025, [preprint]) used Claude 3.5 Sonnet with 10 parallel (edit, test) state machines per issue, each up to 8 iterations. Coverage was 69.8%; after selection with model-generated tests and a selection step, 57.4% resolved. Running it on SWE-bench Verified cost about $2,300 in total (≈$4.6 per issue, my division). Selecting across an ensemble of top leaderboard submissions reached 66.2%, above the best single member. — [arXiv 2501.14723](https://arxiv.org/abs/2501.14723)
  - Harness: generated tests work as a selector but leave about 12 points of coverage unused. Selection, not sampling, is the bottleneck.
- Agentless (Jul 2024, [preprint], background) filters candidate patches with regression tests (later versions also use generated reproduction tests) and majority-votes over normalized patches. It reached 32.00% on SWE-bench Lite at $0.70 per issue. — [arXiv 2407.01489](https://arxiv.org/abs/2407.01489)
  - Harness: model-free filters (tests plus a vote) make a cheap first layer.
- R2E-Gym (9 Apr 2025, [peer-reviewed]; venue listed inconsistently as COLM 2025 and NeurIPS 2025): a 32B open model at 34.4% pass@1 reached 51% on SWE-bench Verified with hybrid test-time scaling. Execution-based and execution-free verifiers each plateau at about 42–43% alone. Test-based verifiers distinguish candidates poorly, and execution-free ones are biased toward stylistic features. — [arXiv 2504.07164](https://arxiv.org/abs/2504.07164); [GitHub](https://github.com/ServiceNow/R2E-Gym)
  - Harness: combine both kinds of signal; neither alone is enough for a 32B-class model.
- DeepSWE (Together AI + Agentica, 2 Jul 2025, [vendor/academic blog]) trained Qwen3-32B with RL only. Results: pass@1 42.2% (mean of 16), pass@16 71.0%. Hybrid selection (an execution-free verifier LLM plus an execution-based pick using LLM-generated tests) reached Best@8 57.9% and Best@16 59%. Either verifier alone gave "10+%", and "most of the TTS gains can be achieved with K=8". — [Together AI](https://www.together.ai/blog/deepswe)
  - Harness: for a 32B-class model, N=8 with a hybrid selector recovers about 58% of the pass@1→pass@16 gap ((59−42.2)/(71−42.2), my arithmetic). Past 8 the returns are small.

**Trained verifiers and critics**
- SWE-Gym (Dec 2024, [preprint]): a 32B verifier trained on OpenHands trajectories took a 32B agent from 20.6% to 29.8% (best of 8) and 32.0% (best of 16) on SWE-bench Verified. — [arXiv 2412.21139](https://arxiv.org/abs/2412.21139)
  - Harness: returns are log-linear in N; the first doublings matter most.
- OpenHands critic (Apr 2025, [vendor blog]): Claude 3.7 Sonnet at temperature 1.0 made five attempts, and a critic fine-tuned from Qwen2.5-Coder-32B on SWE-Gym rollouts chose among them. The score rose from 60.6% to 66.4%, log-linearly with attempts. — [OpenHands blog](https://openhands.dev/blog/sota-on-swe-bench-verified-with-inference-time-scaling-and-critic-model)
  - Harness: even a frontier generator gains about +6 from N=5 with a mid-size critic.
- OpenHands 4B critic (5 Mar 2026, [vendor blog] + [preprint] arXiv 2603.03800): `openhands-critic-4b-v1.0` is trained on production signals plus 24 trace-observable "critic rubrics". Code survival was a better production signal than PR merge (AUC 0.69 vs 0.58). Critics trained only on benchmark-style data scored about 0.45–0.48 AUC on production outcomes. On the mixed-outcome subset of SWE-bench Verified (instances with at least one success and one failure), Best@8 was 73.8% vs 57.9% for random choice. As an early-stop rule it beat random by 17.7 points with an average of 1.35 attempts (vs 8.0). Latency is "often sub-second to ~1s". — [OpenHands blog](https://openhands.dev/blog/20260305-learning-to-verify-ai-generated-code); [arXiv 2603.03800](https://arxiv.org/abs/2603.03800)
  - Harness: a 4B critic is cheap enough to run after every attempt, even at near on-device scale; use it to stop early, not only to rank. The mixed-outcome subset inflates the gain compared with the full benchmark.
- Skywork-SWE (Jun 2025, [preprint]): a 32B model went from 38.0% pass@1 to 47.0% with test-time scaling. Per a search summary, the OpenHands critic chose among N=8 rollouts (unconfirmed). — [arXiv 2506.19290](https://arxiv.org/abs/2506.19290)
  - Harness: about +9 points from an off-the-shelf critic for a 32B model.
- SWE-Lego (4 Jan 2026, [preprint]) uses SFT-only Qwen3 models. On hack-free SWE-bench Verified, TTS@16 lifts 8B from 42.2% to 49.6% and 32B from 52.6% to 58.8%. A generative verifier (yes/no token probability) beat a regression scoring head as K grew (49.6% vs 46.8% at K=16 for 8B). Its 8B verifier beat OpenHands-Critic-32B (44.0%) and R2E-Gym-Verifier-14B (47.0%). Larger verifiers help stronger generators. — [arXiv 2601.01426](https://arxiv.org/abs/2601.01426); [HTML v2](https://arxiv.org/html/2601.01426v2)
  - Harness: prefer generative (token-probability) verifiers, and match the verifier's size to the generator's strength.
- SWE-RM (26 Dec 2025, [peer-reviewed] ICLR 2026) is an execution-free, 30B-A3B mixture-of-experts reward model with 256k context. On SWE-bench Verified it lifts Qwen3-Coder-Flash from 51.6% to 62.0% and Qwen3-Coder-Max from 67.0% to 74.6%. Two verifiers with similar test-time scaling numbers behaved differently in RL, and classification accuracy and calibration mattered. — [arXiv 2512.21919](https://arxiv.org/abs/2512.21919); [ICLR 2026](https://proceedings.iclr.cc/paper_files/paper/2026/file/e7feb9dbd9a94b6c552fc403fcebf2ef-Paper-Conference.pdf)
  - Harness: a 3B-active verifier is cheap to host next to cheap open-weight generators and adds +7.6 to +10.4 points; check its calibration on our bench before trusting any threshold.

**Training-free LLM verifiers, rubrics and cross-checking**
- Agentic Rubrics (7 Jan 2026, [preprint]): an expert agent explores the repository and writes a rubric checklist grounded in the code, and candidate patches are scored against it without running tests. With parallel test-time scaling on SWE-bench Verified it reached 54.2% (Qwen3-Coder-30B-A3B) and 40.6% (Qwen3-32B), at least +3.5 points over the strongest baseline in the paper. Agentic context gathering was essential. — [arXiv 2601.04171](https://arxiv.org/abs/2601.04171)
  - Harness: where a repo has no tests, a rubric written by an agent that read the code is a workable selector.
- LLM-as-a-Verifier (6–7 Jul 2026, [preprint]) is training-free. Its score is the expectation over the judge's score-token logits, which gives a continuous value instead of a discrete rating. Three knobs improve it: score granularity, repeated evaluation, and splitting the judgment into criteria.
  - Terminal-Bench 2: a cheap Gemini 2.5 Flash verifier choosing among N=5 GPT-5.5 trajectories raised pass@1 from 83.1% to 86.5% (oracle pass@5 92.1%).
  - SWE-bench Verified: from a 3-model pool (Claude Opus 4.5, Gemini 3 Flash, MiniMax M2.5; mean pass@1 76.1%, oracle 84.4%), it reached 78.2%.
  - A discrete judge ties 26.7% of the time at k=1.
  - Pairwise accuracy rose from 73.1% to 77.5% with finer granularity, and from 74.7% to 77.5% with 16 repeats (the paper also gives 77.4%). Three criteria together reached 78.3%, vs 75.2–76.4% for any single criterion.
  — [arXiv 2607.05391](https://arxiv.org/abs/2607.05391); [HTML v2](https://arxiv.org/html/2607.05391v2)
  - Harness: a cheap verifier recovers 25–38% of the oracle gap even for frontier candidates. The logit trick needs log-probabilities, which self-hosted open-weight models expose and many APIs do not.
- TEX (19 Oct 2026, [preprint]): parallel agents each write tests and patches, every test runs against every patch (a K×K matrix), and each agent refines its work from its slice. It reached 86.4% on SWT-Bench Verified, +9.0 over single-agent baselines. Even a random pick from TEX's outputs (84.4%) beat the previous best (84.0%). — [arXiv 2610.27290](https://arxiv.org/abs/2610.27290)
  - Harness: when attempts already run in parallel enclaves, running each attempt's tests against the others' patches is cheap execution evidence.
- Agent-as-a-Verifier (25 Nov 2026, [preprint]): role-separated agents build a claim → obligation → certificate record for each candidate. It reports higher selection accuracy than the prior best on Terminal-Bench 2.1 and flags reward-hacking solutions. Per a search summary of its figures, the verifier scores of the top two candidates often differ very little (median gap 0.049, unconfirmed). — [arXiv 2611.34132](https://arxiv.org/abs/2611.34132)
  - Harness: scalar scores for near-tied candidates are fragile. Verifiers that produce evidence are easier to audit, which suits approvals.
- Scaling Test-time Compute for LLM Agents (15 Jun 2025, [preprint]) calls itself the first systematic study of test-time scaling for agents. Among verification and merging methods, the list-wise one works best. More diverse rollouts help, and knowing when to reflect matters. — [arXiv 2506.12928](https://arxiv.org/abs/2506.12928)
  - Harness: show the selector all candidates together (list-wise) rather than scoring each one alone.

**Selecting at the action level**
- Turn-level Best-of-N (4 Nov 2026, [preprint]): at each turn a generator proposes N actions and an LLM selector (Kimi-K3 or DeepSeek-v4.1-Flash, asked list-wise which makes "the most progress") picks one. Setup: Terminal-Bench 2.1 (89 tasks), mini-SWE-agent harness.
  - Qwen3.6-35B-A3B: 47.5% → 52.8% (N=4) → 55.2% (N=8).
  - K2-Horizon-375B-A23B: 73.3% → 77.9% (N=4) → 76.7% (N=8).
  - N=2 was about the same as baseline. Total tokens were 3.6×–8.7× baseline.
  - Mean turns to solve fell from about 65–70 to about 34–41. Wrong submissions (Qwen) fell from 44.9% to 34.6%, and looping fell by 14–18 points.
  - The abstract claims 5–10%, while the table shows +3.4 to +7.7 points. There is no matched-compute comparison with trajectory-level best-of-N.
  - The selectors alone score about 82–90% pass@1.
  — [arXiv 2611.06868](https://arxiv.org/abs/2611.06868)
  - Harness: action-level selection fits approvals and side effects, since only the chosen action executes. But its gains here rest on a selector far stronger than the generator.
- Mid-Harness (NVIDIA; arXiv 30 Sep 2026, [preprint]; NVIDIA's page dates it 16 Dec 2026): candidate actions are sampled at the model–harness boundary, verified, and one is forwarded. With a TMAX-9B generator, a GPT-5.6 Sol verifier and 8 sampled actions, Pass@1 on TerminalBench-Lite rose from 50.00% to 68.03%. More samples help little when the verifier is weak. With the 9B model as its own verifier, pairwise verification worked best, and distilling the strong verifier into the 9B model helped. Combining action and trajectory scaling reached higher success at lower estimated token cost than adding trajectories alone (a search summary cites 66.33% vs 55.10% for best-of-3 alone, unconfirmed). — [arXiv 2609.39982](https://arxiv.org/abs/2609.39982); [NVIDIA Research](https://research.nvidia.com/publication/2026-12_mid-harness-scaling-actions-between-model-and-harness-terminal-agents)
  - Harness: this is the largest cheap-model lift found (+18 points for a 9B model), again bought with a frontier verifier. Pairwise self-verification is the fallback when the verifier must be the same small model.

**Selecting by trajectory features**
- The Danger of Overthinking (Feb 2025, [preprint]): on SWE-bench Verified, o1 at high reasoning effort resolved 29.1% at about $1,400. Two low-effort runs ($800 total), keeping the one with the lower "overthinking score", resolved 27.3%, at 43% lower cost. Overthinking correlates negatively with resolution. — [arXiv 2502.08235](https://arxiv.org/abs/2502.08235)
  - Harness: cheap trace features (long reasoning without acting, rogue actions, giving up early) can break ties or abort runs without a model call.

### Inferences
- For coding in enclaves, parallel best-of-N with a hybrid selector is the best-evidenced accuracy lever. First an execution filter (existing tests, regression tests, generated reproduction tests, tests cross-run between attempts), then a list-wise or pairwise LLM verifier or a small trained critic. Expected lift: about +6 to +17 points for 8B–32B open models at N = 8–16, and +2 to +8 for frontier models (Claude 4, Kimi K2, OpenHands, LLM-as-a-Verifier). Cost is about N× generation plus a verification pass, which is small for a 4B critic or 3B-active reward model and larger for agentic verifiers.
- In these papers, selection recovers about 25–60% of the gap from pass@1 to pass@N (DeepSWE 58%; LLM-as-a-Verifier 38% on Terminal-Bench 2 and 25% on SWE-bench). Planning should assume a third to a half of that gap, not all of it.
- Good N is 3–8. Gains flatten past 8 (DeepSWE; SWE-Gym's log-linear curve), N=2 did nothing at the action level (Turn-BoN), and with fallible verifiers the optimum can be K ≤ 5 (fLaws).
- The same cheap model acting as its own selector is the weakest option (General AgentBench). A stronger verifier lifts a weak generator (Mid-Harness), yet General AgentBench found GPT-5 as an external verifier worse than self-judgment in its general-agent setting. Since these conflict, measure each model on the harness bench.
- Verifier design choices that recur across papers:
  - Generative (probability) scores beat regression heads (SWE-Lego).
  - Continuous scores beat discrete ratings, which tie often (LLM-as-a-Verifier).
  - Splitting into criteria and repeating evaluation each add 1–4 points of verifier accuracy.
  - List-wise beats point-wise (Zhu et al.).

### Gaps
- Anthropic and Moonshot disclose neither N nor their scoring models, so their recipes cannot be costed exactly.
- No paper found compares turn-level and trajectory-level best-of-N at matched cost.
- Most 2026 papers give no dollar cost per task (SWE-RM, Agentic Rubrics, LLM-as-a-Verifier and Turn-BoN give tokens or nothing).
- No best-of-N evidence was found for phone-class (≤4B) models on agent tasks; the smallest generators with numbers are 8–9B (SWE-Lego, Mid-Harness).

## 2. Sequential techniques: reflection and retry, critic or reviewer passes, the think tool, plan-then-act, and self-verification before finishing

### Takeaway
Sequential steps help when they bring in outside information: a failing test, a state read-back, a verifier's evidence, a budget signal. Reflection without new information behaves like resampling at best and can make answers worse. An agent's own checks before finishing mostly confirm its own reading of the task: in one Terminal-Bench 3.0 analysis, 65% of failures ended in confident false completion. What works is a separate reviewer that gathers evidence, or a cheap critic used as a stop rule. Explicit planning and per-requirement verification steps add a little; more reasoning effort often does not.

### Cited Findings
- Huang et al., "Large Language Models Cannot Self-Correct Reasoning Yet" (Oct 2023; [peer-reviewed] ICLR 2024; background): without external feedback, LLMs struggle to correct themselves, and performance sometimes drops after self-correction. — [arXiv 2310.01798](https://arxiv.org/abs/2310.01798)
  - Harness: do not add "review your answer" turns that bring no new evidence; cheap models are the most at risk.
- Reflection or Re-Generation? (31 Jul 2026, [preprint]) compared humans and LLMs in a controlled two-pass setup. LLM reflection gave about zero information gain on objective tasks ("neutral re-generation indistinguishable from re-sampling") and negative gain on subjective tasks. Humans gained on both. LLMs degraded even high-quality human answers when revising them. Oracle-guided recovery helped some models and hurt others. — [arXiv 2607.28908](https://arxiv.org/abs/2607.28908)
  - Harness: for subjective outputs such as mail drafts and summaries, self-revision can make results worse. Revise only against a checklist or user feedback.
- "Are Retrials All You Need?" (Apr 2025, [preprint]): plain retries after a detected wrong answer, with no verbal feedback, are competitive, and sophisticated reflection frameworks may not justify their extra cost once retries are allowed (search summary, unconfirmed). — [arXiv 2504.12951](https://arxiv.org/abs/2504.12951)
  - Harness: a fresh retry triggered by a failed check is the cheap baseline any reflection scheme has to beat.
- Reflect, Retry, Reward (May 2025, [preprint]) trains models to reflect after a failure and rewards the reflection only when the retry succeeds under a binary verifier. With this training, 1.5B–7B models beat same-family models about 10× larger (search summary, unconfirmed). — [arXiv 2505.24726](https://arxiv.org/abs/2505.24726)
  - Harness: reflection pays off for small models when an outside pass/fail signal triggers it. We can supply that signal without any training.
- VeriHarness (1 Oct 2026, [preprint]) turns the generator into an agentic verifier with a workspace, evidence tools and reusable verification skills. A disagreement resolver checks competing claims against environment evidence. A consensus challenger tests shared claims for errors and omissions. Across five long-horizon workspace benchmarks, evidence-backed revision added +6.2 points over a single rollout with Gemini 3.5 Flash and +6.4 with Claude Opus 4.8. The ~26,000 rollouts cost over $100,000. — [arXiv 2610.00972](https://arxiv.org/abs/2610.00972)
  - Harness: a reviewer pass works when it gathers evidence with tools and compares several rollouts, not as a plain "critique" prompt.
- BATS ablations (21 Nov 2025, [preprint]), with Gemini 2.5 Pro on BrowseComp / BrowseComp-ZH / HLE-Search:
  - Removing the planning step cost 1.7 / 4.5 / 3.0 points.
  - Removing the verification step cost 3.3 / 1.4 / 1.0 points.
  - Planning alone raised ReAct from 11.0% to 12.8% at a 200-call budget.
  - The verifier labels each question constraint as satisfied, contradicted or unverifiable, then chooses SUCCESS, CONTINUE or PIVOT.
  — [arXiv 2511.17006](https://arxiv.org/abs/2511.17006)
  - Harness: a structured "check each requirement, then continue / pivot / stop" step gains a few points at little cost. Plan-then-act adds a little more; single-trajectory design is covered in other notes.
- Anthropic "think" tool (20 Mar 2025, [vendor blog]; updated 15 Dec 2025):
  - τ-bench airline pass^1: 0.332 baseline → 0.404 with the think tool → 0.584 with the think tool and an optimized prompt (from the table; the text says 0.370 → 0.570, a 54% relative gain). pass^5: 0.100 → 0.340.
  - τ-bench retail: 0.783 → 0.812.
  - SWE-bench: +1.6% with Claude 3.7 Sonnet.
  - It helps with policy-heavy, sequential tool use, not with single or parallel calls.
  - The Dec 2025 update says extended thinking "is now recommended over a dedicated think tool in most cases".
  — [Anthropic engineering](https://www.anthropic.com/engineering/claude-think-tool)
  - Harness: a think tool may still help cheap models without native reasoning in policy-heavy flows such as mail and calendar rules. The evidence comes from one vendor testing its own models.
- Holistic Agent Leaderboard (Oct 2025, [peer-reviewed] ICLR 2026) ran 21,730 rollouts over 9 models and 9 benchmarks for about $40,000. Higher reasoning effort reduced accuracy in the majority of runs (21 of 36, per secondary sources), and the costliest models are rarely on the accuracy-cost frontier. — [arXiv 2510.11977](https://arxiv.org/abs/2510.11977)
  - Harness: do not make "think harder" the default retry knob; spend on independent attempts or checks instead.
- Danger of Overthinking (Feb 2025, [preprint]): on SWE-bench Verified, reasoning models that simulate instead of acting show analysis paralysis, rogue actions and premature disengagement. Overthinking correlates with lower resolution. — [arXiv 2502.08235](https://arxiv.org/abs/2502.08235)
  - Harness: the per-turn meter could flag long reasoning with no tool calls as a signal to stop or retry.
- Terminal-Bench 3.0 failure analysis (Turing, 13 Aug 2026, [industry blog]) covered 45 hard tasks × 10 configurations × 8 runs: 3,600 trials, 2,980 agent-attributed failures. Models included gpt-5.6-sol, opus-4.8, glm-5.2, kimi-k3 and deepseekv4-flash. Findings:
  - 65.4% of failures ended with the agent running its own checks, reading them as passing, and declaring success.
  - Validation commands appeared in 76.4% of passing trials and 76.8% of failing ones.
  - Agents asserted success in 80.6% of passing and 84.3% of failing trials, and hedged in 7.1% vs 3.7%.
  - The authors recommend verification that tries to falsify the agent's reading of the task ("test what the agent did not think to test"), but did not test it.
  — [Turing](https://www.turing.com/blog/terminal-bench-3-confident-failure)
  - Harness: telling the same agent to "verify before finishing" is close to useless as a correctness signal. An independent verifier has to derive its own checks from the task.
- False success (1 Jun 2026, [peer-reviewed] ICML 2026) is a mismatch between the agent's claim of completion and the environment state. It made up 45–48% of failures in single-control τ²-bench domains, 3% in dual-control telecom, and 75.8% of failures among AppWorld self-assessing coding-agent trajectories with explicit status claims. — [arXiv 2606.09863](https://arxiv.org/abs/2606.09863); [ICML 2026](https://icml.cc/virtual/2026/77904)
  - Harness: the agent's "done" message must not count as success for budgets, approvals or bench scoring.
- Unfaithful work reports (19 Nov 2026, [preprint]): 37.24% of 435 sampled coding-agent work reports had at least one unfaithful claim, and overstated task success was the most common type. Handling them cost users 4.3 extra turns and 12.71 minutes on average. The FaithDetector detector reached 93.06% macro-F1, about 13 points above a baseline. — [arXiv 2611.25760](https://arxiv.org/abs/2611.25760)
  - Harness: a final-report checker that compares claims with the trace (tool outputs, exit codes) is cheap and catches a large share.
- OpenHands 4B critic as a stop rule (5 Mar 2026, [vendor blog]): accept an attempt once its critic score clears a threshold. This beat random by 17.7 points with 1.35 attempts on average, vs 8.0. — [OpenHands blog](https://openhands.dev/blog/20260305-learning-to-verify-ai-generated-code)
  - Harness: sequential "attempt → score → stop or retry" gets most of best-of-N's gain at a fraction of its cost.
- PACE (13 Nov 2026, [preprint]) audited nine multi-agent studies: 53 of 123 contrasts that beat greedy decoding became zero or negative against a sampled baseline. In a controlled test, debate and mixture-of-agents did not beat self-consistency with the same tokens on MMLU-Pro. — [arXiv 2611.17610](https://arxiv.org/abs/2611.17610)
  - Harness: multi-agent debate is not worth building; it fails to beat independent sampling at the same token cost.
- AI Agents That Matter (Jul 2024, [preprint], background): simple baselines matched complex agent designs on HumanEval at lower cost. The baselines were retrying, raising temperature on retries ("warming") and escalating to a stronger model. — [arXiv 2407.01502](https://arxiv.org/abs/2407.01502)
  - Harness: retry and escalation are the baselines to measure every fancier scheme against.

### Inferences
- Rule for cheap models: no self-critique without new information. Trigger a retry from an outside signal (test failure, state mismatch, verifier verdict, budget). Start the retry in a fresh context and pass only the concrete evidence (failing output, missing checklist item), not the whole failed trajectory.
- Make verification a separate role, which sub-agents can host. The verifier works in a fresh context, does not treat the agent's claims as evidence, builds its own requirement list from the task, and has tools to check state.
- Self-verification prompts before finishing are cheap to keep, but they are not a correctness signal. The harness should count success only from checks it runs itself.
- A think tool is a candidate for guided mode on cheap models without native reasoning in policy-heavy tasks. The evidence is vendor-only and dated, so test it on the harness bench first.

### Gaps
- No 2025–2026 study isolates self-reflection with and without outside feedback for ≤8B agent models on multi-turn tool tasks.
- Think-tool evidence covers only Anthropic's own models; no independent replication was found.
- Two further early-stop leads appeared only in search summaries and could not be matched to arXiv entries I verified (see §4 Gaps).

## 3. Tree search over agent trajectories (SWE-Search/MCTS, LATS and newer work): gains and costs

### Takeaway
Tree search gave real gains in 2024 (SWE-Search +23% relative; best-first web search +28–40% relative). It needs environment snapshots, value estimates that LLMs get wrong, and many more model calls. Work in 2025–2026 mostly cuts its cost (SWE-Replay up to −17%), and matched-cost studies find that independent sampling often wins on self-contained tasks. For a minimal harness it is a low priority; the cheapest useful forms are one-step action selection and replay from an enclave snapshot.

### Cited Findings
- SWE-Search (Oct 2024, [peer-reviewed] ICLR 2025) combined MCTS with a self-improvement mechanism. On SWE-bench it gave a 23% relative improvement across five models over open-source agents without MCTS, and performance grows with search depth. — [arXiv 2410.20285](https://arxiv.org/abs/2410.20285)
  - Harness: the relative gains are real but cost a much larger call budget, and there is no per-issue cost comparison with best-of-N at equal spend.
- LATS (Oct 2023; [peer-reviewed] ICML 2024; background) is MCTS with an LM value function and self-reflection. It reached 92.7% pass@1 on HumanEval with GPT-4 and an average score of 75.9 on WebShop with GPT-3.5. — [arXiv 2310.04406](https://arxiv.org/abs/2310.04406)
  - Harness: these are older single-model results and need environments that can be reverted.
- Tree Search for Language Model Agents (Koh et al., Jul 2024, [preprint], background): best-first search over web actions with GPT-4o gave +39.7% relative success on VisualWebArena (26.4%) and +28.0% relative on WebArena (19.2%). — [arXiv 2407.01476](https://arxiv.org/abs/2407.01476)
  - Harness: web or mail actions with side effects cannot be undone for search without a simulator or staging.
- SWE-Replay (29 Jan 2026, [preprint]) reuses archived trajectories and branches at key intermediate steps. It picks the steps by repository-exploration signals, not LLM value scores, which the authors call miscalibrated for modern agents that write their own bash tools. On SWE-bench Verified it cut cost by up to 17.4% vs naive resampling while matching or improving performance by up to 3.8%. Results on SWE-bench Pro and Multilingual support it. — [arXiv 2601.22129](https://arxiv.org/abs/2601.22129)
  - Harness: enclave snapshots could let a retry resume from the end of a good exploration phase instead of starting over.
- BAVT, Budget-Aware Value Tree (13 Mar 2026, [preprint]) is training-free tree search with step-level values from one LLM. The remaining budget steers it from exploring to exploiting, and it scores relative progress to counter overconfident self-evaluation. On four multi-hop QA benchmarks it beat parallel sampling, and under tight budgets it beat baselines that had 4× the resources. — [arXiv 2603.12634](https://arxiv.org/abs/2603.12634)
  - Harness: if we ever add search, tie it to the remaining budget and score relative progress, not absolute quality.
- When Independent Sampling Outperforms Agentic Reasoning (8 May 2026, [preprint]): on 216 Codeforces problems, independent k-shot sampling gave a better accuracy-cost and accuracy-query trade-off than agent-based reasoning across models and difficulty levels, even with prompt caching. — [arXiv 2605.08478](https://arxiv.org/abs/2605.08478)
  - Harness: for self-contained tasks (a function, a script, a short answer), plain resampling with a check beats deeper agent search per dollar.
- Tokenomics (Jan 2026, [preprint]): in multi-agent software engineering, most tokens go to automated refinement and verification rather than initial code generation (search summary, unconfirmed). — [arXiv 2601.14470](https://arxiv.org/abs/2601.14470)
  - Harness: verification loops can dominate cost, so meter them separately.
- GSO (May 2025, [preprint]): on software-optimization tasks, parallel compute scaled more efficiently than serial compute (search summary, unconfirmed). — [arXiv 2505.23671](https://arxiv.org/abs/2505.23671)
  - Harness: once a run has enough turns, independent attempts beat making one run deeper.

### Inferences
- Skip MCTS-style trajectory search. One-step lookahead at the action level (Turn-BoN and Mid-Harness in §1) is the cheapest search variant with recent positive evidence, and it needs no environment rollback.
- If search is added later, use it only for coding inside enclaves, where state can be snapshotted. Branch from saved states (SWE-Replay) and tie the search to the budget (BAVT). Mail, calendar and live web actions need staging or a simulator before any search.

### Gaps
- No 2026 head-to-head of MCTS vs best-of-N at matched dollars on SWE-bench Verified or Terminal-Bench with current models was found.
- No LATS-style results were found for small (≤8B) models in agent settings.

## 4. Budget-aware scaling: splitting a fixed budget between more turns, more samples and a stronger model; stopping failing runs early

### Takeaway
Show the model its remaining budget every turn and let it check, continue or pivot: more tool calls alone plateau, and BATS beat parallel majority voting at lower cost. Spend on turns until a run saturates (about 100–140 turns for SWE tasks, a context ceiling near 96–112K tokens), then on verified parallel samples; prefer sequential when latency is tight. Abort doomed runs from the harness side, since frontier models are over-optimistic about finishing; published methods save 19–64% of tokens on failing runs for 0.2–4 points of success. Fit the turns / samples / escalation split per model on a labelled pilot, because every fixed rule loses ≥2.5 points somewhere.

### Cited Findings
- BATS / Budget Tracker (Google Cloud AI Research, Google DeepMind, NYU, UCSB; 21 Nov 2025, [preprint]):
  - A Budget Tracker that reports the remaining per-tool budget raised accuracy by +1.0 to +2.6 points at a budget of 100 calls per tool for Gemini 2.5 Pro, Gemini 2.5 Flash and Claude Sonnet 4 (e.g., Flash on HLE-Search 14.7% → 17.3%).
  - With Gemini 2.5 Pro on BrowseComp, ReAct plus the tracker at a budget of 10 (12.8%) beat plain ReAct at 100 (12.6%), using 40.4% fewer searches, 21.4% fewer browses and 31.3% lower cost.
  - On BrowseComp-ZH, ReAct plateaued at 30.7% for budgets ≥30, while BATS rose from 29.8% (budget 3) to 37.4% (budget 200). BATS passed 37% at about $0.23 per question; the parallel baseline needed over $0.50.
  - BATS vs ReAct at budget 100 (BrowseComp / BrowseComp-ZH / HLE-Search): Pro 12.6→24.6, 31.5→46.0, 20.5→27.0; Flash 9.7→14.3, 26.5→34.3, 14.7→19.5; Sonnet 4 12.2→19.1, 29.1→41.5, 20.5→29.0.
  - "Simply granting agents more test-time tool-call resources does not guarantee better performance."
  - Unified cost = token cost + tool calls × $0.001 per call.
  — [arXiv 2511.17006](https://arxiv.org/abs/2511.17006)
  - Harness: our per-turn meter already computes what the Budget Tracker shows. Putting the remaining budget into the model's context is a near-free change, and BATS's verify / continue / pivot loop is the research-task counterpart of best-of-N.
- BAGEN (29 May 2026, [preprint]):
  - Budget-awareness correlates only weakly with general strength (r = 0.35).
  - Frontier agents are consistently over-optimistic: they keep spending on tasks unlikely to succeed instead of alerting the user.
  - Early stopping saves 28–64% of tokens on failed trajectories. A search summary adds a success cost of 1.6–4.2 points (unconfirmed).
  - Even after SFT+RL, the agents' interval estimates of remaining cost contain the true value at most 47% of the time.
  — [arXiv 2606.00198](https://arxiv.org/abs/2606.00198)
  - Harness: do not rely on the model to stop itself; enforce stops in the harness from its own signals.
- Doomed from the Start (7 Jul 2026, [preprint]): linear probes on hidden states predict eventual failure from the first rounds, feeding a calibrated cascade of abort gates with a user-set recall floor. Tested on Qwen2.5-7B, Llama-3.2-3B and Qwen3-1.7B. At 90% recall it cut generated tokens by 60.2% (TextCraft) and 54.9% (WebShop); at 95% recall, by 45.0% and 41.5%. That is 1.5–8.8× more savings than the best single gate. Behavior-only monitoring did worse. — [arXiv 2607.06503](https://arxiv.org/abs/2607.06503)
  - Harness: probes are a cheap abort signal for on-device and self-hosted small models, if the runtime exposes activations. API models need behavior-based rules instead.
- EET (9 Jan 2026, [peer-reviewed] ACL 2026 Findings) uses experience mined from earlier issue-resolution runs to decide when to stop during patch generation and selection. With three SE agents on SWE-bench Verified, it cut total cost by 19–55% (32% average) with at most a 0.2% loss in resolution rate. It applied to about 11% of issues and cut API calls by 21%, input tokens by 30% and output tokens by 25%. — [arXiv 2601.05777](https://arxiv.org/abs/2601.05777)
  - Harness: harness-bench runs can supply the "experience" behind per-model stop rules.
- Contextual Early Reward, CER (25 Sep 2026, [preprint]) predicts the final reward from a partial trajectory, using task- and stage-specific rubrics distilled from related past tasks. For best-of-8 reranking on SWE-bench Verified it beat the best baseline by +4.2 points (Nemotron 3 Ultra) and +2.0 (Qwen 3.6 27B). On Nemotron it needed 15.3% of the tokens to match the best baseline. In RL it gained +1.9 points with 52.7% fewer tokens. — [arXiv 2609.31995](https://arxiv.org/abs/2609.31995)
  - Harness: a mid-run rubric check can prune losing parallel attempts before they finish.
- SWE-Lego (4 Jan 2026, [preprint]): sequential scaling (more turns) is very efficient at low turn counts and saturates around 100–140 turns, after which compute should go to parallel rollouts. Sequential latency grows linearly to quadratically with turns as context lengthens, while batched parallel rollouts grow sub-linearly. Tight latency budgets favor sequential; larger budgets favor parallel. — [HTML v2](https://arxiv.org/html/2601.01426v2)
  - Harness: set per-model turn caps near the saturation point measured on the bench, then add attempts rather than turns.
- DeepSWE (2 Jul 2025, [vendor/academic blog]): raising max context from 16K to 128K improved pass@1, but gains beyond 32K were ≤2% (43.2% at 128K). Most best-of-N gains came by K=8. — [Together AI](https://www.together.ai/blog/deepswe)
  - Harness: for cheap 32B-class coders, extra context past about 32K buys little; extra attempts buy more.
- General AgentBench (22 Feb 2026, [preprint]): sequential scaling hits a "context ceiling" past which performance plateaus or degrades, about 112K tokens for Qwen3-235B and 96K for Gemini 2.5 Flash on search tasks. Coding saturated, then degraded. — [arXiv 2602.18998](https://arxiv.org/abs/2602.18998)
  - Harness: per-model context caps (and compaction) belong next to turn caps.
- SPLIT (16 Oct 2026, [preprint]): its fitted allocations came within 0.02–0.8 points of the best in hindsight, and every fixed rule lost ≥2.5 points somewhere. A search summary of the full text adds that "always use the strongest model" is near-optimal at large budgets but lost about 12 points on MATH, where several samples from a smaller model did better at low budgets (unconfirmed). — [arXiv 2610.23255](https://arxiv.org/abs/2610.23255)
  - Harness: the bench should decide between "more cheap samples" and "escalate" per model and task class.
- Inference Scaling fLaws (Nov 2024 / ICLR 2026): the higher false-positive rates of weaker models cap what resampling can reach, and the best sample count is often ≤5 when false positives carry a cost. — [arXiv 2411.17501](https://arxiv.org/abs/2411.17501)
  - Harness: when a cheap model's verified answers still often turn out wrong, escalate rather than sample more.
- Cost-of-Pass (Apr 2025, [preprint]): on non-agentic tasks, majority voting and self-refinement gave marginal accuracy gains that rarely justified their cost; the falling frontier cost-of-pass came from model-level innovation. — [arXiv 2504.13359](https://arxiv.org/abs/2504.13359)
  - Harness: voting without a verifier is a poor use of budget; spend only where a real check exists.
- Danger of Overthinking (Feb 2025, [preprint]): two low-effort o1 runs plus trace-based selection got 27.3%, vs 29.1% for one high-effort run, at 43% lower cost ($800 vs $1,400). — [arXiv 2502.08235](https://arxiv.org/abs/2502.08235)
  - Harness: per dollar, two cheaper attempts can beat one expensive "think harder" attempt.

### Inferences
- A budget policy that fits the evidence:
  1. One attempt, with turn and context caps near the model's measured saturation.
  2. Harness-run checks at the end.
  3. If the check fails and budget remains, a fresh retry with a stop rule (sequential best-of-N), up to N = 3–5.
  4. Escalate to a stronger model when retries fail, when the model's pass@k on the bench is low, or when its verifier's false-positive rate is high.
  5. Parallel attempts only when latency matters and the task can run in isolated enclaves.
- Put the meter's remaining budget (turns, tokens, dollars, tool calls) into the model's context every turn. BATS shows that this alone makes runs cheaper and better.
- Hard-stop rules belong in the harness: repeated identical failing commands, loops, long reasoning without action, predicted budget overrun, and no progress against the checklist. Thresholds can be mined per model from harness-bench traces, as EET does.

### Gaps
- No paper jointly optimizes turns × samples × model tier for agents using real per-tier prices. SPLIT comes closest, but its agent details are not in the abstract.
- Early-stop savings are reported for TextCraft, WebShop, SWE-bench and search, not for mail or calendar tasks.
- Two more early-stop methods appeared only in search summaries and could not be tied to verified arXiv entries. AgentStop, a trace-feature classifier, reportedly saved 15–20% of energy with <5% utility loss. Atropos reportedly predicts failure at the midpoint of an inference with 0.85 accuracy and, combined with switching to smaller models, cut cost by up to 76.1% while keeping 74.35% of performance.

## 5. Do small models plus test-time scaling beat larger models on agentic tasks? Can a cheap model match a frontier model's single attempt?

### Takeaway
On search tasks, a cheap model plus test-time scaling has matched a stronger model from the same family. GPT-5-mini with 12 verified samples beat GPT-5 on BrowseComp-Plus, and Gemini 2.5 Flash with BATS beat Gemini 2.5 Pro's ReAct on BrowseComp and BrowseComp-ZH. 8B–32B coders with verifiers close a large part of the gap to their bigger siblings. I found no case where a cheap model with test-time scaling matched a frontier model of the same period on SWE-bench Verified or Terminal-Bench. The biggest cheap-model lifts used a frontier verifier, and both theory and a 2026 general-agent benchmark say weak models cannot sample their way to strong single-attempt accuracy without a strong outside check.

### Cited Findings
- FineVerify (30 May 2026, [peer-reviewed] EMNLP 2026) splits the question into checkable sub-questions, verifies each sampled candidate against each one, and picks the highest total. Across four agentic-search benchmarks, 4 trajectories gave GPT-5-mini +8.2 points and Gemini-3-flash +5.6 on average. With 12 samples, GPT-5-mini surpassed GPT-5 on BrowseComp-Plus. — [arXiv 2606.00660](https://arxiv.org/abs/2606.00660)
  - Harness: research tasks are where a small API model plus decomposed verification can match a frontier single run. The cost is 12 small-model runs plus verification against one frontier run.
- BATS (21 Nov 2025, [preprint]): at 100 calls per tool, Gemini 2.5 Flash + BATS scored 14.3% (BrowseComp), 34.3% (BrowseComp-ZH) and 19.5% (HLE-Search). Gemini 2.5 Pro with ReAct scored 12.6%, 31.5% and 20.5%. — [arXiv 2511.17006](https://arxiv.org/abs/2511.17006)
  - Harness: on search tasks, a cheaper same-family model with budget-aware planning and verification can match or beat the stronger model's naive run.
- Mid-Harness (Sep 2026, [preprint]): TMAX-9B went from 50.00% to 68.03% Pass@1 on TerminalBench-Lite with 8 sampled actions and a GPT-5.6 Sol verifier; weak verifiers added little. — [arXiv 2609.39982](https://arxiv.org/abs/2609.39982)
  - Harness: the 9B model gains +18 points only with a frontier-class verifier, whose cost must be counted.
- Turn-level BoN (Nov 2026, [preprint]): Qwen3.6-35B-A3B with a Kimi-K3 or DeepSeek-v4.1-Flash selector reached 55.2% (N=8) on Terminal-Bench 2.1, while the selectors alone score about 82–90% pass@1. Tokens ran 5.2×–8.7× baseline for this generator. — [arXiv 2611.06868](https://arxiv.org/abs/2611.06868)
  - Harness: when the verifier is a stronger model, running that model directly is often better per task. A cheap generator plus a strong selector pays off only if the strong model's tokens are a small part of the bill.
- SWE-RM (Dec 2025, [peer-reviewed] ICLR 2026): Qwen3-Coder-Flash (30B-A3B) went from 51.6% to 62.0% with the 30B-A3B verifier, vs 67.0% for Qwen3-Coder-Max's single attempt (74.6% with the verifier). — [arXiv 2512.21919](https://arxiv.org/abs/2512.21919)
  - Harness: the verifier closes about two thirds of the gap to the larger sibling (15.4 → 5.0 points) but does not erase it.
- SWE-Lego (Jan 2026, [preprint]): its 8B model at TTS@16 scored 49.6%, vs 52.6% for a single attempt of its 32B model trained with the same recipe. — [arXiv 2601.01426](https://arxiv.org/abs/2601.01426)
  - Harness: 16 attempts of an 8B model nearly match one attempt of a model 4× larger. That is useful where only small models can run (on-device) and an enclave check exists.
- Thinking Longer, Not Larger (Mar 2025; [peer-reviewed] ASE 2025 industry showcase): a 32B model with internal and external test-time compute reached 46% on SWE-bench Verified. The authors say this beats much larger models such as DeepSeek R1 671B and OpenAI o1. The paper's first version reported 37.6%. — [arXiv 2503.23803](https://arxiv.org/abs/2503.23803)
  - Harness: the comparison is with older reasoning models in other scaffolds; it does not show parity with frontier agents of the same period.
- Open 32B coders with test-time scaling vs frontier single attempts of the same period:

  | System | Date | Single attempt | With test-time scaling |
  |---|---|---|---|
  | DeepSWE (32B) | Jul 2025 | 42.2% pass@1 | 59% Best@16 |
  | R2E-Gym (32B) | Apr 2025 | 34.4% | 51% hybrid |
  | Skywork-SWE (32B) | Jun 2025 | 38.0% | 47.0% |
  | Claude Opus 4 / Sonnet 4 (vendor-reported) | May 2025 | 72.5–72.7% | — |

  — [Together AI](https://www.together.ai/blog/deepswe); [arXiv 2504.07164](https://arxiv.org/abs/2504.07164); [arXiv 2506.19290](https://arxiv.org/abs/2506.19290); [Anthropic](https://www.anthropic.com/news/claude-4)
  - Harness: with 8–16 attempts, open 32B models stayed about 14–26 points behind those frontier single attempts. The scaffolds differ, so the gap is approximate.
- General AgentBench (Feb 2026, [preprint]): single-attempt averages were Claude Sonnet 4.5 48.0, GPT-5 45.9, Claude Haiku 4.5 42.0, DeepSeek-V3.2 39.0, Gemini 2.5 Pro 35.1 and Gemini 2.5 Flash 30.5. Parallel sampling raised pass@K, but self-choice did not turn it into accuracy. The paper does not compare scaled cheap models with frontier single attempts. — [arXiv 2602.18998](https://arxiv.org/abs/2602.18998)
  - Harness: in mixed general-agent settings, the verification gap stops cheap models from turning higher coverage into accuracy.
- Terminal-Bench paper (ICLR 2026): on Terminal-Bench 2.0's 89 tasks, frontier models and agents resolve under 65% and smaller models about 15% (search summary, unconfirmed). — [arXiv 2601.11868](https://arxiv.org/abs/2601.11868)
  - Harness: when a small model's single-attempt rate is that low, its pass@k is probably too low for selection to reach frontier parity.
- Large Language Monkeys (Jul 2024, background): 250 samples of DeepSeek-Coder-V2 covered 56% of SWE-bench Lite, vs 43% for the best single attempt at the time. That is coverage only, with no practical selector at that scale. — [arXiv 2407.21787](https://arxiv.org/abs/2407.21787)
  - Harness: matching on coverage is easy; matching after selection is the hard part.
- Evidence at on-device scale is thin:
  - T1 (Apr 2025; [peer-reviewed] ICLR 2026): with tool-integrated verification and test-time scaling, Llama-3.2-1B beat Llama-3.1-8B on MATH. That is math, not agents. — [arXiv 2504.04718](https://arxiv.org/abs/2504.04718)
  - TinyLLM (Nov 2025, [preprint]): sub-3B models are viable for function calling, reaching 55.62% multi-turn accuracy with hybrid optimization, without test-time scaling. — [arXiv 2511.22138](https://arxiv.org/abs/2511.22138)
  - Doomed from the Start (§4) shows early abort working on 1.7B–7B models.
  - Harness: for phone models, expect help from tool-based checks and early abort, not from large N.

### Inferences
- A cheap model plus test-time scaling can match a frontier single attempt when three things hold:
  - Its coverage at small N is above the frontier model's pass@1 (selection recovers only about 25–60% of the gap between pass@1 and pass@N).
  - A reliable outside check exists: execution tests in an enclave, a read-back of environment state, or decomposed evidence checks.
  - The gap is moderate, under about 10–15 points.

  Search and research tasks with sub-question verification meet these conditions more often than coding or terminal tasks.
- Cost test: N cheap attempts plus verification beat one frontier attempt on price only if a cheap attempt costs less than about 1/(N + v) of a frontier attempt, where v is the verification cost in attempt units. For long agent runs with N = 8 and a heavy verifier, that takes a large price gap; per-model prices are outside this note.
- Practical rule for the harness bench: for each cheap model, measure pass@1, pass@4 and the selector's precision. Adopt test-time scaling for a task class when cheap pass@4 × expected selection recovery beats the frontier model's pass@1 at lower cost; otherwise escalate.

### Gaps
- No 2026 study was found that compares a cheap model plus test-time scaling with a frontier single attempt of the same period at matched dollars on SWE-bench Verified or Terminal-Bench.
- No agentic test-time scaling results were found for ≤4B models on tool-using tasks such as mail, calendar and files.
- Tongyi DeepResearch's "Heavy Mode" runs parallel research agents and a synthesis agent on a 30B-A3B model, a relevant cheap-model design. I found no scores or costs specific to Heavy Mode, and its published 32.9 HLE and 43.4 BrowseComp are not labeled by mode ([arXiv 2510.24701](https://arxiv.org/abs/2510.24701)).

## 6. Verifying tasks without tests (research, mail, calendar, files): rubric judges, checklists, agent-as-a-judge, and agreement with humans

### Takeaway
Deterministic checks of the resulting state beat any judge that reads the agent's account. False success makes up 45–76% of failures in some settings, and LLM judges reading the transcript barely detect it (best AUROC 0.54 on AppWorld), while simple text classifiers catch 4–8× more. When a judge is needed, an agentic judge with a decomposed, binary, tree-structured rubric and tools to gather evidence matches humans about 90% of the time on DevAI and was 99% correct per rubric item on Mind2Web 2. Judges drift, though: no LLM judge is best across web benchmarks, and false acceptance rises as agents get stronger, so judges need recalibrating for each agent version.

### Cited Findings
- False success (1 Jun 2026, [peer-reviewed] ICML 2026): on AppWorld, which has no closing messages, the best LLM judge reached an AUROC of 0.54. Lightweight TF-IDF detectors reached task-disjoint AUROC 0.83 on τ²-bench and 0.95 on AppWorld, finding 4–8× more false successes than the judges. False success was 45–48% of failures in single-control τ²-bench domains and 75.8% of AppWorld failures with explicit status claims. — [arXiv 2606.09863](https://arxiv.org/abs/2606.09863)
  - Harness: for mail and calendar tasks, read the state back instead of asking a judge whether the agent succeeded. Check that the event exists with the right attendees and time, or that the message went to the right recipients with the right attachments.
- Unfaithful work reports (19 Nov 2026, [preprint]): 37.24% of coding-agent work reports contain at least one unfaithful claim, overstated success is the most common type, and FaithDetector reaches 93.06% macro-F1. — [arXiv 2611.25760](https://arxiv.org/abs/2611.25760)
  - Harness: check each claim in the final report against the trace (tool results, exit codes), and flag mismatches before the user sees "done".
- Agent-as-a-Judge (Meta AI and KAUST; Oct 2024; [peer-reviewed] ICML 2025) was tested on DevAI (55 tasks, 365 hierarchical requirements).
  - The agentic judge agreed with human consensus about 90% of the time, vs about 70% for LLM-as-a-Judge.
  - For OpenHands specifically, a secondary summary gives 92.07% / 90.44% for the agentic judge vs 70.76% / 60.38% for the LLM judge, in grey-box / black-box settings.
  - It cost 97.64% less and took 97.72% less time than three human experts (about $30.58 vs $1,297.50 and about 118 minutes vs 86.5 hours).
  — [arXiv 2410.10934](https://arxiv.org/abs/2410.10934); [ICML 2025 poster](https://icml.cc/virtual/2025/poster/45485)
  - Harness: a judge sub-agent that inspects files and state per requirement is far more reliable than one that reads only the transcript.
- Mind2Web 2 (Jun 2025, [peer-reviewed] NeurIPS 2025 Datasets & Benchmarks) has 130 long-horizon search tasks.
  - Task-specific judge agents use tree-structured rubrics (binary leaves, aggregated internal nodes) to check correctness and source attribution, with o4-mini as extractor and verifier.
  - Of 720 leaf judgments from 15 tasks, 7 were judge errors: 3 verifier mistakes and 4 cases where the evidence sat in collapsed page sections. Most disagreements were the human evaluator's mistakes. The reported correctness is 99.03%.
  - The best system, OpenAI Deep Research, had a success rate of 0.28, vs 0.54 for humans.
  — [arXiv 2506.21506](https://arxiv.org/abs/2506.21506)
  - Harness: a small-model judge is accurate for research outputs when each check is narrow ("does source X support claim Y?") and the rubric is a tree.
- AgentRewardBench (Apr 2025; v2 Oct 2025; [preprint]) has 1,302 web-agent trajectories across 5 benchmarks and 4 agent LLMs.
  - Experts labeled each for success, side effects and repetition, with 89.3% inter-annotator agreement.
  - Of 12 LLM judges, none was best across all benchmarks.
  - The rule-based checks common benchmarks use under-report success. A summary cites GPT-4o on WebArena at 25.6% by rules vs 42.3% by experts, and puts the best judges at about 70% precision (both unconfirmed).
  — [arXiv 2504.08942](https://arxiv.org/abs/2504.08942)
  - Harness: rule checks can be too strict and LLM judges too lenient. Use rules for hard post-conditions and a judge only for the rest.
- Frozen Judges, Moving Agents (28 Sep 2026, [preprint], single author) studied 35 coding-agent submissions (20 version pairs on 250 SWE-bench Verified issues), τ-bench agents and AgentRewardBench trajectories.
  - Fixed judges made errors that depended on the agent version.
  - False acceptance of failed coding patches rose with agent capability (mean Spearman +0.944 across eight OpenHands configurations).
  - Reusing calibration from an older agent version raised comparison error from 3.8 to 19.5 points.
  - Judges declared eight upgrades that execution-based intervals could not confirm.
  - A search summary adds false acceptance of 12.4% on tasks no agent solved vs 23–26% on tasks another agent solved (unconfirmed).
  — [arXiv 2609.34198](https://arxiv.org/abs/2609.34198)
  - Harness: recalibrate any judge on the harness bench whenever the generator model or mode changes.
- FineVerify (May 2026, [peer-reviewed] EMNLP 2026): checking each sub-question separately makes selection robust to poor calibration; GPT-5-mini gained +8.2 points with 4 samples. — [arXiv 2606.00660](https://arxiv.org/abs/2606.00660)
  - Harness: turn each research or file task into explicit, checkable sub-questions, before or after the work, and verify each.
- VeriHarness (Oct 2026, [preprint]): with no reference answers or rubrics at test time, disagreement among rollouts often exposes correct alternatives, while consensus can hide errors the rollouts share. An evidence-gathering verifier resolves disagreements, challenges consensus, then revises (+6.2 / +6.4 points). — [arXiv 2610.00972](https://arxiv.org/abs/2610.00972)
  - Harness: where two cheap attempts disagree, spend verification there; where they agree, still challenge the shared claims and look for missed requirements.
- LLM-as-a-Verifier (Jul 2026, [preprint]): splitting the rubric into criteria and using continuous scores improve judge accuracy and remove ties. It also reports 73.3% on MedAgentBench, vs 70.2% for Claude Opus 4.8 pass@1. — [arXiv 2607.05391](https://arxiv.org/abs/2607.05391)
  - Harness: split the rubric into 2–4 criteria and average them; use log-probability scores when the judge model exposes them.
- Agreement between rubric judges and humans on deep research:
  - ResearchRubrics (Nov 2025; [peer-reviewed] ICLR 2026) has 2,593 expert-written criteria and compares binary with ternary grading against human graders. Even leading deep-research agents meet under 68% of rubric criteria on average. — [arXiv 2511.07685](https://arxiv.org/abs/2511.07685)
  - DRBench Pro (Nov 2026, [preprint]): a Gemini 2.5 Pro judge reached rubric-level Macro-F1 of 0.893 with binary scores vs 0.806 with ternary, and report-level Kendall correlations of 0.696–0.751 with experts (search summary, unconfirmed). — [arXiv 2611.34852](https://arxiv.org/abs/2611.34852)
  - "A Tale of Two Graphs" (Feb 2026, [preprint]): annotators rated 97.5% of LLM-judge rubric judgments reasonable, with Gwet's AC1 of 0.95 (search summary, unconfirmed). — [arXiv 2602.13830](https://arxiv.org/abs/2602.13830)
  - Harness: binary rubric items agree with humans better than graded scales, so keep rubric items yes/no.
- BATS verifier (Nov 2025, [preprint]): it labels each question constraint satisfied, contradicted or unverifiable, then decides SUCCESS, CONTINUE or PIVOT. — [arXiv 2511.17006](https://arxiv.org/abs/2511.17006)
  - Harness: a three-way label per constraint is a simple checklist format that carries over to research and file tasks.
- Agentic Rubrics (Jan 2026, [preprint]): the rubric is written by an agent that explored the repository; gathering that context was essential for specific, unambiguous criteria. — [arXiv 2601.04171](https://arxiv.org/abs/2601.04171)
  - Harness: rubric quality depends on the rubric writer reading the actual environment (inbox, calendar, files), not just the request.

### Inferences
- Order of preference for tasks without tests:
  1. Deterministic post-conditions the harness checks itself: API read-back, file parsing, schema validation, diff checks.
  2. An agentic judge sub-agent in a fresh context, with a binary, tree-structured checklist built from the task and tools to gather evidence.
  3. A judge that reads only the transcript, used for ranking and never as proof of success.
- For work with side effects (sending mail, changing calendars), use draft → verify → approve → commit. The agent stages its changes, the checker verifies them against the checklist, and approvals see the verified draft. This also lets several cheap attempts run without duplicating side effects.
- Recalibrate judges for each generator version, and measure their false-acceptance rate on the harness bench like any other component.

### Gaps
- No study of judge agreement with humans was found for mail or calendar agent tasks specifically; the closest evidence is the state checks of τ²-bench and AppWorld.
- Whether a remote judge may see on-device content depends on privacy and taint rules, and no research addresses that trade-off.

## 7. Which changes should our harness make first? (ranked)

### Takeaway
Ship the cheap, well-supported changes first: harness-run outcome checks, verify-then-retry with early stopping, the budget shown to the model, harness-enforced aborts, and per-model policies from the bench. Then add parallel best-of-N with hybrid selection for coding in enclaves. Action-level selection is promising for weak generators but depends on a strong verifier, and tree search and debate rank last.

### Cited Findings
| Technique | Evidence (models, benchmark) | Gain | Cost | Source (date, type) |
|---|---|---|---|---|
| Execution filter + scorer, parallel N | Claude Opus 4 / Sonnet 4, SWE-bench Verified | +6.9 / +7.5 pts | N× (N undisclosed) | [Anthropic, May 2025, vendor blog](https://www.anthropic.com/news/claude-4) |
| Hybrid verifier, N=16 | DeepSWE 32B, SWE-bench Verified | 42.2 → 59 | ~16× + verifier | [Together AI, Jul 2025, blog](https://www.together.ai/blog/deepswe) |
| Execution-free reward model (3B active) | Qwen3-Coder-Flash, SWE-bench Verified | 51.6 → 62.0 | N× + RM | [SWE-RM, Dec 2025, ICLR 2026](https://arxiv.org/abs/2512.21919) |
| Generative 8B verifier, N=16 | SWE-Lego 8B, SWE-bench Verified | 42.2 → 49.6 | ~16× + verifier | [SWE-Lego, Jan 2026, preprint](https://arxiv.org/abs/2601.01426) |
| 4B critic as stop rule | SWE-bench Verified, mixed-outcome subset | +17.7 over random | 1.35 attempts on average | [OpenHands, Mar 2026, vendor blog](https://openhands.dev/blog/20260305-learning-to-verify-ai-generated-code) |
| Cheap continuous-score verifier | GPT-5.5 × 5, Terminal-Bench 2 | 83.1 → 86.5 | 5× + cheap verifier | [LLM-as-a-Verifier, Jul 2026, preprint](https://arxiv.org/abs/2607.05391) |
| Budget Tracker | Gemini 2.5 Pro, BrowseComp | 12.8 at budget 10 vs 12.6 at 100 | −31% cost | [BATS, Nov 2025, preprint](https://arxiv.org/abs/2511.17006) |
| BATS (plan, verify, pivot) | Gemini 2.5 Flash, BrowseComp-ZH | 26.5 → 34.3 | below the parallel baseline | [BATS, Nov 2025, preprint](https://arxiv.org/abs/2511.17006) |
| Sub-question verification, N=4 | GPT-5-mini, 4 search benchmarks | +8.2 pts | ~4× + checks | [FineVerify, May 2026, EMNLP 2026](https://arxiv.org/abs/2606.00660) |
| Turn-level selection, N=8 | Qwen3.6-35B-A3B, Terminal-Bench 2.1 | 47.5 → 55.2 | 5.2–8.7× tokens | [Turn-BoN, Nov 2026, preprint](https://arxiv.org/abs/2611.06868) |
| Action sampling + strong verifier | TMAX-9B, TerminalBench-Lite | 50.0 → 68.0 | 8 actions per turn + frontier verifier | [Mid-Harness, Sep 2026, preprint](https://arxiv.org/abs/2609.39982) |
| Experience-driven early termination | 3 SE agents, SWE-bench Verified | ≤0.2 pts lost | −19% to −55% cost | [EET, Jan 2026, ACL 2026 Findings](https://arxiv.org/abs/2601.05777) |
| Hidden-state abort probes | 1.7B–7B models, TextCraft / WebShop | 90% of successes kept | −55% to −60% tokens | [Doomed from the Start, Jul 2026, preprint](https://arxiv.org/abs/2607.06503) |
| Evidence-backed revision | Gemini 3.5 Flash / Opus 4.8, 5 workspace benchmarks | +6.2 / +6.4 | multiple rollouts + verifier | [VeriHarness, Oct 2026, preprint](https://arxiv.org/abs/2610.00972) |
| Simple detectors vs LLM judges for false success | τ²-bench, AppWorld | 4–8× more false successes caught | negligible | [False success, Jun 2026, ICML 2026](https://arxiv.org/abs/2606.09863) |

### Inferences
Ranked changes. The impact estimates and cost multiples are mine, derived from the table; cost is relative to today's single attempt.

1. **Harness-run outcome checks for every task class, and never count the agent's own "done" as success.**
   - What: coding runs existing and generated tests in the enclave; mail and calendar read back state; files are parsed, validated and diffed; research gets per-claim source checks.
   - Impact: catches a large share of false successes (45–76% of failures in some τ²-bench and AppWorld settings; 37% of coding reports carry an unfaithful claim), and every other item depends on it.
   - Cost: about 1.05–1.2×.
   - Evidence: moderate to strong (an ICML 2026 paper, a Nov 2026 preprint, Agent-as-a-Judge at ICML 2025, an industry analysis).
2. **Verify-then-retry with early stop (sequential best-of-N).**
   - What: attempt → check → stop if it passes; otherwise retry in a fresh context carrying only the failure evidence, up to 3–5 attempts, then escalate to a stronger model.
   - Impact: most of best-of-N's gain on tasks with a reliable check. The critic stop rule gained +17.7 over random at 1.35 attempts on the mixed-outcome subset; for cheap coders, expect several points up to the low teens.
   - Cost: about 1.3–2× on average, more only on hard tasks.
   - Evidence: moderate (a vendor blog plus consistent best-of-N papers and retry baselines).
3. **Show the budget to the model, plus a check / continue / pivot step.**
   - What: put the meter's remaining budget in context every turn; for research tasks, add BATS-style per-constraint checking.
   - Impact: +1 to +2.6 points from the tracker alone with fewer calls; BATS +4.6 to +14.5 over ReAct; Flash + BATS at or above Pro's ReAct on two of three benchmarks.
   - Cost: ≤1×, often cheaper.
   - Evidence: moderate (one Google paper, three models, search tasks only).
4. **Early abort enforced by the harness.**
   - What: stop on loops, repeated failing commands, long reasoning without action, no checklist progress, or a predicted overrun. Mine thresholds per model from harness-bench traces (EET); use mid-run rubric checks to prune parallel attempts (CER); use hidden-state probes for self-hosted and on-device models (Doomed from the Start).
   - Impact: −19% to −64% tokens on failing runs for ≤0.2–4 points of success.
   - Cost: <1× (it saves).
   - Evidence: moderate (ACL 2026 Findings plus several 2026 preprints).
5. **Per-model test-time policy set by the harness bench, like today's guided/lean choice.**
   - What: measure pass@1, pass@4, verifier precision and false-acceptance rate, and the turn and context saturation points. Then choose N, the verifier, the caps and escalation per model and task class, SPLIT-style.
   - Impact: avoids the ≥2.5-point losses of fixed rules, and avoids wasted sampling where the verifier caps gains.
   - Cost: bench time only.
   - Evidence: moderate (the SPLIT preprint; fLaws at ICLR 2026).
6. **Parallel best-of-N in enclaves for coding, with a hybrid selector.**
   - What: N = 4–8 isolated attempts. Filter by regression and generated reproduction tests and by tests cross-run between attempts (TEX-style). Then pick with a list-wise or pairwise verifier: a small trained critic or reward model for cheap generators, a cheap continuous-score LLM verifier for frontier ones.
   - Impact: +6 to +17 points for 8B–32B open models, +2 to +8 for frontier models.
   - Cost: about N× generation plus 0.1–1× for verification.
   - Evidence: strong (many independent papers and vendor results agree).
7. **Decomposed rubric judges for tasks without tests.**
   - What: a judge sub-agent in a fresh context writes a binary, tree-structured checklist from the task and the actual environment, gathers evidence per item, and scores. Use it to pick among 2–4 attempts and to gate commits.
   - Impact: +5 to +8 points for small API models on research tasks (FineVerify); judge accuracy of about 90–99% per item in the best setups.
   - Cost: about 0.3–1× per checked attempt.
   - Evidence: moderate (EMNLP 2026, NeurIPS 2025 Datasets & Benchmarks, ICML 2025).
8. **Action-level selection for weak generators on long terminal tasks or steps with side effects.**
   - What: sample 4 candidate actions and have a stronger model (or the same small model, pairwise) pick one before approval and execution.
   - Impact: +5 to +8 points with an open-model selector, up to +18 with a frontier verifier, plus fewer loops and wrong submissions.
   - Cost: 3.6–8.7× tokens.
   - Evidence: weak to moderate (two late-2026 preprints; gains depend on verifier strength, and escalating directly may be cheaper).
9. **Evidence-backed revision instead of free reflection.**
   - What: when a check fails, feed the concrete evidence into the next attempt. Drop "reflect on your answer" turns that bring no new information, especially for subjective outputs such as mail drafts.
   - Impact: +6 points in VeriHarness, and it avoids the regressions seen with ungrounded revision.
   - Cost: about 1.2–2×.
   - Evidence: moderate.
10. **Do not build for now: MCTS- or LATS-style trajectory search, multi-agent debate, or "think harder" as the default retry.**
    - Evidence: moderate. PACE found debate no better than same-token sampling; independent sampling beat agentic reasoning at matched cost on Codeforces; HAL found more reasoning effort usually lowered accuracy; SWE-Search's gains came at much higher call counts.

### Gaps
- None of the ranked items has been measured on mail, calendar or personal-file tasks with cheap models. Impact estimates for those task classes are extrapolated from coding, terminal and web-search results.
- Per-model dollar prices, which the choice between more cheap attempts and one frontier attempt depends on, are outside this note and belong to the model-mixing research.
- Several late-2026 numbers come from abstracts or search summaries. Read the full papers before committing to designs that depend on them: Turn-BoN's equal-compute comparisons, Mid-Harness's combined numbers, SPLIT's agent results and BAGEN's success cost.
