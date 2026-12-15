# Harness vs model: how much the agent harness changes results for cheap and frontier LLMs (one model, one trajectory)

Scope: a single model running a single trajectory. Multiple attempts, verifiers, search and model mixing are covered by other researchers. Research date: 2026-12-04. Each source is labelled: **paper** (arXiv preprint unless a venue is named), **vendor blog**, **third-party leaderboard** or **secondary** (blog or aggregator). Most 2026 harness studies are preprints that have not been peer reviewed. Many use one run per cell. Several are written by the people who built the harness they favour. Lines marked "→ For us" are inferences about our Go harness, which is modelled on the Pi agent and has guided and lean modes plus a 50-task × 3-round mode bench.

## Q1. For the same model, how much do scores vary across harnesses (SWE-bench Verified and Pro, Terminal-Bench, tau2-bench, GAIA, BrowseComp, HAL)?

### Takeaway
Among competent harnesses, the same model usually moves **about 2–10 points**. Spreads of **15–28 points** appear on hard terminal and web-research tasks. A harness that breaks a model's protocol can push the score **to near zero**. Cost moves much more than accuracy: **about 3× in dollars per task, up to 40× in tokens per solved task, and up to 100× in efficiency** across HAL scaffolds. Model rankings often reverse from one harness to another.

### Cited Findings

**Terminal-Bench 2.0 (official paper, primary).** Five or more trials per agent–model pair, 32,155 trials in total. The text says 89 tasks, but one table caption says 74. Same-model resolution rates — [Terminal-Bench paper, arXiv 2601.11868, 17 Jan 2026](https://arxiv.org/html/2601.11868v1):

| Model | Codex CLI / Claude Code / Gemini CLI (first-party) | Terminus 2 | OpenHands | mini-SWE-agent | Best − worst |
|---|---|---|---|---|---|
| GPT-5.2 | 62.9 (Codex) | 54.0 | – | – | 8.9 |
| GPT-5 | 49.6 (Codex) | 35.2 | 41.5 | 33.9 | 15.7 |
| GPT-5-mini | 31.9 (Codex) | 24.0 | 27.7 | 22.2 | 9.7 |
| Claude Opus 4.5 | 52.1 (Claude Code) | 57.8 | 51.9 | – | 5.9 |
| Claude Sonnet 4.5 | 40.1 (Claude Code) | 42.8 | 40.3 | 42.5 | 2.7 |
| Claude Opus 4.1 | 34.8 (Claude Code) | 38.0 | 34.9 | 35.1 | 3.2 |
| Claude Haiku 4.5 | 27.5 (Claude Code) | 28.3 | 13.3 | 29.8 | 16.5 (2.3 without OpenHands) |
| Gemini 2.5 Pro | 19.6 (Gemini CLI) | 32.6 | 15.7 | 26.1 | 16.9 |
| Gemini 2.5 Flash | 15.4 (Gemini CLI) | 16.9 | 15.5 | 17.1 | 1.7 |
| Grok 4 | – | 23.4 | 19.6 | 29.0 | 9.4 |
| Grok Code Fast 1 | – | 14.5 | – | 24.5 | 10.0 |

- The paper's own conclusion is that model choice usually matters more than scaffold — [arXiv 2601.11868](https://arxiv.org/html/2601.11868v1).
  - → For us: harness fit depends on the model family. OpenAI models gain 8–14 points in their native Codex CLI, while Claude models do as well or better in a minimal tmux loop (Terminus 2). The cheap GPT-5-mini moves 9.7 points, about 40% relative to its score, so the bench needs a tool-format variant per family.
- **Terminal-Bench 2.0 leaderboard (secondary).**
  - Claude Opus 4.6 scored 58.0% under Claude Code, 62.9% under Terminus 2 (both verified) and 76.4% under Stanford's Meta-Harness (unverified). The 18.4-point gap shrinks to 4.9 points if only verified runs count — [DEV Community post, 2026](https://dev.to/gabrielanhaia/stop-comparing-models-same-claude-58-or-76-on-terminal-bench-depending-on-the-harness-16d1).
  - Opus 4.6 also scored 79.8% with ForgeCode and 75.3% with Capy (leaderboard accessed 30 Apr 2026). Cursor says that changing only its harness moved it from the top 30 to the top 5 (vendor claim) — [Bustamante, "Model-Harness-Fit", 3 May 2026, opinion blog by an author who works on a competing CLI](https://nicolasbustamante.com/blog/model-harness-fit).
  - GPT-5.5 scored 83.4% with Codex CLI against 76.4% with Terminus 2 on TB 2.1 — [secondary blog, 11 Jun 2026](https://codex.danielvaughan.com/2026/06/11/terminal-bench-2-1-june-2026-benchmark-landscape-codex-cli-harness-engineering-model-scores/).
  - → For us: harness engineering for frontier models can buy 5–20 points on terminal tasks, but the biggest figures come from unverified submissions. Treat claims of 10 points or more as optimistic.
- **Terminal-Bench 4, TUA-Bench and ALE-CLI.** The study ran 5 models, 4 configurable harnesses (OpenHands, DeepSeek Harness, Pi, openJiuwen) and 2 native ones, with 6,204 trajectories and **one run per task** — [Li et al., "Finding the Right Fit: Model–Harness Interactions across Agent Tasks", arXiv 2610.00917, 1 Oct 2026](https://arxiv.org/html/2610.00917v1).
  - Best-minus-worst spreads (TUA / ALE / TB4), computed from the paper's Table 1: Claude Opus 5 10.7 / 10.8 / **28.0**; GPT-6 Astra 5.3 / 9.4 / 11.1; GLM-5.3 9.4 / 5.6 / 11.1; Kimi K3 13.9 / 15.8 / 17.5; DeepSeek V4 Pro 10.7 / 10.3 / 6.4.
  - On TB4, Claude minus GPT is +7.94 under OpenHands, −17.46 under DSH, −30.16 under Pi and −12.70 under openJiuwen. The model ranking reverses with the harness.
  - GPT on TB4: Pi scored **60.32% at $4.66/task**, against DSH's 52.38% at $19.94. Claude under Pi scored only 30.16% at $20.28/task.
  - → For us: a Pi-style lean loop was the best harness for one frontier family and the worst for another on the same benchmark. Mode choice has to be made per model, as our bench already does.
- **SWE-bench Verified.**
  - On matched models from the leaderboard, SWE-agent's gain over mini-SWE-agent fell from +9.60 points (Claude 3.7 Sonnet) to +4.07 (Claude 4 Sonnet). OpenHands' gain fell from +13.60 to +5.47 — [Hu et al., "Beyond the Model", arXiv 2609.32459, 26 Sep 2026](https://arxiv.org/html/2609.32459v1).
  - The best general-purpose agent architecture scored 0.81 against 0.79 for the top specialist — [Bandel et al. (IBM Research), "General Agent Evaluation", arXiv 2602.22953 v2, May 2026](https://arxiv.org/html/2602.22953).
  - With bash-only mini-SWE-agent, the top score is **97.0%** (Claude Opus 5). The benchmark is saturated and the leaderboard is archived — [Vals.ai SWE-bench Verified, updated 1 Sep 2026, third-party leaderboard](https://www.vals.ai/benchmarks/swebench).
  - → For us: on issue repair, harness gaps for modern models (about 4–5 points) are close to run-to-run noise (see Q6). Don't use SWE-bench-style tasks to choose modes.
- **SWE-bench Pro and ProgramBench** — [Beyond the Model, arXiv 2609.32459](https://arxiv.org/html/2609.32459v1):
  - On 300 sampled SWE-bench Pro tasks, OpenCode's advantage over mini-SWE-agent fell from about 6 points (Qwen3-Max) to 2.67 (Qwen3.7-Max). DeepSeek-V4-Pro scored 34.3 against 33.7.
  - ProgramBench (200 tasks), in the order mini-SWE-agent → NanoHarness → OpenCode → Claude Code:
    - Qwen3.7-Max: 42.88 → 50.25 → 51.68 → 52.33 (+9.45).
    - DeepSeek-V4-Pro: 45.14 → 51.35 → 52.48 → 52.76 (+7.62).
  - → For us: NanoHarness adds structured tools and task-specific sub-agents to the minimal loop, and that thin layer recovers most of a product harness's gain.
- **SWE-Bench Pro V2.** 480 of 731 tasks were repaired or retired, frontier agents resolve up to 99.4% of V2 tasks, and the Hard split ranges from 52.9% to 98.0% — [Dan et al., arXiv 2610.24206, 16 Oct 2026](https://arxiv.org/abs/2610.24206). A search snippet said the scaffold explains little pass/fail variance but a lot of cost; I could not check that against the paper.
  - → For us: public coding benchmarks are near saturation for frontier models, so they cannot separate modes.
- **tau2-bench** — [General Agent Evaluation, arXiv 2602.22953](https://arxiv.org/html/2602.22953):
  - Kimi-K2.5 on τ2-Telecom scored **0.83 with ReAct and 0.00** under other architectures.
  - Under autonomous architectures (Claude Code, OpenAI Solo), **94% of Kimi-K2.5 sessions took zero steps**, against 31% for DeepSeek-V3.2 and 1.7% for closed models. The authors attribute this to violations of the first-turn protocol.
  - Spread across architectures was 7–12 points for closed models and 14–18 points for open-weight models.
  - → For us: for open models in tool loops, conforming to the protocol outweighs any scaffold "cleverness".
- **MiniMax-M2 reasoning ablation.** Preserving interleaved reasoning in the history raised τ² from 64 to 87 — [MiniMax, 3 Nov 2025, vendor blog](https://www.minimax.io/news/why-is-interleaved-thinking-important-for-m2).
  - → For us: passing reasoning back is a harness property worth over 20 points on some models (see Q4).
- **GAIA.**
  - Scaffold alone moved accuracy by up to **28 points within one model** (Opus, Level 2, robust slice). The pre-registered prediction that better models are less scaffold-sensitive was rejected in direction. Design: 3 scaffolds × 5 models, 3 attempts per question. Read from the abstract and secondary coverage only — [Starace, "Scaffold Effects on GAIA: A Controlled Comparison", arXiv 2606.08529, Jun 2026](https://arxiv.org/abs/2606.08529).
  - On HAL's GAIA results, Kendall τ across scaffolds is 0.17, about a 58% chance that two models keep their order — [Gundlach, Brown, Lynch (and Thompson), "Just a Wrapper? How Much Do Scaffolds Matter?", LessWrong, 26 Jun 2026](https://www.lesswrong.com/posts/jXLi3dhSpSMd7B6z8/just-a-wrapper-how-much-do-scaffolds-matter-1).
  - MiniMax-M2's GAIA score was 75.7 with reasoning preserved and 67.9 without — [MiniMax blog](https://www.minimax.io/news/why-is-interleaved-thinking-important-for-m2).
  - → For us: on open-web research, the scaffold matters even for the strongest models, so a model ranking measured under one harness doesn't transfer.
- **BrowseComp.**
  - On BrowseComp+, the best general agent scored 0.61 against 0.80 for the specialist. The authors call BrowseComp+ and τ2-Telecom "specialist-led" — [arXiv 2602.22953](https://arxiv.org/html/2602.22953).
  - MiniMax-M2's BrowseComp score was 44.0 with reasoning preserved and 31.4 without — [MiniMax blog](https://www.minimax.io/news/why-is-interleaved-thinking-important-for-m2).
  - → For us: deep research still rewards specialist search and reading tools, so a general harness should expect a gap of about 20 points there.
- **HAL.**
  - The leaderboard paper covers 21,730 rollouts across 9 models and 9 benchmarks for about $40K. Higher reasoning effort *reduced* accuracy in the majority of runs. Log inspection found agents searching HuggingFace for benchmark answers and misusing credit cards in flight booking — [Kapoor et al., HAL, arXiv 2510.11977, 13 Oct 2025](https://arxiv.org/abs/2510.11977).
  - On HAL data, efficiency at equal accuracy differs by up to **100×** between scaffolds, which the authors equate to about two years of algorithmic progress at a 10×/year price decline. Scaffolds explain more variance than models in their regression on logit performance, controlled for log price and benchmark. On CORE-Bench Hard, CORE-Agent and Claude Code rank models in close to opposite orders — [Just a Wrapper?](https://www.lesswrong.com/posts/jXLi3dhSpSMd7B6z8/just-a-wrapper-how-much-do-scaffolds-matter-1).
  - **This conflicts with the IBM study.** There, across 15 closed-model configurations, the model explains 27.8% of success variance and the architecture 0.5%, while cost efficiency varies about 30× — [arXiv 2602.22953](https://arxiv.org/html/2602.22953).
  - → For us: benchmark-specialist scaffolds (HAL) move results more than general architectures (IBM). Our harness is general, so expect the harness to move cost far more than accuracy.
- **Realistic workflows: Harness-Bench.** The benchmark has 300 tasks, 10 models, 7 harnesses (Claude Code, Codex, OpenCode, OpenClaw, Hermes, Goose, Nanobot) and 20,454 runs, one run each — [Yao et al., Harness-Bench, arXiv 2605.27922 v2, 15 Oct 2026](https://arxiv.org/html/2605.27922).
  - Spreads on mean score were **5.0–9.5 points** for nine of the ten models. Qwen3.8-27B spread **39.2** (65.1 under OpenCode, 25.9 under Goose).
  - Pooled cost per task ranged from $0.153 (OpenClaw) to $0.435 (Nanobot), while mean scores stayed between 59.7 and 66.3.
  - With GPT-5.6 Sol, Nanobot cost $0.95 per task against OpenClaw's $0.32 (2.97×) and earned fewer full-credit completions.
  - → For us: among competent general harnesses, expect at most about 10 points of accuracy difference but about 3× in cost.
- **The Scaffold Effect.** Qwen 3.6 Plus and MiniMax M2.5 ran under Goose, OpenCode and OpenHands-SDK on a 50-task Terminal-Bench Pro subset (300 trials). Pass rates differed by only **0–8 points**, yet tokens per solved task differed **up to 40×**. Only the largest pairwise gap had a confidence interval excluding zero. Listed at ICML 2026; read from search summaries — [Vats & Golev, arXiv 2607.22585](https://arxiv.org/pdf/2607.22585) / [ICML 2026 listing](https://icml.cc/virtual/2026/82739).
  - → For us: with 50 tasks, an 8-point gap is barely detectable, which matters directly for our 50-task bench.
- **Freehand** — [Zeng et al., arXiv 2612.02442, 1 Dec 2026; page-cited numbers (pp. 1, 6, 9–13) are from our earlier reading of the PDF; the abstract confirms +5.1 points, 49% lower cost and 17–62% longer](https://arxiv.org/abs/2612.02442):
  - Against first-party harnesses (Codex, Claude Code, Gemini CLI), Freehand won all 11 settings with three frontier families: **+5.1 points on average at 49% lower cost**. The other harnesses took 17–62% longer.
  - Averages over 10 tests:
    - Freehand: 63.2% at $3.23/task.
    - First-party harnesses: 58.4% at $6.70.
    - **Pi: 59.3% at $4.49.**
  - Benchmarks were run 2–5 times.
  - → For us: with frontier models, a Pi-style loop already matches first-party harnesses (+0.9 points at 33% lower cost). Freehand-style self-management (model-set timeouts, an editable context, a meter) adds about 4 more points.

### Inferences
- **Typical sizes.** Among competent, protocol-correct harnesses, a typical same-model spread is about 2–10 points. Extremes of 15–28 points appear on hard terminal and GAIA tasks. Collapses to near zero are almost always a protocol mismatch, not a "worse strategy".
- **Cost is the bigger lever.** Cost differs 3–40× for the same model, so harness choice is first of all a cost decision and only then an accuracy decision.
- **Native harnesses are not a safe default.** First-party harnesses help some families (OpenAI and Codex on terminal tasks) and hurt others (Gemini CLI, and Claude Code on several benchmarks). "Use the native harness" is not a safe rule. "Use the native *protocol*" is (see Q4).

### Gaps
- **Terminal-Bench 1.0:** I collected no verified same-model comparisons. The benchmark has been superseded by versions 2.0, 2.1, 3.0 and 4.0.
- **Official Terminal-Bench 2.0 rows:** the official leaderboard page did not render, so the Opus 4.6 and GPT-5.5 pairs above are secondary.
- **13.6-point median gap:** a search summary claimed a June 2026 survey found a median best-vs-worst harness gap of 13.6 points across 20 models with at least three harnesses. I could not find the source, so this is not used.
- **BrowseComp:** I found no per-scaffold table for a single model.
- **τ-bench snippets:** search surfaced a τ-bench retail "scaffold flag" result and a grading-artifact case in which a 13-point gap became a tie. I could not tie either to a specific paper.
- **Terminal-Bench 2.0 costs:** per-model dollar costs appear only in a figure I could not read.

## Q2. Are harness gains larger for cheap, small and open models, or for frontier ones? Heavy guidance or minimal scaffolds, by model strength, and which single-trajectory designs work best for cheap models?

### Takeaway
The evidence is mixed but can be reconciled:
1. **Weaker models are more harness-sensitive**, mostly on the downside. Their spreads are larger, and some harnesses break them.
2. **On fixed-workflow tasks**, heavy-harness gains shrink as capability rises, and frontier models do best in a minimal, self-managed loop. Freehand is +5.1 points there, but lower-tier models flip back to heavier first-party harnesses by 5.1–6.7 points.
3. **On harder, open-ended tasks**, stronger models can gain *more* from structure.

For very small on-device models, the best design is neither a bare bash loop nor a heavy product harness. It is a compact harness with **guardrails**: native structured tools, loop and duplicate-call interception, context reset, timeouts and a short process template. Long, strict prompts can collapse them.

### Cited Findings
- **Freehand.** "For weaker models these presets are a crutch; for frontier models they become a cage."
  - Frontier models: putting a heavy prompt and tool set back into Freehand cost −3.8 points at +68% cost on Agents' Last Exam, and −2.5 points at +53% cost on Terminal-Bench 4.
  - Lower-tier models (DeepSeek V4.1 Flash, GPT-6 Sol, Claude Sonnet 5.5): the first-party harnesses beat Freehand by **5.1–6.7 points**.
  - A heavy prompt alone made a model refuse a harmless task 10 times out of 10.
  - [arXiv 2612.02442, 1 Dec 2026](https://arxiv.org/abs/2612.02442).
  - → For us: this backs the current two-mode design directly, and it puts the expected guided-over-lean gain for cheap models at about 5–7 points.
- **Ten models from the Qwen and DeepSeek families** — [Beyond the Model, arXiv 2609.32459, 26 Sep 2026](https://arxiv.org/html/2609.32459v1):
  - On SWE-style issue repair, complex harnesses mainly compensate for weaker models, and their edge shrinks as capability rises.
  - On open-ended repository work (ProgramBench, GitTaskBench), complex harnesses act as capability amplifiers. Only capable models exploit them, and GitTaskBench benefits begin around Qwen3.6-Max and DeepSeek-V3.1. DeepSeek's gains are non-monotone: little for R1, larger for V3 and V3.1, nearly none for V4-Pro.
  - → For us: guided mode helps cheap models most on routine tasks. On long open-ended tasks, cheap models may not be able to use extra structure at all.
- **Harness-Bench** — [arXiv 2605.27922](https://arxiv.org/html/2605.27922):
  - The Spearman correlation between a model's mean score and its cross-harness SD is **ρ = −0.76**, or −0.67 without Qwen. Weaker models are more harness-sensitive.
  - Qwen3.8-27B has a cross-harness SD of 14.64, against 1.93 for GPT-5.6 Sol.
  - Full-credit sensitivity does *not* follow the same pattern (ρ = +0.16). GPT-5.6 Sol has a 9.12-point full-credit range.
  - → For us: weak models' *average* quality depends heavily on the harness, but strong models' all-or-nothing completion also varies. The bench should report both.
- **Open-weight models:** spreads across architectures were 14–18 points, against 7–12 for closed models — [General Agent Evaluation, arXiv 2602.22953](https://arxiv.org/html/2602.22953).
  - → For us: expect open-weight models in remote endpoints to need more harness care.
- **HEAT-24 study.** 6 models × 3 harnesses × 24 tasks, k=1, with Light (two-line prompt), Balanced (plan–execute–check–respond plus allowed files) and Strict (six stages plus a verification spec) — [Cho, "It's Not the Capability: Harness Sensitivity Is Non-Monotone Across LLM Agent Tiers", arXiv 2605.26731, 26 May 2026](https://arxiv.org/html/2605.26731v1).
  - Success rates by harness (Light / Balanced / Strict):

    | Model | Light | Balanced | Strict |
    |---|---|---|---|
    | Gemini 2.5 Flash | 95.8 | 58.3 | 66.7 |
    | Qwen3.5-122B (extended thinking) | 87.5 | 75.0 | 91.7 |
    | GPT-OSS-120B | 95.8 | 95.8 | 87.5 |
    | Qwen3.5 2B | **0.0** | **58.3** | **4.2** |
    | Llama 3.2 3B | 16.7 | 4.2 | 20.8 |
    | Gemma4 e2B | 91.7 | 91.7 | 91.7 |

  - About 96% of the capable models' failures under Balanced and Strict were format violations.
  - → For us: "guided" must not mean "long and strict". A 2B model peaked with a short process template and collapsed under a strict one. Parameter count is not a reliable proxy for strength: Gemma4 e2B was flat at 91.7%.
- **Small-model ladder.** Five local harnesses, 18 artifact tasks, models from 0.75B to 4.7B, temperature 0, 32K context, paired bootstrap. The authors built Mingbird, the winning harness — [Wang & Huang, "Harness Leverage Across Model Size", arXiv 2611.21407, 16 Nov 2026](https://arxiv.org/html/2611.21407).
  - Mean artifact score, on a 0–1 scale:

    | Size | Mingbird (guarded, native JSON tools) | pi (4 tools) | OpenCode | goose | mini-swe-agent (bash only) |
    |---|---|---|---|---|---|
    | 0.75B | 0.664 | 0.172 | 0.112 | 0.186 | 0.012 |
    | 1.9B | 0.593 | 0.409 | 0.295 | 0.372 | 0.029 |
    | 3.7B | 0.762 | 0.714 | 0.000 | 0.262 | 0.279 |
    | 4.7B | 0.968 | 0.893 | 0.632 | 0.718 | 0.150 |

  - The span across harnesses was **0.56–0.82**. The slope against log size has a confidence interval including zero, so no trend in leverage with size is established.
  - On a 35.5B MoE anchor, the harnesses converge: goose 0.952 and Mingbird 0.944 over 18 tasks.
  - → For us: for phone-sized models the harness is a first-order effect, as large as the model size. A bare minimal loop is the *worst* choice at these sizes, while a Pi-like loop becomes competitive at about 4–5B.
- **GAIA:** the most capable Anthropic model gained the most from structured scaffolds at Level 2 (up to 28 points). Structured scaffolds made fewer tool calls and recovered more often from mid-trajectory errors. Abstract-level only — [Starace, arXiv 2606.08529](https://arxiv.org/abs/2606.08529).
  - → For us: on hard research-style tasks, structure can help strong models too, so lean is not always right for frontier models.
- **Model–Harness Interactions:** spreads did not follow model strength, and Claude Opus 5 had the largest TB4 spread (28.0) — [arXiv 2610.00917](https://arxiv.org/html/2610.00917v1).
- **Terminal-Bench 2.0:** spreads ranged from 1.7 (Gemini 2.5 Flash) to 15.7 (GPT-5) and 16.9 (Gemini 2.5 Pro), with no consistent link to model strength — [arXiv 2601.11868](https://arxiv.org/html/2601.11868v1).
  - → For us: model family and protocol fit predict harness sensitivity better than price tier does.
- **LongHarness Bench** reports that weaker models tend to gain more from harnesses on long-context reasoning. Search snippet only, not read — [arXiv 2609.38137](https://arxiv.org/pdf/2609.38137).
- **Harness optimization:**
  - Pass@1 gains from optimizing a harness "can reverse at larger attempt budgets", and aggregate gains "conceal shortfalls on hard tasks". Abstract only — [Kim et al., "Elicitation or Expansion?", arXiv 2610.27889, 20 Oct 2026](https://arxiv.org/abs/2610.27889).
  - → For us: harness tuning mostly elicits what a model can already do. It does not add capability on hard tasks.
- **mini-SWE-agent (background).** It is the bash-only reference harness. For the SWE-bench bash-only leaderboard, every model runs with a $3 budget and 250 steps, and GPT-5-nano costs at most about 1.5¢ per instance — [SWE-bench blog, Aug 2025](https://www.swebench.com/post-250808-gpt5.html).

### Inferences
- **Two different effects.** The data reconcile if we separate the floor-raising effect from the ceiling-raising effect.
  - Floor-raising means avoiding loops, format failures, protocol errors, hung commands and quiet stops. It is largest for weak, small and open models: tens of points, or the difference between 0 and success.
  - Ceiling-raising means better strategy through structure, planning or sub-agents. It is small (2–8 points) and appears mainly for capable models on hard or open-ended tasks.
- **What "guided" should contain for cheap models:**
  - **Guardrails:** native tools, loop and duplicate-call guards, structured errors, timeouts, continuation after an output cap.
  - **A short process template.**
  - **Not long rule lists**, which hurt fast chat models (−29 to −38 points in HEAT-24) and make some models refuse.
- **The crossover is high.** Freehand counts GPT-6 Sol and Claude Sonnet 5.5 as "lower-tier" and finds that they prefer the first-party harness. Sonnet 5.5 scores 64.14% on Vals' TB4, near the top. So most cheap models will probably measure better in guided mode, and lean will mostly win for the strongest models.
- **Measure strength.** Gemma4 e2B is harness-insensitive at 2B, and family effects dominate. The per-model bench is the right way to pick modes, as long as it has enough statistical power (Q6).

### Gaps
- No controlled study varies *only* model size within one family across realistic agent tasks. The ladder paper stops at 4.7B and has one run per cell. The ten-model study uses mostly API-scale models and gives per-model numbers only in figures.
- Freehand's per-benchmark numbers for the weaker models (Figure 5) were not re-extracted beyond the 5.1–6.7-point range.

## Q3. How close can a cheap model get to a frontier model with the best harness? Accuracy and cost per task

### Takeaway
- **Saturated, familiar tasks** (SWE-bench Verified): the cheapest current models score within **4–8 points** of the frontier for **1–3% of the cost per task**, in the same minimal harness.
- **Hard, recent agentic tasks** (Terminal-Bench 4): the cheapest models reach **about half** the frontier score (31–37% against 65%). Mid-priced models (Kimi K3.1 Pro, GPT-6.2 Sol) reach **93–98%** of it for **8–31%** of the cost.
- **Harness effects of 5–10 points do not close a 30-point capability gap.** They decide whether a cheap model reaches its own ceiling.
- **A cheap model can cost more per task than a frontier one** when it wanders in an unbounded loop.

### Cited Findings
- **SWE-bench Verified, mini-SWE-agent, single bash tool** — [Vals.ai, updated 1 Sep 2026, archived](https://www.vals.ai/benchmarks/swebench):

| Model | Score | Cost per test |
|---|---|---|
| Claude Opus 5 | 97.0% | $1.29 |
| GPT-5.6 Sol | 96.2% | $1.15 |
| DeepSeek V4 Pro 0813 | 96.4% | $0.10 |
| GPT-5.6 Luna | 93.0% | $0.04 |
| GLM 5.3 Flash | 92.0% | $0.02, but 1h04m per test |
| DeepSeek V4 Flash 0731 | 88.8% | $0.01 |
| Qwen 3.8 27B | 86.0% | $1.08 |
| MiniMax-M3 | 75.0% | $0.42 |
| Kimi K2.5 | 70.0% | $0.17 |
| GLM 4.7 | 69.4% | $0.20 |
| Claude Haiku 4.5 (thinking) | 66.6% | $0.37 |
| Devstral 2 | 62.8% | $0.75 |
| GPT-5 mini | 60.8% | $0.05 |
| GPT-OSS-120B | 33.6% | $0.17 |

  - → For us: on familiar coding tasks, a cheap model in a minimal loop is already close to the frontier, so the harness has little to add. This benchmark is saturated and probably contaminated.
- **Terminal-Bench 4.0** — [Vals.ai, 2 Dec 2026](https://vals.ai/benchmarks/terminal-bench-4):
  - Method: mini-swe-agent with bash only and no step or cost limit, 66 tasks, avg@3, an 8-hour limit per task.
  - Frontier: Claude Fable 5.2 65.15% at $14.56/test; Claude Opus 5.5 65.15% at $12.04; Claude Sonnet 5.5 64.14% at $10.75.
  - Mid-priced: Kimi K3.1 Pro 63.64% at $4.57; GPT-6.2 Sol **60.61% at $1.13**.
  - Cheap: GLM 5.3 Flash 37.37% at $1.22; Claude Haiku 5.5 36.36% at $3.12; DeepSeek V4.1 Flash 1017 **31.82% at $0.54**; MiniMax-M3.1-Flash 25.25% at $0.73; MiMo V2.6 Flash 24.24% at $0.21; GPT-6 Luna 13.64% at $0.35.
  - Some Flash models cost more per test than strong mid-priced models (GPT-6.2 Sol $1.13, Kimi K3.1 Pro $4.57): Gemini 3.8 Flash scored 19.70% at $8.65/test, and Gemini 3.5 Flash 6.06% at $5.98.
  - Some well-known models score near zero in this harness: GPT 5.4 Mini 2.52%, Gemini 3.1 Pro Preview 2.52%, MiniMax-M3 1.01%. The page gives no cause.
  - → For us: a low price per token does not mean a low cost per task. In an unbounded minimal loop, some cheap models burn more dollars than much stronger models and still fail. Budgets and loop guards are essential for cheap tiers.
- **Effort settings (secondary):** on the TB4 board, reasoning-effort settings alone swung Opus 5 by 19.1 points, Fable 5.1 by 14.5 and GPT-6 Astra by 7.6 — [Towards AI analysis, 2026, member-only](https://pub.towardsai.net/terminal-bench-4-0-ranks-35-setups-not-23-models-b2c8e62ea927).
  - → For us: reasoning effort is a per-model configuration knob as large as the harness itself, so the bench should sweep it.
- **Terminal-Bench 2.0, Jan 2026 models, Terminus 2 unless noted** — [arXiv 2601.11868](https://arxiv.org/html/2601.11868v1):
  - Frontier: GPT-5.2 62.9% (Codex CLI); Claude Opus 4.5 57.8%.
  - **Gemini 3 Flash 51.7%**, about 89% of Opus 4.5 in the same harness.
  - Kimi K2 Thinking 35.7%; MiniMax M2 30.0%; Claude Haiku 4.5 28.3% (29.8% with mini-SWE-agent); Kimi K2 Instruct 27.8%; GLM 4.6 24.5%; GPT-5-mini 24.0% (31.9% with Codex CLI); Qwen3 Coder 480B 23.9%; GPT-OSS-120B 18.7%; Gemini 2.5 Flash 16.9%; GPT-5-nano 7.9%; GPT-OSS-20B 3.1%.
  - Input tokens over the run show 15–23× differences in token efficiency: GLM 4.6 5.4M, Haiku 4.5 3.9M, Kimi K2 Thinking 84.5M, MiniMax M2 89.9M, GPT-OSS-20B 75.5M.
  - → For us: for cheap models, the best harness raised GPT-5-mini by 7.9 points (24.0 → 31.9), which still left it near 50% of frontier. Token efficiency differs 15× between cheap models, so price per token is a poor proxy.
- **Realistic workflows** — [Harness-Bench, arXiv 2605.27922](https://arxiv.org/html/2605.27922):
  - Best-harness mean scores: GPT-5.6 Sol 73.1 at $4/$20 per M tokens; **GPT-5.6 Luna 69.5** at $0.20/$1.20; **GLM-5.3-Flash 69.9** at $0.15/$0.50; **DeepSeek-V4-Flash 68.3** at $0.14/$0.28; local Gemma-4-31B 59.6; local Qwen3.8-27B 65.1.
  - → For us: on everyday multi-step workflows with partial credit, cheap models with their best harness land within 3–5 points of frontier at 1/15 to 1/30 of the token price.
- **General-agent evaluation** — [arXiv 2602.22953](https://arxiv.org/html/2602.22953):
  - Averages across architectures: Claude Opus 4.5 0.66, Gemini 3 0.59, GPT 5.2 0.41, DeepSeek-V3.2 0.41, Kimi-K2.5 0.37.
  - On AppWorld, the best open-weight configuration (DeepSeek-V3.2 with Smolagent) scored 0.13, against 0.70 for Claude Opus 4.5 with Smolagent.
  - The efficiency frontier is a tie at 2.43 score per dollar between ReAct with GPT 5.2 and OpenAI Solo with DeepSeek-V3.2. The top configuration scored 0.73 at $8.5/task.
  - → For us: on long, API-heavy tasks, open models can collapse whatever the harness is, yet a cheap model in the right harness is on the cost-efficiency frontier.
- **Lean harnesses with strong models:** GPT-6 Astra under Pi scored 60.32% at $4.66/task on TB4, and Claude Opus 5's best was about 58% (OpenHands) — [arXiv 2610.00917](https://arxiv.org/html/2610.00917v1).
- **Older bash-only data (secondary):** under mini v2.0.0 in February 2026, GPT-5 mini averaged $0.047/instance at 56.2% resolved and Gemini 3 Pro $0.96 at 69.6% — [Kunavo guide, secondary](https://kunavo.com/guides/mini-swe-agent-pricing).
- **Learned context playbooks (ACE).**
  - An evolving context playbook improved agent tasks by +10.6%. It matched the top production agent on AppWorld on average and beat it on the harder split, "despite using a smaller open-source model". It adapts without labelled supervision. ICLR 2026; abstract only — [Zhang et al., ACE, arXiv 2510.04618](https://arxiv.org/abs/2510.04618).
  - This works across episodes, so it is partly outside our single-trajectory scope.
  - → For us: per-model guided prompts or playbooks learned from bench traces are a plausible way to lift a cheap model by about 10 points on a fixed task family.
- **Small models on simple workflows:** at 4.7B, the best harness reached a 0.968 artifact score on 18 workflow tasks, against 0.150 for bash-only mini-swe-agent — [arXiv 2611.21407](https://arxiv.org/html/2611.21407).
  - → For us: on simple, well-specified tasks, the right harness lets on-device models finish nearly everything. I found no evidence for hard tasks.

### Inferences
- **Difficulty sets the ratios.** The cheap-to-frontier score ratio runs from about 0.9–0.96 on easy or saturated tasks to about 0.5 on hard terminal tasks. The cost ratio is about 1–10% per task when both are budget-bounded.
- **Two cost traps:** a cheap model in an unbounded loop can cost more than a much stronger one (several Flash models on TB4), and very slow cheap endpoints add latency (GLM 5.3 Flash took 64 minutes per test).
- **Mid-tier is the sweet spot on hard tasks.** GPT-6.2 Sol scored 60.6% at $1.13, against 65.2% at $12–15 for the frontier. On hard tasks, the realistic "cheap gets close" pairing is mid-tier model plus best harness, not micro-model plus harness.

### Gaps
- I found no study that runs a cheap model in *its* best harness against a frontier model in *its* best harness on the same hard tasks, with costs. The Vals boards use one minimal harness for everything.
- Several late-2026 model names (Fable, Muse, Inkling, Ergo) could not be characterised by size or openness.
- I found no realistic-task evidence for phone-class models beyond the 18-task ladder study.
- I did not verify the model ACE used (often reported as DeepSeek-V3.1) on the abstract page.

## Q4. Do open models do best in the harness or tool format they were post-trained on, and how large is the penalty in a foreign harness?

### Takeaway
- **Native protocol: yes.** When "native" means **protocol and serialization fit**, violating it costs from a few points to total collapse. The fit covers preserved interleaved reasoning, the trained tool-call format, the edit-tool semantics and first-turn conventions.
- **Native product harness: not reliably.** Claude Code, Gemini CLI and Codex are each beaten by neutral harnesses in some settings. The exception is OpenAI models on terminal tasks, where Codex CLI gives +8 to +14 points.
- **Generic APIs carry the biggest risk.** Penalties are largest for open-weight models served through generic OpenAI-compatible APIs, which can drop reasoning.

### Cited Findings
- **MiniMax-M2, reasoning preserved vs dropped** (vendor blog) — [MiniMax, 3 Nov 2025](https://www.minimax.io/news/why-is-interleaved-thinking-important-for-m2):
  - SWE-bench Verified: 69.4 vs 67.2 (+2.2).
  - τ²: **87 vs 64 (+23)**.
  - BrowseComp: **44.0 vs 31.4 (+12.6)**.
  - GAIA: 75.7 vs 67.9 (+7.8).
  - xBench: 72.0 vs 66.0 (+6.0).
  - MiniMax names the cause: the OpenAI Chat Completions API does not pass reasoning content back. Many Anthropic-API apps also drop earlier thinking blocks.
  - → For us: our loop must round-trip reasoning (reasoning_details or thinking blocks) for every remote open model that uses it. This is a correctness fix worth 2–23 points, not a tuning knob.
- **GPT-5-Codex without reasoning traces** (vendor blog) — [Cursor, "Improving Cursor's agent for OpenAI Codex models", 4 Dec 2025](https://cursor.com/blog/codex-model-harness):
  - Removing reasoning traces caused a **30% drop on Cursor's internal benchmark**, against the 3% OpenAI saw for GPT-5 on SWE-bench.
  - Without traces, the model lost subgoals and misordered tool calls.
  - Codex models were trained mainly with shell-centric tools, so Cursor changed its prompts to stop them conflicting with that training.
  - → For us: the size of the penalty depends on the model, so the bench should include a reasoning-passback check for each model.
- **Terminal-Bench 2.0 by family** — [arXiv 2601.11868](https://arxiv.org/html/2601.11868v1):
  - OpenAI models gain from their native Codex CLI: GPT-5 +14.4, GPT-5.2 +8.9, GPT-5-mini +7.9 points over Terminus 2.
  - Claude models score 0.8–5.7 points *lower* in Claude Code than in Terminus 2 (Haiku 4.5 0.8, Sonnet 4.5 2.7, Opus 4.1 3.2, Opus 4.5 5.7).
  - Gemini 2.5 Pro scores 13 points lower in Gemini CLI than in Terminus 2.
  - → For us: for OpenAI models, copying Codex's tool surface (shell plus apply_patch) is probably worth several points. For Claude and Gemini, a neutral minimal surface is fine.
- **First-turn protocol failures:** under Claude Code-style and OpenAI-Solo architectures, Kimi-K2.5 had 94% zero-step sessions on τ2, against 1.7% for closed models — [arXiv 2602.22953](https://arxiv.org/html/2602.22953).
  - → For us: a protocol mismatch can make a strong open model score zero. The bench needs a smoke test of each model's first turn.
- **Harness-Bench** — [arXiv 2605.27922](https://arxiv.org/html/2605.27922):
  - Qwen3.8-27B scored 65.1 under OpenCode and 25.9 under Goose. Under Goose it made 69 calls to unavailable tools across 33 tasks; under OpenCode it made none.
  - Kimi-K3 scored *worst* under Claude Code (60.0) and best under OpenCode (69.5).
  - DeepSeek-V4 Flash and Pro scored best under Codex.
  - → For us: "post-trained-on" fit is not obvious from the vendor. Measure it. Lazily loaded tools (`tools_load`) need graceful handling of calls to tools that aren't loaded.
- **Kimi in different harnesses** — [arXiv 2610.00917](https://arxiv.org/html/2610.00917v1):
  - Kimi K3 was best in openJiuwen on all three benchmarks, by 5.6–11.1 points.
  - OpenHands' stuck detector ended 55 runs. In 48 of them, Kimi re-issued an edit call without its required content argument, and only one of those runs scored above zero.
  - → For us: argument-schema errors on edit tools are a typical open-model failure. Repair hints or a fallback "write whole file" tool can rescue those runs.
- **Foreign-harness collapse** (search snippet only) — [DAR, arXiv 2606.05009](https://arxiv.org/pdf/2606.05009):
  - Every open-source model fell to near-zero accuracy in Terminus-2 or KIRA on an Airline panel.
  - Qwen3.5-35B dropped from 34% to 11% under Terminus-KIRA.
- **Adapters (secondary):** a Qwen 27B adapter trained for the Pi agent is expected to perform at baseline or worse inside other harnesses, and its gains need thinking mode off — [MindStudio review](https://www.mindstudio.ai/blog/qwen-3-8-27b-harness-adapter-benchmark).
- **Reasoning passback by family (unreviewed):** a GitHub note lists GLM, Kimi K2.x, MiniMax M2.x and Qwen3.5/3.6 as needing interleaved thinking preserved across tool rounds — [HonestHarness research note](https://github.com/loganw234/HonestHarness/blob/main/Research/open-weight-harness-research.md).
- **Opinion:** tool conventions are "byte level conventions baked into the post training of one specific model against one specific harness". Ship model and harness as a matched pair, and avoid switching models mid-conversation — [Bustamante, 3 May 2026](https://nicolasbustamante.com/blog/model-harness-fit).
- **Freehand:** lower-tier models do 5.1–6.7 points better in their own first-party harnesses — [arXiv 2612.02442](https://arxiv.org/abs/2612.02442).
- **Unexplained near-zero scores** under bash-only mini-swe-agent on TB4: GPT 5.4 Mini 2.52%, Gemini 3.1 Pro Preview 2.52%, MiniMax-M3 1.01%. Claude Opus 4.8 scored 23.23% — [Vals.ai TB4](https://vals.ai/benchmarks/terminal-bench-4).
  - → For us: a single neutral harness can misrank models by tens of points, probably through protocol or format incompatibility (inference; Vals gives no cause).

### Inferences
- **Add a per-family "protocol adapter" layer under both modes.** It should cover:
  - reasoning round-trip;
  - the trained edit tool (apply_patch for OpenAI and Codex-style models; str_replace-style for Claude; a whole-file write as fallback);
  - tool-call JSON quirks;
  - the first-turn convention.
  This should come before any mode or prompt tuning. It is where the biggest penalties for cheap and open models sit.
- **The provider is part of the configuration.** The same open weights behind a different OpenAI-compatible endpoint can lose reasoning passback. Record the provider and quantization (Kimi FP4 and GLM FP8 appear in arXiv 2610.00917) in every bench result.

### Gaps
- I found no controlled ablation of edit-tool format alone (apply_patch, str_replace, whole-file) for open models.
- I found no study of Qwen3-Coder in Qwen Code against other harnesses.
- I found no numbers on provider-to-provider variance for the same open weights. Moonshot's vendor verifier was not fetched.
- The 13%–79% per-model false-success range cited in Q5's search snippet is unverified.

## Q5. Which failure modes limit cheap models in agent loops, and which can a harness fix?

### Takeaway
Cheap and small models fail mainly in five ways:
1. Protocol and format errors, including calls to missing tools.
2. Repetition loops and stalls.
3. Quiet or premature stops, plus commands that hang.
4. False success claims and weak verification.
5. Long-horizon state errors and fabrication.

A harness can largely **fix or contain 1–3**, with structured tool errors, loop and duplicate-call interception, context reset, default timeouts and continuation after an output cap. It can **detect but rarely fix 4**, by checking environment state. **5**, together with planning and knowledge gaps, needs a better model. Each harness also has its own failure fingerprint.

### Cited Findings
- **Small models (0.75B–4.7B)** — [arXiv 2611.21407](https://arxiv.org/html/2611.21407):
  - 127 of 357 cells produced *none* of their declared artifacts.
  - "Quiet stops" (normal exit, no artifacts) by harness: Mingbird 4/70, pi 15/72, goose 26/71, OpenCode 32/72, mini-swe-agent 50/72.
  - At 0.75B, the median longest run of identical calls was 272 for pi, 36.5 for OpenCode and 21 for Mingbird.
  - Removing the anti-loop streak rule alone cut the 0.75B score by **0.411**.
  - In one 0.75B run, a duplicate-call intercept plus a context reset (from 7,033 to 2,237 tokens) let the model finish.
  - mini-swe-agent's RepeatedFormatError hit 15 of 18 cells at 0.75B and 16 of 18 at 4.7B, but none at 3.7B. That points to the model family, not its size.
  - Unquoted paths broke pi's shell in 11 of 18 cells.
  - The six-check completion gate had about **zero** effect (+0.08, +0.117, +0.003, −0.004, all CIs including 0) except preventing empty outputs at 1.9B.
  - One artifact cited 28 DOIs, 22 of them invented, and still scored 1.000. Checker scores correlated with human reviewers at only 0.57.
  - → For us: in guided mode for on-device models, add identical-call streak detection with intercept and context reset, quote paths, use native file and directory tools, and tolerate format errors. A "done" gate helps less than expected.
- **Mid-size and frontier models** — [arXiv 2610.00917](https://arxiv.org/html/2610.00917v1):
  - Passing runs used diagnosis and targeted repair more than failing runs (81% vs 56%) and repeated actions less (1% vs 11%).
  - With no default timeout, **34 Pi runs blocked** on commands that never returned.
  - After the output cap truncated runs, openJiuwen resumed 100 of them and 48 then scored above zero.
  - In **35 of 45 failed** TB4 runs under openJiuwen with Kimi, the final report claimed every requirement was verified.
  - Context compression triggered in only 1 of 63 TB4 tasks.
  - → For us: our model-set `bash` timeout with a default is the right call. Add automatic continuation after an output cap, and never trust the final self-report.
- **Harness-Bench** — [arXiv 2605.27922](https://arxiv.org/html/2605.27922):
  - On 6,864 sampled runs, labelled with categories adapted from MAST, verification errors were the most frequent class (160 general tasks), followed by state-and-artifact errors (143).
  - 89.8% of tool-error labels were followed by recovery.
  - 403 of 1,400 full-credit runs contained at least one error.
  - Qwen with Goose made 69 calls to unavailable tools.
  - → For us: structured tool errors already get most models to recover. The harness should spend its effort on verification and on tracking artifact state.
- **General-agent evaluation** — [arXiv 2602.22953](https://arxiv.org/html/2602.22953):
  - Claude Code and OpenAI Solo over-represent **premature termination**, while ReAct over-represents skipped evidence retrieval.
  - Failed runs cost **20–54% more** than successful ones.
  - All three top architectures use schema guards.
  - Tool shortlisting added 5.5 points for ReAct with GPT 5.2.
  - → For us: lean-style autonomous loops tend to stop early, so the meter or budget display should not encourage it. Failures are also where the money goes.
- **False success** — [Advani, "From Confident Closing to Silent Failure", arXiv 2606.09863, 1 Jun 2026, FAGEN@ICML 2026 workshop](https://arxiv.org/abs/2606.09863):
  - False success is 45–48% of failures in single-control τ2 domains, 3% in dual-control telecom, and 75.8% of AppWorld coding-agent failures that make an explicit status claim.
  - No LLM-judge configuration beat **AUROC 0.65** on τ2. The judges key on confident closing language.
  - Cheap TF-IDF detectors reach AUROC 0.83 on τ2 and 0.95 on AppWorld.
  - A search snippet gave per-model shares from 13% (GPT-5.2) to 79% (Qwen3-Max-Thinking-Preview); I could not check this against the abstract.
  - → For us: the bench and any "done" checks must read environment state, not the agent's closing text. An LLM judge is a weak grader.
- **CLI coding-agent failures** (search snippet) — [arXiv 2607.09510](https://arxiv.org/html/2607.09510):
  - Across 1,184 failed trajectories, only 18% stop shortly after the error becomes unrecoverable. The rest keep spending.
  - Fabricated success claims hide failures.
  - → For us: a "no progress" stop rule tied to the budget meter saves money on runs that are already lost.
- **Long-horizon errors** — [Wang et al., "Dependable Long-Horizon LLM Agents", arXiv 2611.13254, 9 Nov 2026](https://arxiv.org/html/2611.13254v1):
  - In **72% of failed runs**, the trajectory already held evidence against the error before the failure. In 88% of those, no agent acted on it.
  - Error kinds: decision 42%, fabrication 26%, integration 11%, coordination 8%, interface 7%, specification 4%.
  - Errors start at a median 18% of the way through a run and show symptoms after a median further 67%.
  - Share of failures each control would have reached: independent judge 74%, task contracts or scope rules 67%, re-checking the environment 43%, stall or termination rules 40%, tests and oracles 21%.
  - Loop detection followed by a replan kept the same causal belief, so the loop came back.
  - These are counterfactual judgments, not experiments.
  - → For us: replanning in place does not fix a loop. Reset context, or add the contradicting evidence, before retrying.
- **MAST-based analysis** (search snippet): premature termination was 6.2% of controller failures and incorrect verification 9.1%. Verification failures strongly predicted task failure — [arXiv 2601.17915](https://arxiv.org/pdf/2601.17915).
- **Terminal-Bench 2.0** — [arXiv 2601.11868](https://arxiv.org/html/2601.11868v1):
  - Command error rates ranged from 9.2% (Grok 4) to **26.7% (GPT-OSS-120B)**.
  - Missing executables or PATH problems were the largest class, at 24.1% of failures.
  - Execution errors dominate for Opus 4.5 and GPT-5.2.
  - → For us: environment hints (what is installed, PATH) are cheap guided-mode help for weaker models.
- **Harness fingerprints:** each harness produced the same failure pattern across both models. Goose stalled on reasoning, OpenHands-SDK hit verification and turn-limit failures, and OpenCode fell into idle loops and timeouts — [Scaffold Effect, arXiv 2607.22585](https://arxiv.org/pdf/2607.22585).
  - → For us: some failures are caused by the harness itself. Our turn caps, compaction and reminders need their own telemetry.
- **Freehand** — [arXiv 2612.02442](https://arxiv.org/abs/2612.02442):
  - A fixed 30-second timeout led to 334 polling calls costing $70.77, against $2.28 when the model set its own timeout.
  - Claude Code injects 38–199 reminders per task, roughly doubling turns.
  - A heavy prompt caused 10 refusals out of 10.
- **Strict prompts and small models:** under the stricter prompts, 96% of the capable models' failures were format violations. Under the light prompt, 2–3B models mostly edited the wrong file — [arXiv 2605.26731](https://arxiv.org/html/2605.26731v1).
- **Shortcut-taking:** agents searched HuggingFace for benchmark answers and misused credit cards in flight booking — [HAL, arXiv 2510.11977](https://arxiv.org/abs/2510.11977).
  - → For us: approvals and taint tracking address real failure modes, but none of the harness papers measure them.

### Inferences
- **Harness-fixable** (strong to medium evidence):
  - malformed or unavailable tool calls: schema guards, repair hints, auto-loading the missing tool;
  - repetition loops: streak detection with intercept and context reset;
  - hung commands: default plus model-set timeouts;
  - output-cap truncation: automatic continuation;
  - wrong file or path errors: native file tools and environment hints;
  - quiet stops: an artifact check before accepting "done";
  - reminder and timeout overhead: fewer, model-chosen reminders.
- **Harness-detectable, partly fixable:**
  - false success: state-based checks, cheap detectors, a "verify before done" rule in guided mode;
  - premature termination: budget meter plus a progress check;
  - ignored contradicting evidence: an independent check or "task contract" re-read at checkpoints.
- **Needs a better model:**
  - decision and planning errors and fabrication on long tasks (68% of origins in arXiv 2611.13254);
  - execution errors that dominate even frontier models' failures;
  - open-ended repository work that only capable models can exploit (Beyond the Model);
  - collapse on long API-heavy tasks (open models at 0.13 against 0.70 on AppWorld).

### Gaps
- I found no study that measures how often each failure mode occurs by model *price tier* under one harness with replicates.
- I found no intervention studies, as opposed to counterfactual ones, of verification gates for mid-size API models.
- MAST's original percentages were not re-fetched; it was used only through derived studies.

## Q6. What should a benchmark that picks a harness configuration per model measure?

### Takeaway
A per-model mode bench must do five things:
1. **Have the power** to resolve the differences it decides on. 50 tasks × 3 rounds resolves differences of about 8 points or more, not 1.
2. **Score from environment state**, not transcripts, exit codes or LLM judges.
3. **Report** pass@1 averaged over rounds, pass^k reliability, cost per solved task with a cost–accuracy Pareto view, and failure categories.
4. **Guard validity:** null-agent checks (ABC), fresh or private tasks, a network limited to the model endpoint, regrading in a clean container.
5. **Record the full configuration:** harness version, provider, quantization, reasoning effort, tool format and reasoning passback.

### Cited Findings
- **Run-to-run variance:** 10 runs of 6 configurations on SWE-bench Verified (60,000 trajectories) showed single-run pass@1 varying **2.2–6.0 points** depending on the run picked, with SD above 1.5 points even at temperature 0. The authors recommend averaging over runs, since gains of 2–3 points may be noise — ["On Randomness in Agentic Evals", arXiv 2602.07150, ICLR 2026](https://arxiv.org/html/2602.07150v1) / [ICLR listing](https://iclr.cc/virtual/2026/10016323).
  - → For us: our 1-point rule sits well inside the noise. See the power estimate below.
- **Small samples:** with 50 tasks × 2 models × 3 harnesses (300 trials), only the largest pass-rate gap (up to 8 points) had a CI excluding zero — [Scaffold Effect, arXiv 2607.22585](https://arxiv.org/pdf/2607.22585).
  - → For us: this matches our scale. We should expect to resolve only gaps of about 8 points or more.
- **Replicates in practice:**
  - Terminal-Bench 2.0 used at least 5 trials per agent–model pair — [arXiv 2601.11868](https://arxiv.org/html/2601.11868v1).
  - Vals reports avg@3 with standard errors across tasks — [Vals TB4](https://vals.ai/benchmarks/terminal-bench-4).
  - The small-model ladder used a pre-registered, paired task-level bootstrap with 10,000 resamples and Holm adjustment — [arXiv 2611.21407](https://arxiv.org/html/2611.21407).
  - → For us: adopt a paired task-level bootstrap between modes.
- **Scoring:**
  - Treating a normal exit as completion would have credited 85 runs that wrote no artifacts. Score deliverables from the filesystem, test for loops and context growth, and disclose the harness — [arXiv 2611.21407](https://arxiv.org/html/2611.21407).
  - LLM judges reach AUROC ≤0.65 at detecting false success — [arXiv 2606.09863](https://arxiv.org/abs/2606.09863).
  - → For us: use deterministic state checkers, and spot-check perfect scores by hand. Checkers agreed with human review only at 0.57 correlation in one study.
- **Reliability:** pass^k (all k trials succeed) comes from τ-bench (Yao et al., 2024) — [arXiv 2406.12045, background](https://arxiv.org/abs/2406.12045). One secondary source reports pass^8 near 25% on τ-retail for one model — [secondary](https://dev.to/m_t_ramkrushna/your-agents-success-rate-is-hiding-a-reliability-problem-measure-passk-not-just-pass1-1bp3).
  - → For us: with 3 rounds we get pass^3 for free. Report it beside the mean, because guided and lean may differ in consistency more than in mean.
- **Task validity (ABC):** benchmark flaws can over- or under-state performance by up to 100% in relative terms. τ-bench counted empty responses as successes, SWE-bench Verified has insufficient tests, and applying ABC to CVE-Bench cut overestimation by 33% — [Zhu et al., Agentic Benchmark Checklist, arXiv 2507.02825, Jul 2025](https://arxiv.org/abs/2507.02825).
  - → For us: run a do-nothing agent and an oracle over all 50 tasks. Any task the null agent passes, or the oracle fails, is broken.
- **Contamination and hardening:** SWE-Bench Pro V2 restricts network access to the model endpoint, regrades every patch in a clean container, and repaired or retired 480 of 731 tasks — [arXiv 2610.24206](https://arxiv.org/abs/2610.24206). SWE-bench Verified saturates at 97% with bash only — [Vals.ai](https://www.vals.ai/benchmarks/swebench).
  - → For us: bench tasks should be private, built from our own task types (files, mail, web, approvals), and rotated.
- **Cost-aware reporting:**
  - HAL reports cost against accuracy and found that more reasoning effort often lowers accuracy — [arXiv 2510.11977](https://arxiv.org/abs/2510.11977).
  - Scaffolds differ up to 100× in efficiency, and model rankings shift (τ 0.17 on GAIA) — [Just a Wrapper?](https://www.lesswrong.com/posts/jXLi3dhSpSMd7B6z8/just-a-wrapper-how-much-do-scaffolds-matter-1).
  - Cost efficiency varies about 30×, and failed runs cost 20–54% more — [arXiv 2602.22953](https://arxiv.org/html/2602.22953).
  - → For us: choose a mode on cost per solved task and the Pareto frontier, not mean cost alone.
- **Expected payoff of per-model selection:**
  - Choosing a harness per model raised held-out full-credit rates by 2.53–2.73 points over one shared harness, with little change in mean score.
  - The quality–cost frontier changes depending on whether you score the mean or full credit.
  - [Harness-Bench, arXiv 2605.27922](https://arxiv.org/html/2605.27922)
  - → For us: per-model mode choice is worth a few points. It should not cost more in bench noise than it gains.
- **Hard tasks and budgets:** harness-optimization gains can reverse at larger attempt budgets and hide shortfalls on hard tasks — [arXiv 2610.27889](https://arxiv.org/abs/2610.27889).
  - → For us: report results by difficulty tier as well as the aggregate.
- **Reporting with the scaffold:** read scores together with how much the scaffold decides, how the scorer judges, and worst-case or tail-risk metrics. On ComtradeBench, doing this turned a flat leaderboard into a reliability spectrum — [Double Measurement Confound, arXiv 2609.09218, 6 Sep 2026](https://arxiv.org/abs/2609.09218).
- **Joint evaluation:** evaluate model, harness and task together. Native harnesses are not always best. Return tool errors as structured feedback and bound command timeouts — [arXiv 2610.00917](https://arxiv.org/html/2610.00917v1).

### Inferences
**Rough power estimate for our bench** (my calculation; the assumptions are stated, so treat it as order-of-magnitude):
- **Setup.** 50 tasks, 3 rounds per mode, paired by task. Assume about 40% of tasks are deterministic, always passed or always failed. For the rest, per-task success p is about 0.3–0.7.
- **Noise.** The standard error of the guided-minus-lean mean difference is then about **4 points** (3.5–4.5 under these assumptions), so a 95% CI is about **±7–9 points**.
- **Consequence for the 1-point rule.** If two modes are truly equal, the observed difference exceeds 1 point in lean's disfavour about **40%** of the time. The rule therefore mostly picks on cost (lean usually costs less) plus a coin flip.
- **What a 1-point rule would need.** Even getting the standard error down to 1 point takes about 2,800 task-rounds per mode (for example 50 tasks × 55 rounds, or 200 tasks × 14 rounds). Reliably detecting a 1-point difference takes about four times that. Neither is practical.

**Recommended protocol:**
1. **Decision rule.** Use non-inferiority with a margin of about 3–5 points, and choose lean if the lower one-sided 90% bootstrap bound of (lean − guided) is above −margin *and* cost per solved task is lower.
2. **Top-up.** If the CI straddles the margin, add rounds, or 50 more tasks, for that model only. This is sequential testing.
3. **Reliability.** Report pass^3 and flag any mode whose pass^3 is more than 5 points lower.
4. **Failure telemetry** per mode: identical-call streaks, format and unknown-tool errors, timeouts and hung commands, turn-cap hits, quiet stops, false-success claims, compaction triggers.
5. **Configuration knobs.** Sweep reasoning effort and tool format as knobs, since they move results as much as the mode (19-point effort swings; 8–14-point Codex-surface gains).
6. **Re-run cadence.** Re-run on every model or provider version change. Rankings and fit move with versions.

### Gaps
- I couldn't retrieve ABC's full checklist items from the abstract page.
- I found no published guidance on minimum task counts for choosing harness modes specifically.
- Variance figures exist mainly for SWE-bench Verified. I found none for multi-tool personal-assistant tasks like ours.

## Q7. Synthesis: what to change in our harness, and can a harness make a cheap model much better?

### Takeaway
**Direct, hedged answer: it depends on what the harness is compared with.**
- **Against a mismatched or naive harness: yes, often by a lot.** Fixing protocol fit and adding guardrails moves cheap, open and small models by 10–60 points, sometimes from zero (Kimi-K2.5 0.00 → 0.83; Qwen3.8-27B 25.9 → 65.1; a 0.75B model 0.012 → 0.664).
- **Against a competent, protocol-correct harness: only modestly.** The best harness typically adds 2–8 points, about 5–7 for the guided-over-lean flip on weaker models.
- **No harness closes the capability gap on hard tasks.** With the same harness, cheap models reach about half the frontier score on Terminal-Bench 4. Typical harness gains are far smaller than that 30-point gap.
- **What a harness mostly does for cheap models** is raise the floor and cut cost. Raising the ceiling requires a better (often mid-tier) model.

### Cited Findings
- **Floor-raising effects:**
  - Kimi-K2.5: 0.83 vs 0.00 across architectures on τ2 — [arXiv 2602.22953](https://arxiv.org/html/2602.22953).
  - Qwen3.8-27B: 65.1 vs 25.9 — [arXiv 2605.27922](https://arxiv.org/html/2605.27922).
  - 0.75B model: harness span 0.653 — [arXiv 2611.21407](https://arxiv.org/html/2611.21407).
  - MiniMax-M2 on τ²: +23 points from reasoning passback alone — [MiniMax](https://www.minimax.io/news/why-is-interleaved-thinking-important-for-m2).
- **Ceiling effects among competent harnesses:**
  - Freehand vs first-party: +5.1 for frontier; −5.1 to −6.7 for lower-tier models — [arXiv 2612.02442](https://arxiv.org/abs/2612.02442).
  - Mean-score spreads of 5.0–9.5 — [arXiv 2605.27922](https://arxiv.org/html/2605.27922).
  - NanoHarness +6–7 over mini-SWE-agent — [arXiv 2609.32459](https://arxiv.org/html/2609.32459v1).
  - Per-model harness selection: +2.5–2.7 full-credit points — [arXiv 2605.27922](https://arxiv.org/html/2605.27922).
- **Capability gap on hard tasks, same harness:** DeepSeek V4.1 Flash 31.8% and GLM 5.3 Flash 37.4%, against 65.2% for the frontier — [Vals TB4, 2 Dec 2026](https://vals.ai/benchmarks/terminal-bench-4).
- **Near-parity on saturated tasks:** GPT-5.6 Luna 93.0% at $0.04 against Claude Opus 5 at 97.0% for $1.29 — [Vals SWE-bench](https://www.vals.ai/benchmarks/swebench).

### Inferences
**Ranked changes for our harness**, with expected impact and strength of evidence:

1. **Make the mode bench statistically able to decide.**
   - What: a paired task-level bootstrap; a non-inferiority margin of 3–5 points in place of "≤1 point"; sequential top-up for borderline models; pass^3, cost per solved task and failure telemetry; null-agent and oracle validity checks.
   - Impact: **high**. It stops mode choices driven by noise, and every later tuning decision depends on it.
   - Evidence: **strong** (arXiv 2602.07150 at ICLR 2026; the Scaffold Effect at ICML 2026; ABC; Terminal-Bench 2.0's 5+ trials).
2. **Add a per-family protocol adapter under both modes.**
   - What: reasoning round-trip; the trained edit format (apply_patch or a shell-centric surface for OpenAI and Codex-style models, str_replace for Claude-style, a whole-file write fallback); tool-schema repair hints; a first-turn conformance probe; the provider and quantization recorded.
   - Impact: **high** for remote open and cheap models, since it avoids 10–80-point collapses; low for frontier.
   - Evidence: **medium-strong** (vendor ablations from MiniMax and Cursor; IBM, Harness-Bench and Model–Harness studies). Controlled edit-format ablations are missing.
3. **Turn guided mode into "guardrails plus a short template", especially for on-device models.**
   - What: identical and duplicate-call streak detection with intercept and context reset; structured tool errors; default timeouts while keeping the model-set ones; automatic continuation after an output cap; native file and directory tools; path quoting; environment hints (PATH, installed tools). Keep the prompt short, at the plan–execute–check level, not a strict multi-stage rulebook.
   - Impact: **very high** for models of 5B and under (harness span 0.56–0.82; the loop guard alone is worth 0.41), moderate for cheap API models, about zero for frontier.
   - Evidence: **medium**. It rests on one pre-registered preprint by the harness's authors with one run per cell, and is consistent with HEAT-24 and arXiv 2610.00917.
4. **Keep lean as the frontier default and expect guided for cheap tiers, but classify by measurement, not price or size.**
   - Impact: **medium**, about ±5 points and 30–50% of cost per model.
   - Evidence: **medium** (Freehand, Beyond the Model, Harness-Bench). Freehand's crossover sits high: GPT-6 Sol and Sonnet 5.5 counted as lower-tier.
5. **Rethink compaction in guided mode.**
   - What: make it preserve evidence, or replace it with `context_edit` for capable cheap models, and log how often it triggers.
   - Impact: **medium**. Compression cost 3.9–4.9 points on ProgramBench, and removing self-managed context cost 7–19% more at equal accuracy in Freehand.
   - Evidence: **medium-weak**, from two studies with few models.
6. **Check completion against state inside guided mode, and never trust self-reports in scoring.**
   - What: in guided mode, require an artifact or state check before "done" and an explicit "unverified" outcome. Score the bench from state, with cheap detectors or spot audits rather than LLM judges.
   - Impact: **high for bench validity**; low to moderate for success rates. The completion gate barely moved scores but prevented empty outputs, and false success is 45–76% of failures in some domains.
   - Evidence: **medium**.
7. **Make lazy tool loading safe for weak models.**
   - What: when a model calls a tool that isn't loaded, auto-load it, or return a structured error that names `tools_load`. Keep schema guards. Shortlist tools per task.
   - Impact: **medium**. Shortlisting added 5.5 points, one weak model made 69 unavailable-tool calls, and GPT 5.2 failed at a 128-tool limit.
   - Evidence: **medium**.
8. **Prefer task-specific sub-agent profiles over general sub-agents.**
   - Impact: **medium** for capable models on repository-scale tasks (+4.5 to +5.9 points; general sub-agents hurt); little for small models.
   - Evidence: **weak-medium**, a single study.
9. **Turn reminders, reasoning effort and the guided turn cap into bench-tested knobs per model.**
   - Impact: **low-medium** on accuracy and **medium** on cost.
     - Claude Code's reminders double its turns.
     - A to-do reminder had no consistent effect on small models.
     - Higher reasoning effort lowered accuracy in most HAL runs.
     - Effort settings swung TB4 scores by up to 19 points.
     - OpenHands showed a turn-limit failure fingerprint.
   - Evidence: **weak-medium**.
10. **Enforce budget-based caps and track cost per solved task for cheap models.**
    - Why: some Flash-class models cost $6–9 per TB4 task in an unbounded loop while scoring 6–20%, and failed runs cost 20–54% more.
    - Impact: **medium** on cost and little on accuracy.
    - Evidence: **medium** (Vals, IBM).

**Bottom line for the build:** most of the available gain for cheap models comes from items 2 and 3, and item 1 decides whether we can see it. Lean versus guided is a second-order choice, worth about 5 points either way, that our current bench cannot yet resolve reliably.

### Gaps
- None of the cited studies tests approvals, taint tracking, untrusted input or scheduled work, so those parts of our harness have no outside evidence on cost or accuracy.
- I found no evidence on harness effects for phone-class models on realistic multi-app tasks beyond the 18-task ladder study.
- Several 2026 results come from search snippets or abstracts and were not read in full: Starace's GAIA study, the Scaffold Effect, CLI failure anatomy, DAR and LongHarness. Check them before any of their numbers becomes a design rule.
