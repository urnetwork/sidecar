# Multi-model orchestration in agent harnesses: routing, cascades, escalation and cheap/strong role splits (2025–2026 evidence)

Research cut-off: 2026-12-04. Source tags: **[peer-reviewed: venue]**, **[preprint]** (arXiv, not yet reviewed), **[vendor blog]** / **[vendor docs]** (self-reported, no independent check), **[news]**, **[forum]** (user posts, least reliable). Each finding has a dated source and a line marked **→ Harness** that says what it means for our Go agent loop (Pi-style minimal loop with guided/lean modes per model, sub-agents with their own model and profile, run/day/month budgets, a per-turn meter, approvals, taint tracking and an append-only session record) and for cheap models. Numbers marked "(my arithmetic)" are derived from the cited tables and are not stated by the source.

## 1. Planner/executor and advisor splits: what quality and cost results are reported?

### Takeaway
The best-supported split in 2026 is not "a strong model plans once and a cheap model executes". It is "a cheap model executes, and a strong read-only model advises at a few gates: when the executor is stuck or errors, and before it delivers". Two sources measure this. Anthropic's advisor tool (vendor) roughly doubles Haiku's BrowseComp score, from 19.7% to 41.2%. ARIA, a controlled preprint, recovers 44–81% of the executor-to-strong-model gap at 35–48% of the strong model's cost. Up-front plan-only consultation recovered little in the same study. Production coding agents (Amp, Cognition/Devin, Factory, Cursor, Claude Code) have converged on one writer plus read-only strong consultants or reviewers, and on cheap or fast models for exploration sub-agents. Two reversals stand out: Claude Code's Explore sub-agent moved off Haiku, and Amp retired its Haiku-based "rush" mode.

### Cited Findings
- **Anthropic advisor tool** [vendor blog, 2026-04-09]. Opus 4.6 is a server-side "advisor" tool that the executor (Sonnet 4.6 or Haiku) calls when the executor decides to. The handoff happens inside one `/v1/messages` request, with "no extra round-trips or context management". The advisor never calls tools or writes user-facing output. Advice is typically 400–700 tokens. `max_uses` caps calls per request (the example uses 3). Advisor tokens are billed at Opus rates and reported separately. Results:
  - Sonnet with an Opus advisor scored +2.7 pp on SWE-bench Multilingual over Sonnet alone and cost 11.9% less per agentic task (5 trials × 300 problems).
  - Haiku with an Opus advisor scored 41.2% on BrowseComp, against 19.7% for Haiku alone (1,266 problems, one attempt each). The post says it "trails Sonnet solo by 29% in score but costs 85% less per task". The Sonnet-solo score is only in an image, and the text does not say whether 29% is relative or in points.
  - Sonnet with the advisor "improved scores" on Terminal-Bench 2.0 (89 tasks × 5) at lower cost, but the text gives no figures.
  - Run settings varied by benchmark (thinking on or off, effort levels, no compaction on BrowseComp). I found no independent replication.
  - Source: [Anthropic: The advisor strategy](https://claude.com/blog/the-advisor-strategy).
  - **→ Harness:** This is the most direct template for our cheap models: keep the cheap model as the only actor and add a read-only `consult` tool backed by a strong model. Cap calls per run and keep advice short. Bill the advisor separately in the meter. The executor can trigger it itself, but see §4 for harness-side triggers.
- **ARIA, "Ask Your Advisor: Learning When to Consult Stronger Models in Agentic Systems"** [preprint, 2026-10-09].
  - Setup: the executor is gemini-3-flash-preview at low effort and the advisor is gemini-3.1-pro-preview at high effort, with at most 4 consults per episode. The advisor is read-only and receives the task and the full trajectory without summarization. Consults happen at three contact points: Pre-Step, Stall and Pre-Delivery.
  - Success rates (Table 2), as executor-only / advisor-only / ARIA:
    - SWE-bench Verified: 18.0% / 62.0% / 48.0%, costing $11.48 / $45.90 / $22.09.
    - Terminal-Bench 2.1: 21.3% / 51.3% / 34.7%, costing $9.76 / $60.99 / $24.93.
    - τ²-bench Telecom: 72.5% / 98.3% / 93.3%, costing $5.07 / $22.50 / $7.77.
  - Baselines: an up-front "Plan" arm scored only 24.0% / 24.0% / 70.0%. "Always" (B=4) scored 34.0% on SWE-bench at $21.39, nearly ARIA's cost but 14 pp lower. Random placement scored 28.0% / 30.7% / 85.8%.
  - The abstract says ARIA recovers 44–81% of the gap at less than half the advisor's cost. The strongest positive effects came at delivery gates (SWE-bench, Deliver/Clean/no prior consult: +0.54, 95% CI [0.15, 0.85]).
  - Limitations: no multiple-comparison correction, and sparse cells.
  - Sources: [arXiv 2610.13870](https://arxiv.org/abs/2610.13870); [HTML tables](https://arxiv.org/html/2610.13870v1).
  - Gap recovered (my arithmetic): 68% on SWE-bench, 45% on Terminal-Bench, 81% on τ². Cost relative to advisor-only: 48%, 41%, 35%. Cost per solved task relative to executor-only: 28% lower on SWE-bench, but higher on Terminal-Bench and τ² (my arithmetic).
  - **→ Harness:** When to consult matters more than how often. At the same spend, well-timed consults beat always-consult by 14 pp. A pre-finish review gate and a stall gate are the cheapest high-value places to spend strong-model tokens. A plan-only split (a strong plan at the start) barely helps a weak executor.
- **Cognition, "Multi-Agents: What's Actually Working"** [vendor blog, 2026-04-22].
  - In the "smart friend" pattern, a cheap primary escalates to an expensive model. Cognition says it "works today when both models are strong".
  - SWE-1.5 (950 tok/s) paired with Sonnet 4.5 gave real cost and speed gains, but "the quality ceiling was set by the primary" and "SWE 1.5 was not good enough at being the primary model for this setup to really work."
  - Context going up: "a reasonable 80/20 solution is to just share a fork of the full context of the primary model with the smart model". Advice coming down: the smart model should tell the primary to read files it hasn't read rather than guess, and over-scoped answers work better.
  - Source: [Cognition](https://cognition.com/blog/multi-agents-working).
  - **→ Harness:** For very weak executors (small on-device models), an advisor cannot raise the ceiling much. The executor must be good enough to recognize trouble and to act on advice. Measure this per model on the 50-task bench before enabling the pattern.
- **Amp (Sourcegraph): rush, rush 2.0, oracle and "the dial"** [vendor blog].
  - Rush mode (late 2025) used Haiku 4.5. Per Amp, it was about 67% cheaper and 50% faster per token than "smart". This figure comes from a search summary of Amp's post, and a later third-party write-up found rush 19% cheaper but 2x slower on one refactor ([Amp rush mode](https://ampcode.com/news/rush-mode)).
  - Rush 2.0 (2026-05-21) switched to GPT-5.5 with no reasoning. Internal evals:

    | Mode | Success | Cost per task | Time per task |
    |---|---|---|---|
    | Rush 2.0 (GPT-5.5, no reasoning) | 44% | $0.58 | 1m32s |
    | Old rush (Haiku 4.5) | 39% | $0.44 | 2m59s |
    | Deep | 58% | not stated | not stated |

    The old rush "made more mistakes and required more attempts". Amp's recommended pattern is "rush builds, oracle plans, critiques and reviews" for bounded tasks, so that a second pass catches edits that are "locally obvious but globally wrong". Amp says not to use rush for transient bugs, architecture changes, migrations or complex features ([Amp rush 2.0](https://ampcode.com/news/rush-2.0)).
  - "The dial" (2026-07-09) replaced the named modes with low/medium/high/ultra. `low` is GLM-5.2 (open-weight) with GPT-5.6 Sol as its oracle. Every tier has an oracle, and on the top tiers one lab's model writes while the other lab's model reviews ([Amp: the dial](https://ampcode.com/news/the-dial)).
  - **→ Harness:** This is production evidence that a cheap or open-weight executor plus a strong read-only oracle is a shipping default. Cheap models used alone fail on open-ended tasks, so profiles should restrict cheap-only runs to "precisely specified" tasks.
- **Plan-and-Act** [peer-reviewed: ICML 2025; arXiv v3 2025-04-22]. A Planner model writes structured high-level plans and an Executor model turns them into environment actions. Both are trained with synthetic plans grounded in trajectories. Reported results are 57.58% on WebArena-Lite and 81.36% (text-only) on WebVoyager, both state of the art at the time. Earlier versions reported about 54%, or 53.94% in one table. The abstract does not frame this as a cheap/strong pair ([arXiv 2503.09572](https://arxiv.org/abs/2503.09572)).
  - **→ Harness:** Separating planning from execution helps long-horizon web tasks when both models are trained for their roles. It is not evidence that a cheap off-the-shelf executor can follow a frontier plan.
- **Aider architect/editor** [vendor blog; background].
  - Sept 2024: o1-preview as architect with DeepSeek or o1-mini as editor set the state of the art (85%) on Aider's editing benchmark ([Aider 2024](https://aider.chat/2024/09/26/architect.html)).
  - Jan 2025: R1 as architect with Sonnet as editor reached 64.0% on the polyglot benchmark, a new state of the art "at 14X less cost" than o1's previous best. Pairing o1 with Sonnet did not beat o1 alone ([Aider 2025-01-24](https://aider.chat/2025/01/24/r1-sonnet.html)). Leaderboard figures, as mirrored by third-party pages, list $13.29 for the R1+Sonnet run against $186.5 for o1 (high) at 61.7% ([Aider leaderboards](https://aider.chat/docs/leaderboards); [Developers Digest mirror](https://www.developersdigest.tech/benchmarks/aider-polyglot)).
  - **→ Harness:** Architect/editor pays off for single-shot edits when the editor is good at applying edits. It is a weaker analogue for multi-turn tool loops.
- **Claude Code** [vendor docs, current at retrieval].
  - Built-in Explore now runs on the parent conversation's model. With a Fable parent, Explore runs on Opus or stays on Fable, depending on how the user connects. Plan and general-purpose sub-agents inherit the parent model.
  - Small helpers run on Haiku (`claude-code-guide`; `web-fetch` "Haiku, or the model of the conversation that starts it").
  - The docs say: "Control costs by routing tasks to faster, lower-cost models like Haiku."
  - Sub-agents start with a fresh context and return only a summary ([Claude Code sub-agents](https://code.claude.com/docs/en/sub-agents)).
  - Earlier, Explore ran on Haiku. Anthropic's 2026-04-30 post says "Claude Code's Explore agents, which use Haiku" ([Anthropic caching post](https://claude.dev/blog/lessons-from-building-claude-code-prompt-caching-is-everything/)). A third-party changelog tracker dates the switch to inheriting the main model (capped at Opus) to v2.1.198 ([S. Kinney](https://stevekinney.com/experiments/subagent-model-resolver)).
  - `opusplan` uses Opus in plan mode and Sonnet for execution. Each toggle is a model switch that starts a fresh cache ([Claude Code prompt caching](https://code.claude.com/docs/en/prompt-caching)).
  - **→ Harness:** A cheap model for exploration sub-agents is reasonable, but the leading harness reverted Explore to the parent model, and I found no public reason. Treat "cheap explorer" as a per-model bench decision, not a default.
- **Factory Droid "mixed models"** [vendor docs, undated]. `specModeModel` and `specModeReasoningEffort` set a separate model that runs only in the Spec Mode planning phase. Examples pair Opus or Sonnet at high reasoning with a faster implementer, or GPT-5 (high) for the spec with GPT-5-Codex as the default. An older cost page lists multipliers of Haiku 4.5 0.4×, GPT-5.1-Codex 0.5×, Sonnet 4.5 1.2× and Opus 4.5 2×. No quality or cost results are published for the split ([Factory mixed models](https://docs.factory.ai/cli/configuration/mixed-models); [token efficiency](https://docs.factory.ai/guides/power-user/token-efficiency)).
  - **→ Harness:** This is a cheap feature to offer (a per-profile planning model), but it has no evidence behind it. Rank it below the advisor gate.
- **Cursor** [forum, mostly ≤2026-05; low reliability]. In Plan mode the plan comes from the selected model, while read-only exploration sub-agents run on Composer 2 or 2.5 (fast). Sub-agents spawned by a frontier parent default to Composer 2.5 and receive only the task description. Users on legacy plans complained that sub-agents were forced onto Composer ([forum 1](https://forum.cursor.com/t/sub-agent-going-to-fast-composer-model-in-plan-mode/164578); [forum 2](https://forum.cursor.com/t/give-us-control-over-subagents-stop-forcing-composer-on-paying-customers/154428)).
  - **→ Harness:** Vendors push cheap in-house models into sub-agents for cost. Users want control and visibility of which model ran, so our meter should name the model for each sub-agent.
- **Windsurf/Cognition SWE-grep** [vendor blog, Oct 2025]. An RL-trained fast retrieval sub-agent that makes up to 8 parallel tool calls per turn over at most 4 turns. Cognition says it "matches frontier coding models' retrieval at an order of magnitude less time". Windsurf's Fast Context is "up to 20x faster than traditional agentic search", and SWE-grep-mini serves at more than 2,800 tok/s ([Cognition SWE-grep](https://cognition.ai/blog/swe-grep); [Windsurf docs](https://docs.windsurf.com/context-awareness/fast-context)).
  - **→ Harness:** Retrieval is the role where small models have the clearest evidence, but it needs parallel tool calls and a narrow tool set. A small on-device model could run a restricted grep/read sub-agent.

### Inferences
- Gate-based advising beats plan-only splits for cheap executors in multi-turn loops. In ARIA, the plan-only arm added 3–6 pp on SWE-bench and Terminal-Bench and lost 2.5 pp on τ², while gated consults added 13–30 pp. Aider's architect gains come from single-shot editing, not long tool loops.
- "Most tokens on the cheap model" is not "most dollars on the cheap model". In ARIA a run costs 1.5–2.6× executor-only, although the advisor is called only about 2.5–2.8 times per episode (my arithmetic). Each consult reads the full trajectory at strong-model input prices, so the advisor's input should be cached or trimmed (see §6).
- Production systems converge on four things: a single writer, a strong read-only oracle, cross-family review on the top tiers, and fast models for search and exploration. None of them publishes controlled quality numbers except Amp's internal success rates and Anthropic's advisor results.
- For a weak executor (a small on-device model), Cognition's "ceiling set by the primary" suggests the advisor pattern gives less. Use step-level escalation (§2, §4) or a strong-start handoff (§2) instead.

### Gaps
- No independent replication of Anthropic's advisor numbers. The Sonnet-solo BrowseComp score and the meaning of "29%" are unclear, and the post doesn't say whether the advisor's input context is cached or how its context is billed.
- No published quality or cost numbers for Cursor's, Factory's or `opusplan`'s plan/execute splits. No public reason for Claude Code moving Explore off Haiku.
- ARIA uses one model pair from one vendor. I found no replication with open-weight executors.

## 2. Routing and cascades for agent tasks: per-step vs per-task, production routers, router benchmarks

### Takeaway
Query-level routers and cascades (RouteLLM, FrugalGPT, AutoMix, commercial routers) fit agent loops poorly. On agentic benchmarks they recover little of the gap, or they cost more than the strong model alone. In 2026 router benchmarks, most methods, commercial ones included, do not reliably beat simple baselines, and a static "one model per task type" table captures most of the routable gain. Decisions inside the trajectory do better:
- per-step escalation (StepGate, R2V-Agent);
- per-subtask assignment (RSI-Router);
- a single strong-to-cheap handoff (AgentBaton);
- a small orchestrator that calls strong models as tools (ToolOrchestra).

In production, routers work on coarse request classes, as in Gemini CLI's Flash/Pro auto-routing and GPT-5's fast/thinking switch in ChatGPT. Even the latter was rolled back for free users.

### Cited Findings
- **Background: RouteLLM** [peer-reviewed: ICLR 2025; arXiv 2024-06]. The paper claims costs fall "by over 2 times without sacrificing response quality". The project page claims cost reductions of over 85% on MT Bench, 45% on MMLU and 35% on GSM8K against GPT-4 only, at 95% of GPT-4's performance. These figures are for single-turn chat between GPT-4 and Mixtral ([arXiv 2406.18665](https://arxiv.org/abs/2406.18665); [project page](https://sky.cs.berkeley.edu/project/routellm/)).
  - **→ Harness:** These numbers do not transfer to agents (next item).
- **Background: FrugalGPT** [preprint 2023]. A cascade over LLM APIs that matches GPT-4 "with up to 98% cost reduction" or beats it by 4% at equal cost on single-turn tasks ([arXiv 2305.05176](https://arxiv.org/abs/2305.05176)).
  - **→ Harness:** Background only.
- **Query-level routers on agent tasks** (ARIA baselines, Table 2) [preprint, 2026-10-09]. Results on SWE-bench Verified / Terminal-Bench 2.1 / τ²-bench, success with mean cost per run:

  | Method | SWE-bench Verified | Terminal-Bench 2.1 | τ²-bench |
  |---|---|---|---|
  | RouteLLM | 30.0%, $25.03 | 28.0%, $21.66 | 88.3%, $9.61 |
  | FrugalGPT | 31.3%, $22.61 | 22.0%, $11.10 | 78.3%, $7.02 |
  | AutoMix | 52.0%, $59.68 | 22.0%, $16.51 | 97.5%, $24.98 |

  AutoMix beat ARIA on SWE-bench and τ², but cost more than running the advisor alone ($45.90 and $22.50) ([arXiv 2610.13870 HTML](https://arxiv.org/html/2610.13870v1)).
  - **→ Harness:** Do not put a RouteLLM- or FrugalGPT-style per-request router in front of the agent loop. Whole-task cascades on agents pay for both models.
- **LLMRouterBench** [peer-reviewed: ACL Findings 2026; arXiv 2026-01-12]. 400K+ instances, 21 datasets, 33 models and 10 router baselines. Findings:
  - Under unified evaluation "many routing methods exhibit similar performance".
  - Several recent approaches, commercial routers included, do not reliably beat a simple baseline.
  - A substantial gap to the oracle remains, mainly from model-recall failures.
  - Larger ensembles give diminishing returns compared with careful model curation.
  - Sources: [arXiv 2601.07206](https://arxiv.org/abs/2601.07206); [ACL Anthology](https://aclanthology.org/2026.findings-acl.1881/).
  - **→ Harness:** A small curated model set per profile, chosen on the bench, is worth more than a learned router over many models.
- **RouterArena** [peer-reviewed: ICLR 2026, per search results]. An open router benchmark of 8,400 queries. A 2026 paper using it reports an oracle Arena score of 80.72, with routers below it. I did not read the paper directly ([arXiv 2510.00202](https://arxiv.org/abs/2510.00202)).
  - **→ Harness:** Background only.
- **"Most of the LLM Routing Gap Is Task Type"** [preprint, 2026-08-24]. The study ran 14 models on 294 questions covering 7 task types and 3 languages.
  - 5.37% of model-question pairs flipped between identical runs, and only 29 questions were routable.
  - A static one-model-per-task-type table fixed 21 of those 29 and answered 262 of 294 questions at $3.33 per run. The best single model answered 245 of 294 at $7.69, about 57% more expensive.
  - Caveat: the table was fitted and scored on the same set, with no holdout.
  - Source: [arXiv 2608.23023](https://arxiv.org/abs/2608.23023).
  - **→ Harness:** A per-role model table (explore, edit, test, review, summarize) filled in from bench results probably captures most of the routing value. Run-to-run noise means small router "wins" on a 50-task bench are not trustworthy.
- **Google Developers Blog, "Cost per task: using cheap classifiers to route across Gemini models and thinking levels"** [vendor blog, 2026-11-03].
  - Setup: 50 coding-agent questions, routed between Flash-Lite and Gemini 3.8 Flash at low thinking.
  - A third-party classifier escalating Flash-Lite to Flash-low got 50/50, the same as Flash-low on every task.
  - A keyword heuristic router reached 93.8% routing accuracy on its 16 development questions but dropped to 70.6% on held-out ones, for 48/50 task success.
  - Flash-Lite alone missed 6 of 25 hard tasks.
  - Advice: measure cost per successful task, try the mid-tier model at low thinking before building a router, route only short standalone tasks, and keep long, context-heavy turns on one model so caching keeps working. Context caching cuts resend costs by "75% to 90%".
  - Caveats: one run, 50 prompts, hand-labeled difficulty.
  - Source: [Google](https://developers.googleblog.com/en/cost-per-task-using-cheap-classifiers-to-route-across-gemini-models-and-thinking-levels/).
  - **→ Harness:** Routing pays only for short, standalone calls such as tool-result summaries, titles and classification. Never re-route the long agent context turn by turn.
- **Gemini CLI auto routing** [vendor docs, undated, retrieved 2026-12]. Auto routing is the default: it classifies each prompt as simple or complex, sending simple prompts to Flash and complex ones to Pro. An experimental option runs a local Gemma 3 1B classifier. `/model` Pro bypasses the router. Utility calls fall back from flash-lite to flash to pro ([Gemini CLI model routing](https://geminicli.com/docs/cli/model-routing/)).
  - **→ Harness:** A shipping CLI uses a small, possibly on-device, classifier to pick the model per user request, not per tool step. That granularity keeps caching intact within a request.
- **GPT-5's router in ChatGPT** [vendor system card, 2025-08; news 2025-12].
  - The router is "real-time". It picks between the fast `gpt-5-main` and `gpt-5-thinking` based on conversation type, complexity, tool needs and explicit intent. It is trained on user model switches, preference rates and measured correctness, and mini versions take over after usage limits ([OpenAI GPT-5 system card](https://openai.com/index/gpt-5-system-card/)).
  - On 2025-12-11 OpenAI removed automatic reasoning switching for Free and Go users, who now default to GPT-5.2 Instant. Reported reasons were serving cost and a drop in daily active users, because users preferred speed. Altman had said the router raised reasoning-model use among free users from under 1% to 7% ([The Decoder](https://the-decoder.com/openais-gpt-5-router-rollback-shows-why-ai-requires-unlearning-old-habits/)).
  - **→ Harness:** Even the largest deployed router routes per request between variants of one family, and latency is a real cost to users. Show the person which tier ran and why.
- **OpenRouter Auto Router, Not Diamond, Martian** [vendor docs/blog; marketing].
  - The original `openrouter/auto` was powered by Not Diamond and is now deprecated in favor of Auto Beta, which has cost tiers ([OpenRouter docs](https://openrouter.ai/docs/guides/routing/routers/auto-router)).
  - OpenRouter's "Model Router Benchmarks" (2026-10-02) score routers with a Router Index of 60% quality, 20% time and 20% cost. The post gives no cost-saving numbers for routers. It warns that routers can do worse than a single model, for four reasons (paraphrased): switching models rebuilds the input cache, prompt-based complexity estimates are often weak, session-stage heuristics may not match the next step, and routing adds latency ([OpenRouter blog](https://openrouter.ai/blog/announcements/model-router-benchmarks/)).
  - Not Diamond's homepage headlines "100x" cost savings without a stated method. A directory cites "up to 25% accuracy gains and 10x cost reduction" for Not Diamond and "20–97%" savings for Martian ([Not Diamond](https://www.notdiamond.ai/); [LLM Reference](https://www.llmreference.com/router/not-diamond)). I found no independent agentic evaluation of any of the three.
  - **→ Harness:** Commercial routers are unproven for agents, and OpenRouter itself names cache rebuilds as the failure mode. Don't depend on them.
- **Router-R1** [peer-reviewed: NeurIPS 2025; arXiv 2025-06]. An LLM router that interleaves think and route steps and folds the responses of the models it calls into its context. The reward is format + (1−α)·outcome + α·cost, trained with PPO. It generalizes to unseen LLMs from descriptors such as price, latency and examples. The evaluation used 7 QA benchmarks, not agent tasks, and I did not retrieve numbers ([arXiv 2506.09033](https://arxiv.org/abs/2506.09033)).
  - **→ Harness:** The cost-weighted reward is a template for a consult policy whose price parameter is tied to budget left.
- **ToolOrchestra / Orchestrator-8B (NVIDIA)** [preprint 2025-11-26; listed in PMLR v306].
  - An 8B model trained with RL decides when to call tools or stronger models such as GPT-5 and Claude Opus 4.1, with rewards for outcome, efficiency and user preferences.
  - On HLE it scores 37.1% against GPT-5's 35.1% and is "2.5x more efficient". On τ²-Bench and FRAMES it beats GPT-5 "by a wide margin" at about 30% of the cost.
  - Caveat: NVIDIA's own table lists two GPT-5 τ² scores from different setups, 84.2 (reported state of the art) and 62.3 (basic tools).
  - Sources: [arXiv 2511.21689](https://arxiv.org/abs/2511.21689); [NVIDIA project page](https://research.nvidia.com/labs/lpr/ToolOrchestra).
  - **→ Harness:** A small model can be the orchestrator if it is trained for the role, with strong models as tools. Our sub-agent mechanism ("an agent can launch agents with their own model") already supports that shape, but an off-the-shelf small model won't orchestrate well without training.
- **StepGate, "Do I Need the Cloud? Uncertainty-Aware Step-Level Handoff for Small Language Model Agents"** [workshop paper: NeurIPS 2026 Workshop on SLMs for Agentic Systems; arXiv 2026-10-06].
  - Setup: Qwen2.5-1.5B runs locally and Qwen2.5-7B stands in for the cloud model. After each observation, the gate decides whether to run the next step locally, retry with a local check, or escalate that step.
  - Single-step (52 BFCL-derived tasks): 82.7% at 30.8% escalation, against 67.3% local-only and 75.4% for random escalation (33.8%).
  - Multi-turn, by trajectory success:

    | Method | Trajectory success | Cloud actions |
    |---|---|---|
    | StepGate | 69.0% | 30.0% |
    | Query-level routing | 57.0% | 30.0% |
    | Random escalation | 60.0% | not stated |
    | Local-only | 48.0% | 0% |
    | Strong-only | 82.0% | 100% |

  - Remote tokens sent (single-step): 134.5 for StepGate, 266.2 for query-level routing, 475.0 for strong-only.
  - Caveats: one model family, scripted tasks, small test sets.
  - Source: [arXiv 2610.07816](https://arxiv.org/abs/2610.07816).
  - StepGate recovers 62% of the local-to-strong gap at 30% cloud actions (my arithmetic).
  - **→ Harness:** This is the most direct evidence for an on-device executor with per-step cloud escalation. At the same cloud share, step-level escalation beats query-level by 12 pp, and fewer tokens leave the device.
- **R2V-Agent, "Teaching SLMs When to Ask for Help"** [preprint, 2026-05-15].
  - Architecture: a distilled SLM policy, a teacher LLM, a process verifier that scores candidate actions, and a Brier-calibrated, CVaR-constrained step router.
  - Results:

    | Benchmark | Success | LLM escalation |
    |---|---|---|
    | HumanEval+ | 94.3% | 0.60% |
    | TextWorld (SLM-only: 64.6%) | 98.2% | 41.7% |
    | TerminalBench | 93.3% | 33.9% of calls |

    On TerminalBench the router cost about half as much as a heuristic router. Model names were not in the abstract ([arXiv 2605.16604](https://arxiv.org/abs/2605.16604)).
  - **→ Harness:** A process verifier plus a calibrated per-step risk estimate is a stronger escalation trigger than raw confidence. It requires training a verifier.
- **RSI-Router** [preprint, 2026-09-28].
  - Setup: DeepSeek-V4.1-Flash as the large model and Qwen3.5-9B as the small one. It mines subtask types from past trajectories, evolves the model assignment per subtask, and writes model-specific skills by diagnosing where the routed system failed but the large model succeeded.
  - Cost: about 48.3% of large-only cost across 5 benchmarks.
  - ALFWorld, ScienceWorld and WebShop: 74.7–82.2% cheaper, with better performance.
  - Terminal-Bench 2.0: 16.7% relative gain at 18.0% lower cost.
  - It beat 9 routing baselines on the Pareto front ([arXiv 2609.34712](https://arxiv.org/abs/2609.34712)).
  - **→ Harness:** Subtask-level assignment plus per-model "skills" (prompt notes learned from failures) fits our per-model profiles and guided mode. The append-only session record is the training data.
- **AgentBaton, "Efficient Model Collaboration in Agentic Tasks"** [preprint, 2026-10-25].
  - Handoffs from the efficient model to the capable one "generally underperform capable-only execution" with little or no saving. Handoffs from the capable model to the efficient one, at the right point, mostly keep or improve accuracy at much lower cost.
  - Setup: 11 model pairs on Terminal-Bench 2.1 and DeepSWE v1.1. AgentBaton cuts API cost by 65.9% on average and improves accuracy by up to 8.8 pp over capable-only.
  - Best and worst pairs, with capable-only and efficient-only for comparison:

    | Pair | Benchmark | Capable-only | AgentBaton handoff | Efficient-only |
    |---|---|---|---|---|
    | Claude Opus 5 → GPT-5.6 Luna | DeepSWE | 67.3%, $9.91 | 76.1%, $2.92 | 60.2%, $0.40 |
    | Kimi K3 → Qwen 3.8 27B | Terminal-Bench 2.1 | 86.5%, $1.50 | 86.5%, $0.57 | 69.7%, $0.00 |
    | GPT-5.6 Sol → Qwen 3.8 27B (worst) | DeepSWE | 68.1%, $5.32 | 60.2%, $1.02 | 29.2%, $0.00 |

    Qwen is listed at $0.00 API cost.
  - The detector is a fine-tuned Qwen 3.5 2B that emits HANDOFF_READY or NOT_READY after each turn, with a median latency of 338 ms on one H100.
  - Handoffs happened at 26.6–41.1% of trajectory progress on DeepSWE and 55.6–68.9% on Terminal-Bench. They work when three conditions hold: a substantive artifact exists, it has received task-relevant feedback, and the remaining work is localized.
  - Context transfer was either the full prior history in context (reasoning omitted) or a `.jsonl` log file the receiving model inspects. Summaries were not tested.
  - Sources: [arXiv 2610.35959](https://arxiv.org/abs/2610.35959); [HTML](https://arxiv.org/html/2610.35959v1).
  - **→ Harness:** The direction matters. For coding, start strong and hand down once tests give feedback on a working artifact. Don't start cheap and escalate the main loop. The cheap finisher can be a free local open-weight model.
- **NVIDIA, "Small Language Models are the Future of Agentic AI"** [position paper, arXiv 2025-06]. Appendix case studies estimate that 40–70% of LLM calls in MetaGPT, Open Operator and Cradle could be handled by SLMs. This is an estimate, not a measured deployment ([arXiv 2506.02153](https://arxiv.org/abs/2506.02153)).
  - **→ Harness:** This is an upper-bound motivation for moving routine calls to small models, not evidence of quality parity.
- **Minions (Stanford Hazy Research)** [peer-reviewed: ICML 2025; arXiv 2025-02].
  - A local model reads long context and a cloud model directs it with decomposed instructions.
  - MinionS cuts cloud cost by 5.7x on average while keeping 97.9% of remote-only performance. With an 8B local model it reaches 97.9% at 18.0% of cloud cost; with a 3B model, 93.4% at 16.6%.
  - The simpler Minion protocol is 30.4x cheaper but trails remote-only by 9.4 points.
  - Local models below 3B were not effective. The tasks were long-document benchmarks such as FinanceBench and QASPER.
  - Sources: [arXiv 2502.15964](https://arxiv.org/abs/2502.15964); [Hazy Research blog](https://hazyresearch.stanford.edu/blog/2025-02-24-minions).
  - **→ Harness:** On phones, the free local model should be the reader or extractor of large local content (files, mail, pages) and send compact results to a remote model. This also keeps tainted raw content on the device.

### Inferences
- Per-step and per-phase decisions beat per-task routing for agents. StepGate beat query-level routing by 12 pp at equal cloud share. Query-level routers did poorly on SWE-bench, Terminal-Bench and τ² in ARIA's baselines. AgentBaton shows the timing and direction of a handoff decide the result.
- There are two different "per-step" designs:
  - (a) Switching the main loop's model per step, which loses the cache (§6).
  - (b) Keeping the main loop on one model and escalating individual actions, consults or sub-tasks to a side call. StepGate's escalations and advisors are (b).
  - For a cached cloud executor, (b) is the practical form. For an on-device executor whose dollar cost is zero, (a) costs only local prefill time.
- Learned routers add little over a curated, bench-measured per-role table, and benchmark noise (5.37% of pairs flipping between identical runs) swamps small router gains. Our 50-task bench is too small to train or validate a learned router. It can pick a static table and calibrate thresholds.
- Cheap-first cascades on whole agent tasks are the worst option. They pay for the cheap attempt and then the strong attempt (AutoMix costs more than the strong model alone), and AgentBaton found cheap-to-strong handoffs save little.

### Gaps
- No independent agentic evaluation of Not Diamond, Martian or OpenRouter Auto. Martian's published numbers were not found.
- No study routed between a phone-class on-device model and a cloud model in a real multi-turn agent loop with measured device latency and energy. StepGate used a 1.5B/7B pair in simulation.
- Router-R1 and RouterArena numbers were not retrieved. The R2V-Agent model names were not in the abstract.
- No evidence on routing through subscription-backed models (ChatGPT or Grok logins), where cost is quota rather than dollars.

## 3. Sub-agents on cheap models: when do multi-agent systems help and when do they hurt?

### Takeaway
Multi-agent systems help on breadth-first, parallelizable, read-mostly work: research, search, independent sub-questions. Anthropic reported +90% on research, at about 15x chat tokens. They hurt on sequential, tightly coupled work such as coding and planning: Google/MIT's controlled study measured −39% to −70% on sequential planning and 17.2x error amplification for independent agents. At equal token budgets, single agents match or beat multi-agent systems on multi-hop reasoning. Most failures are specification, coordination and verification failures, as catalogued by MAST. The surviving 2026 pattern is a single writer with read-only helpers and a clean-context reviewer. Cheap models fit the helper roles: search, fetch and summarize, with bounded output.

### Cited Findings
- **Anthropic multi-agent research system** [vendor blog, 2025-06-13].
  - Claude Opus 4 as lead with Claude Sonnet 4 sub-agents "outperformed single-agent Claude Opus 4 by 90.2% on our internal research eval".
  - "agents typically use about 4× more tokens than chat interactions" and "multi-agent systems use about 15× more tokens than chats".
  - On BrowseComp, "token usage by itself explains 80% of the variance", and with tool calls and model choice, 95%.
  - "upgrading to Claude Sonnet 4 is a larger performance gain than doubling the token budget on Claude Sonnet 3.7".
  - Parallelism "cut research time by up to 90% for complex queries".
  - Poor fits: "most coding tasks involve fewer truly parallelizable tasks than research", and domains that need shared context or have many inter-agent dependencies.
  - Source: [Anthropic](https://www.anthropic.com/engineering/multi-agent-research-system).
  - About 3.75x the tokens of a single agent (my arithmetic: 15×/4×).
  - **→ Harness:** Multi-agent is mainly a way to spend more tokens in parallel, so it belongs under budget control. Cheap sub-agents under a strong lead make the token multiplier cheaper, but model quality matters more than raw tokens.
- **Cognition, "Don't Build Multi-Agents"** [vendor blog, 2025-06-12]. Principles: share context, meaning full agent traces rather than just individual messages; actions carry implicit decisions, and conflicting decisions produce bad results; prefer a single-threaded linear agent, with compression for long tasks ([Cognition 2025](https://cognition.ai/blog/dont-build-multi-agents)).
  - **→ Harness:** Sub-agents must not make conflicting writes. Give writers full context or don't split them.
- **Cognition 2026 update** [vendor blog, 2026-04-22].
  - A narrower class works: "setups where multiple agents contribute intelligence to a task while writes stay single-threaded".
  - Devin Review catches an average of 2 bugs per Devin-written PR, about 58% of them severe. Review works "best when the coding and review agents do not share any context beforehand".
  - Read-only web and code search sub-agents are the most common kind.
  - Manager-child delegation has problems: managers are over-prescriptive, wrongly assume children share their state, and children don't report back by default.
  - Unstructured swarms are "mostly a distraction".
  - Source: [Cognition 2026](https://cognition.com/blog/multi-agents-working).
  - **→ Harness:** Use cheap models for read-only searchers and fetchers. Keep one writer. Make sub-agent reports mandatory and structured.
- **MAST, "Why Do Multi-Agent LLM Systems Fail?"** [peer-reviewed: NeurIPS 2025; arXiv 2025-03, v3]. 14 failure modes in 3 categories: system design/specification issues, inter-agent misalignment, and task verification. Human inter-annotator κ = 0.88, and the LLM-judge annotator reached κ = 0.77 (0.79 on unseen systems). The dataset has 1,600+ annotated traces across 7 multi-agent frameworks. Named modes include conversation reset, loss of conversation history, task derailment and premature termination ([arXiv 2503.13657](https://arxiv.org/abs/2503.13657)).
  - **→ Harness:** Our append-only session record makes MAST-style failure tagging possible. A cheap LLM judge can label failures in sub-agent traces with about κ 0.77 agreement.
- **Kim et al., "Towards a Science of Scaling Agent Systems"** [preprint, Google Research/DeepMind/MIT; arXiv 2025-12-09, revised 2026-04; Google blog 2026-01].
  - 180 configurations of 5 architectures (one single-agent, four multi-agent) across 3 LLM families.
  - Results relative to single-agent range from +80.8% on decomposable financial reasoning to −70.0% on sequential planning. Every multi-agent variant degraded PlanCraft by 39–70%.
  - Independent multi-agent setups amplified errors 17.2x.
  - Coordination gives diminishing or negative returns once the single-agent baseline exceeds about 45%. Under fixed budgets, tool-heavy tasks suffer from multi-agent overhead.
  - Their model predicts the best architecture for 87% of held-out configurations.
  - Sources: [arXiv 2512.08296](https://arxiv.org/abs/2512.08296); [Google Research blog](https://research.google/blog/towards-a-science-of-scaling-agent-systems-when-and-why-agent-systems-work/).
  - **→ Harness:** Default to one agent for sequential, tool-heavy coding. Allow fan-out only for decomposable read tasks. The "about 45% baseline" threshold suggests coordination may pay more for weak, cheap models than for strong ones, which is a hypothesis to test on our bench, not a finding.
- **Tran & Kiela, "Single-Agent LLMs Outperform Multi-Agent Systems on Multi-Hop Reasoning Under Equal Thinking Token Budgets"** [preprint, 2026-04-02].
  - With reasoning tokens held fixed, single agents "consistently match or outperform" multi-agent systems across Qwen3, DeepSeek-R1-Distill-Llama and Gemini 2.5.
  - API budget-control artifacts, notably with Gemini 2.5, inflate apparent multi-agent gains.
  - Multi-agent becomes competitive when a single agent's context use degrades or when more compute is spent.
  - Source: [arXiv 2604.02460](https://arxiv.org/abs/2604.02460).
  - **→ Harness:** Compare single and multi-agent on the bench at equal tokens and dollars, using our own meter counts, not the provider's nominal budget.
- **"The Illusion of Multi-Agent Advantage"** [preprint, 2026-06-11]. Automatically generated multi-agent systems consistently underperform chain-of-thought with self-consistency on reasoning tasks and on BrowseComp-Plus, while costing up to 10x more. Expert-designed systems beat automatic ones on a diagnostic set, and automatic design produces "architectural bloat" ([arXiv 2606.13003](https://arxiv.org/abs/2606.13003)).
  - **→ Harness:** Don't let agents design their own sub-agent topologies freely. Use a few fixed patterns.
- **"Attention Tax, Handoff Tax"** [preprint, 2026-10-05]. A stylized model: decomposition wins when the long-context degradation it avoids outweighs the "handoff tax" of compressing information between agents. Parallel sampling helps only when samples fail independently. On a ledger-reconciliation task the crossover came at depth 10, and predicted wins at depths 20, 50 and 100 were confirmed within 9 pp ([arXiv 2610.06069](https://arxiv.org/abs/2610.06069)).
  - **→ Harness:** Split work into sub-agents only for long tasks where a single context would degrade. For short tasks the handoff costs more than it saves.
- **UniMASO, "Not Every Agent Needs the Strongest Model"** [preprint, 2026-10-22]. Joint optimization of prompts and per-agent model assignment raised the average score from 69.79 to 70.40, with 85.2% lower token-weighted cost than a homogeneous DeepSeek-V4-Pro + MASPO configuration. Roles were not detailed in the abstract ([arXiv 2610.31743](https://arxiv.org/abs/2610.31743)).
  - **→ Harness:** Where a fixed multi-agent workflow exists, most roles can run on cheaper models with no quality loss. Assign per role from bench data.
- **Claude Code sub-agent mechanics** [vendor docs, current]. Each sub-agent "starts with a fresh, isolated context window". The parent writes a delegation message and gets back only the summary. Sub-agents count toward the same usage limits. A fresh sub-agent "may need time to gather context", which adds latency, while forks inherit the parent's history ([Claude Code sub-agents](https://code.claude.com/docs/en/sub-agents)).
  - **→ Harness:** Our sub-agents already match this. Add a "fork" variant that inherits the parent context and cache, for side questions to the same model.

### Inferences
- For cheap models, the sub-agent role should be read-only and output-bounded: search, grep, fetch, summarize a page, extract from a large file. That is where the evidence is consistently positive (Anthropic's research sub-agents, SWE-grep, Minions, Cognition's read-only sub-agents).
- Parallel cheap writers are the riskiest pattern: implicit decisions conflict, and independent agents amplify errors.
- "Equal budget" must mean equal dollars and tokens from our own meter. Several positive multi-agent results disappear when compute is matched.

### Gaps
- I found no study comparing "strong lead + cheap sub-agents" against "single strong agent" at equal dollar cost on coding tasks. Anthropic's +90.2% was on research, against a single Opus, without cost matching.
- The 14 MAST modes and their frequencies by framework were not fully retrieved.

## 4. Deciding when to escalate: confidence signals, loop detection, failed verification, and how reliable small models' self-assessment is

### Takeaway
A small model's own confidence, whether stated in words or taken from token log-probabilities, is a weak escalation trigger. StepGate's token-uncertainty-only gate reached AUROC 0.565. A 2026 agent UQ study found agents' own confidence no better than a simple baseline, with overconfidence growing in later steps. Escalation thresholds are model-specific and not predicted by scale. Stronger triggers are:
- observable execution evidence: errors, non-zero exits, failing tests, stalls;
- structural checks: schema validity, agreement across K samples;
- action risk class;
- trajectory phase, especially pre-delivery;
- cheap loop detectors, as in Gemini CLI;
- label-free disagreement between weak and strong responses.

Training (RL or SFT) can make confidence usable, but only per model.

### Cited Findings
- **StepGate gate features and ablation** [workshop paper, 2026-10-06].
  - Features: token uncertainty (length-normalized NLL and entropy over tool name and arguments), the tool margin, schema signals (parse validity, required fields, enum and type checks), agreement across K stochastic proposals, state signals (trajectory length, previous tool errors, repeated actions, empty or ambiguous observations, retry budget left) and risk signals (read-only vs state-changing tools, destructive hints, deployment severity class).
  - With the 1.5B model, token uncertainty alone reached AUROC 0.565 and 76.9% task success at 28.8% cloud. Gates that each dropped one other feature family still reached AUROC 0.829–0.886: 0.832 without consistency, 0.829 without schema signals, 0.886 without risk signals. The full gate reached 82.7% success at 30.8% cloud with ECE 0.212. Its AUROC was not in the text I retrieved, and the authors say the feature pattern is not monotonic.
  - The small model's stated confidence was not tested.
  - Source: [arXiv 2610.07816 HTML](https://arxiv.org/html/2610.07816).
  - **→ Harness:** Most of these features are already in our loop's state (tool errors, repeats, approvals, taint and risk class) and cost nothing to compute. A logistic gate over them is cheap. For local models, K proposals are free in dollars.
- **ARIA state abstraction** [preprint, 2026-10-09].
  - The state has 24 cells: phase (Frame, Explore, Reason, Deliver) × execution evidence (None, Clean, Error) × whether the advisor was already consulted.
  - Error evidence includes tracebacks, exceptions, non-zero exit codes, failure markers and pytest failure summaries. ARIA does not use self-reported confidence.
  - A single consultation price λ sets the trade-off without retraining. On SWE-bench, λ = 0.10 gave 2.78 consults per episode, 0.35 gave 2.03, and 0.50 gave 1.55. An LLM-router baseline consulted only 0.41–0.61 times per episode and scored 29.3% / 30.0% / 87.5%.
  - Sources: [arXiv 2610.13870 HTML](https://arxiv.org/html/2610.13870v1); [arXiv 2610.13870](https://arxiv.org/abs/2610.13870).
  - **→ Harness:** Map λ to our budget meter: raise the consult price as run or day budget runs low. Phase and error evidence come straight from the tool results our loop already records.
- **"Uncertainty Quantification for LLM Agents: A Taxonomy, an Evaluation Protocol, and an Empirical Study"** [preprint, 2026-09-07]. Across four models and up to 50-step horizons, "confidence estimates from the agent's own responses do not consistently outperform a simple baseline". Step-level calibration does not imply trajectory-level calibration, and pooling hides a shift from under- to overconfidence at later steps. The paper proposes TC-ECE. Model names and AUROC values were not retrieved ([arXiv 2609.07395](https://arxiv.org/abs/2609.07395)).
  - **→ Harness:** Don't let the cheap model's "I'm confident" suppress escalation late in a run. Weight late-step self-reports less.
- **"Act or Escalate? Evaluating Escalation Behavior in Automation with Language Models"** [preprint, 2026-03-31]. Across five decision domains, models' implicit escalation thresholds "vary substantially and are not predicted by architecture or scale", and their self-estimates of correctness are miscalibrated in model-specific ways. Prompting helps mainly reasoning models. SFT on chain-of-thought escalation targets gave the most robust policies ([arXiv 2604.08588](https://arxiv.org/abs/2604.08588)).
  - **→ Harness:** Calibrate escalation per model on the bench. A prompt that says "ask the advisor when unsure" will behave differently for each cheap model.
- **"Can an Agent Learn to Predict Its Own Failure? Outcome-Grounded Confidence Calibration in LLM Agents"** [preprint, 2026-10-13]. A Qwen2.5-7B agent was trained on ALFWorld, TextWorld and WebShop.
  - Before training, step confidence predicted episode outcome at near-chance AUROC; after training, 0.68–0.85.
  - The top 10% most confident steps succeed about 4.3x more often than average. Online ECE fell from 0.42 to below 0.12, without hurting task success.
  - The agent learns which tasks it will fail better than which attempts will fail.
  - Source: [arXiv 2610.18614](https://arxiv.org/abs/2610.18614).
  - **→ Harness:** Untrained 7B self-confidence is near chance. If we fine-tune local models later, confidence calibration is trainable, and a pre-task "will I fail?" check is the most reliable use.
- **"Confident or Seek Stronger"** [peer-reviewed: NeurIPS 2025; arXiv 2025-02]. The study benchmarks 8 uncertainty methods across 14 datasets, 8 small models and 2 large models for on-device-to-cloud routing. How well uncertainty tracks correctness varies by method and depends more on the specific small model and method than on the dataset. A calibration data pipeline improves routing on new datasets ([arXiv 2502.04428](https://arxiv.org/abs/2502.04428)).
  - **→ Harness:** For each on-device model, pick the uncertainty method empirically. The bench can hold the calibration set.
- **"Disagreement-Guided Weak-to-Strong Routing"** [preprint, 2026-10-15]. A label-free "model disagreement" measure computed from multiple weak-model responses and model-to-model comparison. Across agentic and single-turn tasks it outperforms methods trained to predict correctness. The abstract gives no numbers ([arXiv 2610.22245](https://arxiv.org/abs/2610.22245)).
  - **→ Harness:** For free local models, sample 2–3 candidate actions. Disagreement on the tool or its arguments is a cheap escalation trigger.
- **R2V-Agent** [preprint, 2026-05-15]. A process verifier plus a Brier-calibrated, CVaR-constrained router decides escalation per step. Results are in §2 ([arXiv 2605.16604](https://arxiv.org/abs/2605.16604)).
  - **→ Harness:** A verifier, trained or LLM-judge, scoring candidate actions is a strong trigger if we can afford it.
- **Gemini CLI loop detection** [vendor source code, main branch, retrieved 2026-12-04].
  - Repeated tool calls: each call is keyed by a hash of the tool name and JSON arguments. A loop is flagged when a cycle of length 1–5 repeats 5 times (`TOOL_CALL_LOOP_THRESHOLD = 5`).
  - Content chanting: a 50-character chunk repeated 10 times with an average spacing of 250 characters or less. This check is skipped inside code blocks.
  - LLM-based check: runs after 30 turns, then every 5–15 turns (adaptive), reads the last 20 history entries, and needs confidence ≥ 0.9 plus a confirming double-check model.
  - Detection is reported as an event, and a recovery turn can follow.
  - Source: [gemini-cli loopDetectionService.ts](https://raw.githubusercontent.com/google-gemini/gemini-cli/main/packages/core/src/services/loopDetectionService.ts).
  - **→ Harness:** Port the two cheap detectors (repeated tool calls, repeated text) directly into the Go loop. Use detection as an escalation trigger (consult the advisor or hand off) rather than only a hard stop.
- **Field evidence that cheap executors get stuck** [vendor blog]. Amp's Haiku-based rush "made more mistakes and required more attempts" ([Amp rush 2.0](https://ampcode.com/news/rush-2.0)). Cognition found the weak primary capped quality ([Cognition 2026](https://cognition.com/blog/multi-agents-working)).
  - **→ Harness:** Expect cheap models to hit stall states often. Stall-triggered consults (ARIA's "Stall" contact point) will fire frequently and must be budget-capped.
- **Executor-decided consultation** [vendor blog, 2026-04-09]. In Anthropic's advisor tool the executor decides when to call. Anthropic says Sonnet and Haiku know when to invoke it but gives no precision or recall data ([Anthropic](https://claude.com/blog/the-advisor-strategy)).
  - **→ Harness:** Let the model ask, but add harness-side triggers. ARIA's LLM-router baseline under-consulted at 0.41–0.61 calls per episode.

### Inferences
- A practical trigger set for our loop, ordered by cost:
  1. Hard triggers: repeated identical tool calls (5 in a row or a short cycle), repeated text, N consecutive tool errors or non-zero exits, failing tests after an edit, schema-invalid tool calls, no file or state change for N turns.
  2. Phase gate: always run a strong pre-delivery review for cheap executors on state-changing tasks.
  3. Risk gate: state-changing or destructive tools, or tainted data crossing a boundary. The approvals and taint machinery already classifies these.
  4. Soft triggers: disagreement across K samples (free on device), and the model's own consult request.
  5. A learned gate (logistic, over the features above) once the session record holds enough labeled runs.
- Self-assessment should be one input, never the only gate, and should get less weight later in a run.
- Thresholds must be per model. The 50-task bench should record each model's escalation precision, recall and calibration alongside its guided/lean setting.

### Gaps
- No public precision or recall figures for executor-initiated consults (Anthropic's advisor tool).
- AUROC and ECE numbers for verbalized vs log-prob vs sampling signals across small agent models were not retrieved from the agent UQ study.
- I found no published thresholds from OpenHands' stuck detector or Claude Code, and no evaluation of how loop-triggered escalation affects success.

## 5. Heterogeneous teams and mixture-of-agents on agent tasks: what is the evidence?

### Takeaway
Mixing models helps when it adds a strong or differently-failing model at a selection, review or orchestration point. Examples are heterogeneous patch generation with test-based selection (Trae Agent), cross-family writer/reviewer pairs (Amp's dial, Cognition), and heterogeneous role assignment in fixed workflows (X-MAS, UniMASO). Naive mixtures that average in weaker models hurt: Self-MoA beats mixed MoA, and quality matters more than diversity. Direct evidence on long-horizon agent benchmarks is thin and comes mostly from coding ensembles and vendor practice.

### Cited Findings
- **Mixture-of-Agents** [preprint 2024-06; background]. Layered proposers plus an aggregator, using only open-source models, scored 65.1% on AlpacaEval 2.0 against GPT-4o's 57.5% ([arXiv 2406.04692](https://arxiv.org/abs/2406.04692)).
  - **→ Harness:** Chat-quality background only.
- **"Rethinking Mixture-of-Agents" (Self-MoA)** [preprint 2025-02, Princeton]. Aggregating six samples from one top model beats mixed-model MoA by 6.6 points on AlpacaEval 2.0. "MoA performance is rather sensitive to the quality", and mixing lowers average quality. Even in a constructed task where each model excels at one subtask, mixed MoA won by only 0.17–0.35%. A sequential variant, Self-MoA-Seq, aggregates many outputs over rounds ([arXiv 2502.00674](https://arxiv.org/abs/2502.00674)).
  - **→ Harness:** Don't ensemble several weak cheap models for one decision. Sample the best available model several times, or escalate.
- **X-MAS** [preprint 2025-05]. X-MAS-Bench covers 27 LLMs, 5 domains, 21 test sets and 1.7M evaluations. Swapping homogeneous agents for the best model per function gave up to +8.4% on MATH (chatbot-only) and +47% on AIME (mixed chatbot and reasoner), across 4 multi-agent methods without redesign ([arXiv 2505.16997](https://arxiv.org/abs/2505.16997)).
  - **→ Harness:** Per-role assignment is the useful kind of heterogeneity. The bench should score models per role (explore, edit, review), not only overall.
- **Trae Agent (ByteDance)** [preprint 2025-07]. Generates candidate patches, prunes them with regression tests, then selects one. It reached 75.20% Pass@1 on SWE-bench Verified (#1 at the time) and averaged +10.22% over four ensemble baselines. An earlier pipeline used Claude 3.7 Sonnet, Gemini 2.5 Pro and o4-mini as diverse generators (70.6%). Third-party summaries note high cost and latency ([arXiv 2507.23370](https://arxiv.org/abs/2507.23370); [ByteDance SE blog](https://se-research.bytedance.com/blogs/trae-on-swe-bench-verified-71)).
  - **→ Harness:** Heterogeneous generation needs a cheap, reliable selector, such as tests, to pay off. It multiplies cost, so it suits only high-value tasks.
- **Cross-family writer/reviewer in production** [vendor blogs, 2026].
  - Amp's top tiers pair Claude Fable 5 with GPT-5.6 Sol, one writing and the other reviewing ([Amp: the dial](https://ampcode.com/news/the-dial)).
  - Cognition runs Claude and GPT together and routes sub-tasks (debugging, visual reasoning, test writing) to the best-suited model ([Cognition 2026](https://cognition.com/blog/multi-agents-working)).
  - **→ Harness:** A reviewer from a different family than the executor is a cheap way to decorrelate failures, for example an open-weight executor reviewed by a frontier model from another lab.
- **Correlated failures limit redundancy** [preprint, 2026-10-05]. Parallel sampling beats one agent thinking longer only when samples' shared-failure rate is lower than the single agent's error rate ([arXiv 2610.06069](https://arxiv.org/abs/2610.06069)).
  - **→ Harness:** Diversity across model families is what makes a second opinion worth paying for.
- **UniMASO** [preprint, 2026-10-22], 85.2% cost cut with a slightly higher score, and **ToolOrchestra** [preprint 2025-11], an 8B orchestrator over a mixed pool of tools and models, are further examples. Numbers are in §2–§3 ([arXiv 2610.31743](https://arxiv.org/abs/2610.31743); [arXiv 2511.21689](https://arxiv.org/abs/2511.21689)).
  - **→ Harness:** Heterogeneous assignment by role is supported. Heterogeneous voting is not.

### Inferences
- The useful heterogeneity for our harness is structural: a cheap writer plus a strong cross-family reviewer or advisor, or per-role model assignment. Averaging several cheap models is not.
- Test-based selection is the most reliable aggregator on coding tasks, and it is a natural "verification evidence" signal for escalation (§4).

### Gaps
- I found no controlled study of mixture-of-agents or heterogeneous teams on long-horizon agent benchmarks (SWE-bench, Terminal-Bench, τ²) at matched cost. The positive results are on math or chat (X-MAS, MoA), or are unmatched-cost ensembles (Trae).

## 6. What does switching models mid-trajectory cost, and how do harnesses handle it?

### Takeaway
A mid-trajectory switch has three costs:
- **The prompt cache.** Each model has its own cache, so the switch re-bills the whole context at the new model's cache-write price.
- **Reasoning state.** Thinking or reasoning items from another model are dropped.
- **Context transfer.** Handing off full history is lossless but expensive to prefill; a summary is cheaper but lossy.

Near a long context, switching to a cheaper model can cost more than staying on the expensive one, as Anthropic's own example shows. Harnesses avoid main-loop switches. They switch at agent boundaries instead: sub-agents with handoff messages, forks that share the cache, a server-side advisor, new threads via "handoff", or a single one-way handoff with full history.

### Cited Findings
- **Per-model caches** [vendor docs, current]. Claude Code: "Each model has its own cache. Switching with /model means the next request reads the entire conversation history with no cache hits, even though the content is identical." Claude Code asks for confirmation before a switch while the cache is warm.
  - `opusplan` toggles start a fresh cache.
  - On most models, effort changes and fast-mode toggles also break the cache.
  - The advisor tool's definition sits after the cache breakpoint, so toggling `/advisor` keeps the cached prefix.
  - Sub-agents build their own caches (5-minute TTL by default). Forks read the parent's cache.
  - Source: [Claude Code prompt caching](https://code.claude.com/docs/en/prompt-caching).
  - **→ Harness:** Treat model, effort and mode as fixed for the life of one agent context. Put any optional consult tool definition after the cache breakpoint, or always include it.
- **Anthropic's worked example** [vendor blog, 2026-04-30].
  - "Prompt caches are unique to models", so "if you're 100k tokens into a conversation with Opus and want to ask a question that is fairly easy to answer, it would actually be more expensive to switch to Haiku than to have Opus answer, because we would need to rebuild the prompt cache for Haiku."
  - "If you need to switch models, the best way to do it is with subagents", where Opus prepares a "hand-off" message for the other model. Claude Code's Explore agents did this with Haiku.
  - Plan mode is implemented as tools (EnterPlanMode/ExitPlanMode) so that tool definitions never change. Compaction reuses the parent's exact prefix and gets a "cache hit at one tenth the price".
  - Anthropic alerts on, and declares incidents (SEVs) for, low cache hit rates.
  - Source: [Anthropic: Prompt caching is everything](https://claude.dev/blog/lessons-from-building-claude-code-prompt-caching-is-everything/).
  - **→ Harness:** The cheap model should get its own sub-agent context with a strong-model-written brief. Never switch the main loop's model to save money on one turn.
- **Cache pricing** [vendor docs, current]. "Cache write tokens with a 5-minute TTL are 1.25 times the base input tokens price", 1-hour writes are 2×, and cache reads are 0.1×. Reads are cheaper still for Opus 5.5 and Sonnet 5.5 (0.05×) and for Fable/Mythos 5.1–5.2 (0.025×). Changing the thinking configuration or effort can invalidate cached message blocks ([Anthropic prompt caching](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)).
  - **→ Harness:** Cheaper cache reads on frontier models raise the bar for switching away mid-run. See the arithmetic under Inferences.
- **Reasoning continuity** [vendor docs, current]. Anthropic: a thinking block is usable only if the current model can read it. Otherwise the API drops it silently, and cross-model compatibility is limited (versions of the docs disagree on the exact table). A prefix change can drop that block and every later thinking block ([Anthropic preserved thinking](https://platform.claude.com/docs/en/build-with-claude/preserved-thinking)). OpenAI's newer models likewise drop reasoning items that follow a prefix change ([OpenAI: keep prefix unchanged](https://developers.openai.com/api/docs/guides/keep-prefix-unchanged)).
  - **→ Harness:** A handoff loses the previous model's private reasoning. Handoff briefs must state the decisions and the reasons for them explicitly.
- **Routers and caches** [vendor blog, 2026-10-02]. OpenRouter lists cache rebuilds on model switches as a reason routers can do worse than a single model ([OpenRouter](https://openrouter.ai/blog/announcements/model-router-benchmarks/)). Google's 2026-11-03 post advises keeping long, context-heavy turns on one model so caching works, and says caching cuts resend costs by 75–90% ([Google](https://developers.googleblog.com/en/cost-per-task-using-cheap-classifiers-to-route-across-gemini-models-and-thinking-levels/)).
  - **→ Harness:** Two vendors independently say the same thing as Anthropic.
- **Context-transfer methods measured** [preprint, 2026-10-25]. AgentBaton transfers either the full prior history in context (roles, responses, tool calls and outputs, with reasoning omitted) or a `.jsonl` log the receiving model reads with shell commands. The receiving model inherits the workspace. Full-history transfer "increases the prefill sequence length at handoff". Summaries were not tested, but its one-way handoffs still cut cost by 65.9% on average ([arXiv 2610.35959 HTML](https://arxiv.org/html/2610.35959v1)).
  - **→ Harness:** A one-time cache rebuild is affordable when the rest of the run moves to a much cheaper model. The log-file option fits our append-only session record: the cheap model can read the record instead of having it pasted in.
- **Advisor context** [preprint 2026-10-09; vendor blog 2026-04-22]. ARIA's advisor receives the task and the full trajectory without summarization ([arXiv 2610.13870 HTML](https://arxiv.org/html/2610.13870v1)). Cognition shares "a fork of the full context" with the smart model as the 80/20 solution, but gives its reviewer no shared context at all ([Cognition 2026](https://cognition.com/blog/multi-agents-working)).
  - **→ Harness:** Use two context policies: advisors get the full fork, reviewers get only the diff and the task.
- **Handoff instead of compaction**.
  - Amp replaced compaction with "handoff": a new thread built from the old one, with a stated goal and context the user can review. This is reported by Tessl, a secondary source, on 2025-11-14 ([Tessl](https://tessl.io/blog/amp-retires-compaction-for-a-cleaner-handoff-in-the-coding-agent-context-race)).
  - The Pi coding agent ships an example `/handoff <goal>` extension: "Instead of compacting (which is lossy), handoff extracts what matters for your next task and creates a new session with a generated prompt". The generated prompt has Context and Task sections and lists relevant files, decisions and findings. It uses the current model and offers no model choice for the new session ([pi-coding-agent example](https://app.unpkg.com/@mariozechner/pi-coding-agent@0.73.1/files/examples/extensions/handoff.ts)).
  - **→ Harness:** Our Pi-derived loop can reuse this design as the model-switch mechanism by adding a model or profile parameter to the new session. The append-only record links parent and child sessions.
- **Handoff tax** [preprint, 2026-10-05]. Compressing information between agents costs accuracy, and decomposition pays only once the context degradation it avoids exceeds that loss ([arXiv 2610.06069](https://arxiv.org/abs/2610.06069)).
  - **→ Harness:** Prefer full-history or log-file handoffs for coding. Use summaries only at natural task boundaries.

### Inferences
- **When a mid-run switch pays off** (my arithmetic, using the multipliers above; input prefix only).
  - Definitions: prefix L tokens, old model input price o, new model input price n. Staying costs about r_o·o·L per turn on the prefix, where r_o is the old model's cache-read multiplier (0.1, or 0.05 for Opus/Sonnet 5.5). Switching costs 1.25·n·L on the first turn (5-minute write), then 0.1·n·L per turn.
  - The switch turn is cheaper only if n/o < r_o/1.25: the new model must be more than 12.5× cheaper per input token, or more than 25× cheaper when leaving a 0.05× reader such as Opus/Sonnet 5.5. With 1-hour writes (2×) the thresholds are 20× and 40×.
  - A 5×-cheaper model pays back the extra switch cost after about 2 more turns from a 0.1× reader, or about 7 more turns from a 0.05× reader.
  - A 20–50×-cheaper open-weight model pays back almost at once.
  - All of this assumes the cheap model needs no extra turns, which Amp's experience contradicts.
  - So: short detours to a modestly cheaper model don't pay. One-way handoffs to much cheaper models for the remainder of a run can pay, as AgentBaton found.
- On-device models have zero dollar cost but must prefill the transferred context locally. Moving 50–100k tokens onto a phone may be slow. A log-file handoff, where the model reads only what it needs, or a short brief is likely better there. This is unmeasured; see Gaps.
- Recommended mechanics:
  - Keep one model per agent context.
  - Switch models only by spawning a sub-agent (a brief written by the strong model), forking a same-model side call (to share the cache), or a one-way handoff with full history or a log file.
  - Show cache-hit rate and "cost of switching now" in the meter.
  - Keep the system prompt and tool list byte-stable, as Claude Code does by making plan mode a tool, so mode changes don't break the cache.
- The advisor's own context should be append-only across consults, a persistent "advisor view" of the transcript, so repeated consults read their prefix from cache. This is untested, and it depends on the provider's cache TTL: use 1-hour TTL if consults are far apart.

### Gaps
- No measurements of summary-based vs full-history vs log-file handoff quality for agent tasks. AgentBaton tested only the latter two, and its paper doesn't break out the cache cost.
- No data on prefill latency or energy for long handoffs onto phone-class on-device models.
- No sources found on how subscription-backed access (ChatGPT, Grok logins) meters cached vs uncached context against quota, or whether caches persist there.
- Whether the Anthropic advisor reads the executor's context at full Opus input rates or from cache is not stated.

## 7. Which changes should our harness make first? (ranked, with expected impact and strength of evidence)

### Takeaway
The highest-value changes keep each agent context on one model and add strong-model help at a few gates. The top two are a capped, read-only advisor consult for cheap executors and a pre-delivery cross-model review. Third are escalation triggers built from execution evidence rather than self-confidence, with per-model calibration on the existing bench. A one-way strong-to-cheap handoff for long coding runs and cheap read-only sub-agents add large savings. Per-request learned routers and parallel cheap writers should be avoided.

### Cited Findings
1. **Add an advisor consult tool for cheap executors.**
   - What: a strong model, read-only, receiving a fork of the full context and returning short advice (≤700 tokens), capped per run (3–4), triggered by the model and by harness gates.
   - Bill it as its own meter line, and tie the consult price λ to budget left.
   - Expected impact: high. +21.5 pp on BrowseComp for Haiku; 44–81% of the gap recovered at 35–48% of strong-only cost.
   - Evidence: moderate. One vendor study and one controlled preprint, plus production adoption by Amp and Cognition. Weak primaries cap the gains.
   - Sources: [Anthropic](https://claude.com/blog/the-advisor-strategy); [ARIA](https://arxiv.org/abs/2610.13870); [Amp](https://ampcode.com/news/the-dial); [Cognition](https://cognition.com/blog/multi-agents-working).
2. **Add a pre-delivery review gate by a strong or other-family model with clean context.**
   - What: the reviewer sees the diff and task only. There is one writer, and the writer filters findings by the user's instructions.
   - Expected impact: high on quality at small cost. Devin Review finds about 2 bugs per PR, 58% severe, and ARIA's strongest effects were at delivery gates.
   - Evidence: moderate (vendor data plus one preprint).
   - Sources: [Cognition](https://cognition.com/blog/multi-agents-working); [ARIA HTML](https://arxiv.org/html/2610.13870v1); [Amp rush 2.0](https://ampcode.com/news/rush-2.0).
3. **Build escalation triggers from execution evidence, not self-confidence.**
   - What: repeated-call and repeated-text detectors (Gemini CLI thresholds), consecutive tool errors, non-zero exits or failing tests, stalls, schema-invalid calls, risk or taint class, and K-sample disagreement for local models. Later, add a logistic gate over these features, calibrated per model on the bench.
   - Expected impact: high. These triggers enable items 1, 5 and 8; in StepGate's ablations, gates with several feature families reached AUROC 0.83–0.89 against 0.565 for token uncertainty alone.
   - Evidence: moderate (several 2026 preprints agree, plus production code).
   - Sources: [StepGate](https://arxiv.org/html/2610.07816); [UQ for agents](https://arxiv.org/abs/2609.07395); [Act or Escalate](https://arxiv.org/abs/2604.08588); [Gemini CLI source](https://raw.githubusercontent.com/google-gemini/gemini-cli/main/packages/core/src/services/loopDetectionService.ts).
4. **Keep one model per agent context, and switch only at agent boundaries.**
   - What: switch via a sub-agent with a strong-written brief, a same-model fork that shares the cache, or a Pi-style `/handoff` extended with a model and profile parameter. Keep the system prompt and tools byte-stable. Add cache-hit rate and the projected cost of switching to the meter.
   - Expected impact: medium-high. Avoids hidden cost regressions; a mid-run switch to a modestly cheaper model can cost more than staying.
   - Evidence: strong for the cost mechanics (documented pricing and vendor docs from three providers); weak for the quality of handoff formats.
   - Sources: [Claude Code caching](https://code.claude.com/docs/en/prompt-caching); [Anthropic blog](https://claude.dev/blog/lessons-from-building-claude-code-prompt-caching-is-everything/); [Anthropic pricing](https://platform.claude.com/docs/en/build-with-claude/prompt-caching); [OpenRouter](https://openrouter.ai/blog/announcements/model-router-benchmarks/); [Pi handoff](https://app.unpkg.com/@mariozechner/pi-coding-agent@0.73.1/files/examples/extensions/handoff.ts).
5. **Start strong and hand off once to a cheap model for long coding runs.**
   - What: hand off once a working artifact exists, has test feedback, and the remaining work is localized. Transfer full history or the session-record log, never hand off cheap-to-strong as the main path, and keep the strong model as advisor after the handoff.
   - Expected impact: high on cost. 45–85% cheaper per pair, with accuracy kept or improved in most pairs, though some pairs lose up to 11.6% relative.
   - Evidence: moderate-weak. One preprint covering 11 pairs and 2 benchmarks, consistent with Cognition's "the primary sets the ceiling".
   - Sources: [AgentBaton](https://arxiv.org/html/2610.35959v1); [Cognition](https://cognition.com/blog/multi-agents-working).
6. **Use cheap, fast models for read-only sub-agents.**
   - What: search, grep, fetch, summarize, and extract from large files, with parallel tool calls and condensed reports. On phones, the free local model reads local content and sends compact results (Minions-style), only for models of 3B or more.
   - Expected impact: medium. Retrieval runs an order of magnitude faster; MinionS keeps 97.9% of quality at 18% of cloud cost.
   - Evidence: moderate (a peer-reviewed paper plus vendor data), but Claude Code moved Explore back to the parent model, so verify on the bench.
   - Sources: [SWE-grep](https://cognition.ai/blog/swe-grep); [Minions](https://arxiv.org/abs/2502.15964); [Claude Code sub-agents](https://code.claude.com/docs/en/sub-agents).
7. **Use a static per-role or per-task-type model table per profile, chosen from bench results, instead of a learned or commercial router.**
   - What: route only short standalone calls (titles, summaries, classification) per request, and never per turn inside a long context.
   - Expected impact: medium. A static table answered 262 vs 245 of 294 questions at 57% lower cost.
   - Evidence: moderate. LLMRouterBench found learned and commercial routers don't reliably beat simple baselines, and query-level routers did poorly on agent benchmarks.
   - Sources: [Task-type gap](https://arxiv.org/abs/2608.23023); [LLMRouterBench](https://arxiv.org/abs/2601.07206); [ARIA baselines](https://arxiv.org/html/2610.13870v1); [Google](https://developers.googleblog.com/en/cost-per-task-using-cheap-classifiers-to-route-across-gemini-models-and-thinking-levels/).
8. **Use step-level escalation for on-device executors.**
   - What: the local model proposes each action, a gate scores it, and only risky or uncertain steps go to the cloud. The local model stays the actor, so its context stays on the device and taint rules apply to what is sent.
   - Expected impact: medium. In StepGate's simulation, 69.0% vs 48.0% local-only at 30% cloud actions; R2V raised TextWorld from 64.6% to 98.2% at 41.7% escalation.
   - Evidence: weak-moderate (a workshop paper and a preprint, simulated pairs, small test sets).
   - Sources: [StepGate](https://arxiv.org/abs/2610.07816); [R2V-Agent](https://arxiv.org/abs/2605.16604).
9. **Restrict multi-agent fan-out to decomposable read or research tasks, with one writer.**
   - What: compare single and multi-agent at equal tokens and dollars from our own meter. Don't let agents invent topologies.
   - Expected impact: avoids losses of 39–70% on sequential tasks and up to 10x cost bloat.
   - Evidence: strong-moderate (several independent 2025–2026 studies agree).
   - Sources: [Kim et al.](https://arxiv.org/abs/2512.08296); [Tran & Kiela](https://arxiv.org/abs/2604.02460); [Illusion of MAS advantage](https://arxiv.org/abs/2606.13003); [MAST](https://arxiv.org/abs/2503.13657).
10. **Extend the 50-task bench to measure collaboration.**
    - What: per-model escalation calibration, consult precision and recall, the quality of each executor/advisor pair, and handoff pair results. Pair effects are large: −11.6% to +13.1% relative for the same method in AgentBaton.
    - Expected impact: enabling, needed to set items 1–8 safely.
    - Evidence: moderate. Escalation thresholds are model-specific and not predicted by scale, and pair variance is large.
    - Sources: [Act or Escalate](https://arxiv.org/abs/2604.08588); [Confident or Seek Stronger](https://arxiv.org/abs/2502.04428); [AgentBaton](https://arxiv.org/html/2610.35959v1).

### Inferences
- Items 1–4 fit the current architecture with little new machinery:
  - A consult tool is a tool call backed by a sub-agent with its own model.
  - Gates read state the loop already records (tool errors, approvals, taint, turn count).
  - Cache hit rate is one more meter field.
- Item 5 needs a handoff detector. A first version can be rule-based (tests ran, an artifact exists, failures are localized) before training anything.
- A plan-only split (strong planner, cheap executor) and multi-model voting rank low on current evidence. ARIA's plan-only arm added little, and Self-MoA beat mixed MoA.

### Gaps
- Most 2026 numbers come from single preprints or vendor blogs with one model family or one model pair. Expect smaller effects with our model mix (open-weight remote, small API, on-device, and subscription-backed models).
- No source measured these patterns with subscription-backed models (quota rather than dollars) or with phone-class on-device executors in real conditions.
