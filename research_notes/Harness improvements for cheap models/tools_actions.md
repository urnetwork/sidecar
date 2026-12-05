# Tool and action-interface design for LLM agent harnesses: evidence for cheap models (2025–2026)

Conventions. Dates are publication or arXiv submission dates. Source labels: **[peer-reviewed]** (conference or journal), **[workshop]**, **[preprint]** (arXiv, not reviewed), **[vendor blog]** (results published by the company selling the product or model), **[practitioner]** (independent blog), **[search excerpt]** (seen only in search snippets, not read in full). Each "→ Us:" line gives the implication for our Go harness (Pi-style loop; guided and lean modes per model from the Freehand paper, arXiv 2612.02442; 50-task bench) and for cheap models. Research date: 2026-12-04.

## 1. Which tool-interface choices most change success (ACI design, descriptions, error messages, truncation and pagination, edit guardrails)?

### Takeaway
The best-measured levers change what the agent sees after a call. They include windowed views, truncation notices that say how to narrow the query, short result formats, and error messages that list the valid alternatives. All of them help weaker models most. Rewriting tool descriptions helps only a little and not reliably (median +5.85 pp, with regressions in 17% of cases). Declaring return shapes, though, moved weak open models by 23–40 points in code mode. For frontier models, swapping the whole harness moved average success by only about ±1 point, which is within noise. The effect shows up mainly in cost.

### Cited Findings
- **SWE-agent ACI ablations** (May 2024, NeurIPS 2024) **[peer-reviewed; background]**. GPT-4 Turbo on SWE-bench Lite (300 tasks, single runs). The default scored 18.0% resolved. Variants: edit without the lint guard 15.0% (−3.0); no edit command 10.3% (−7.7); a 30-line file viewer 14.3% and the full file 12.7%, against 18.0% for a 100-line window; iterative search 12.0% and no search 15.7%, against 18.0% for summarized search; full history 15.0%, against 18.0% for the last 5 observations; no demonstration 16.3%. — [SWE-agent paper](https://arxiv.org/html/2405.15793)
  → Us: windowed reads, a lint or parse gate on edits, and summarized search were each worth 3–6 points to a 2024 frontier model. Today's cheap models are near that level, so these guardrails likely matter more for them. Each delta is only 9–23 tasks out of 300.
- **Anthropic, "Writing effective tools for agents"** (Sep 11, 2025) **[vendor blog]**.
  - A concise response format used 72 tokens against 206 for a detailed one (about ⅓). Claude Code caps tool responses at 25,000 tokens by default.
  - It recommends pagination, range selection, filtering, or truncation with sensible defaults, and truncation messages that steer the agent toward targeted searches.
  - It recommends actionable error messages instead of opaque codes or tracebacks, and merging chained operations into one tool (e.g., `schedule_event` instead of `list_users` + `list_events` + `create_event`).
  - On namespacing, prefix versus suffix "varies by LLM".
  - Replacing UUIDs with names or 0-indexed IDs "significantly improved" retrieval precision by reducing hallucinations. No numbers are given for this, or for the held-out gains from Claude-optimized tools, which appear only in charts.
  — [Anthropic](https://www.anthropic.com/engineering/writing-tools-for-agents)
  → Us: add a verbosity enum and a per-result token cap to high-volume tools. Replace opaque IDs with short readable or index IDs, which cheap models should copy more reliably (inference).
- **TurnCost** (Oct 10, 2026) **[preprint]**. The data is 600 public trajectories (nvidia/Open-SWE-Traces): OpenHands and SWE-agent × Qwen3.5-122B-A10B and MiniMax-M2.5.
  - Truncation markers appeared in 518 of 56,164 observations (0.92%), touching 367 of 600 trajectories.
  - After *guided* truncation (468 cases, with recovery advice such as narrowing with `grep -n`), 76.9% of next actions narrowed the query and 0.2% ended the trajectory. After *bare* truncation (50 cases), only 44.0% narrowed.
  - Median observations were 118–286 tokens. In the paper's words, truncation "caps the tail, it does not set the median. What sets the median is the design of the agent–computer interface."
  - Turn count explains 84% of the variance in log trajectory cost; mean observation size explains 4%. 98.6% of input tokens were prefix-cache hits, and flat pricing overstates loop cost about 7×.
  - The authors note the traces do not show whether the cut content was later recovered.
  — [TurnCost](https://arxiv.org/html/2610.15093v1)
  → Us: every truncation notice should say how to get the rest (offset/limit, a grep pattern, a page token). Cutting turns saves more than shrinking outputs, and a stable session prefix keeps caching effective. The bare-truncation sample is small (n=50).
- **Toolathlon** (Oct 2025) **[preprint; search excerpt]**: overlong tool outputs occurred in about 15–35% of trajectories, depending on the model, and most models' success fell when they hit one. — [Toolathlon](https://arxiv.org/pdf/2510.25726)
  → Us: a hard per-result cap with recovery guidance is cheap insurance. Small-context phone models are the most exposed.
- **Structured feedback in a repair loop** (Jul 15, 2026) **[preprint]**. TextWorld, 50 paired games, 4 model calls per game.
  - Feedback giving the failure location, the observed value and the admissible alternatives raised terminal success from 14/50 to 36/50 for Qwen2.5-Coder-14B, and from 8/50 to 29/50 for Llama-3.1-8B.
  - Location plus observed value alone stayed near the raw-diagnostic baseline. Most of the gain came from listing admissible alternatives.
  - Prose and JSON with the same content performed about the same.
  — [Ray & Goyal](https://arxiv.org/abs/2607.14167)
  → Us: tool errors should list the valid choices: existing tool names, allowed enum values, nearest matching paths, valid line ranges. The change is cheap and the reported gains for 8–14B models are large, but it has not been shown on coding tasks.
- **"MCP Tool Descriptions Are Smelly!"** (Feb 16, 2026; v3 May 31, 2026) **[preprint]**.
  - Of 856 tools on 103 MCP servers, 97.1% of descriptions have at least one "smell", and 56% do not state their purpose clearly.
  - LLM-augmented descriptions raised task success by a median 5.85 pp and partial goal completion by 15.12%. They also raised execution steps by 67.46%, and results regressed in 16.67% of cases.
  - Compact variants kept most of the reliability with less token overhead.
  — [Hasan et al.](https://arxiv.org/abs/2602.14878)
  → Us: rewrite descriptions purpose-first and compact, then A/B them per model in the bench. Longer is not reliably better and can cost extra turns.
- **"From Docs to Descriptions"** (Feb 2026) **[preprint; search excerpt]**: of 10,831 MCP servers, 73% repeat tool names, 3,449 have wrong parameter meanings, and 3,093 lack return-value descriptions. — [arXiv 2602.18914](https://arxiv.org/abs/2602.18914v1)
  → Us: imported third-party MCP tools will mostly need cleanup and namespacing before cheap models see them.
- **Return-shape hints** (Nov 14, 2026) **[preprint]**. Code mode with local open-weight models, 119 test instances, mock tools.
  - Removing the declared return shapes from tool stubs dropped success from 0.555 to 0.160 (−39.5 points) for Nemotron-3-Nano-30B-A3B and from 0.891 to 0.664 (−22.7) for Gemma-4-26B-A4B.
  - Qwen3.8-27B lost 1.7 points, which was not significant.
  - The hints were hand-written and tuned on development data.
  — [Beyond Plain MCP](https://arxiv.org/html/2611.19123v1)
  → Us: declare an output schema (return shape) for every typed tool, phones included. Weaker models gain the most.
- **Anthropic "Tool Use Examples"** (Nov 24, 2025) **[vendor blog]**: adding `input_examples` raised complex-parameter handling from 72% to 90% in internal tests. It recommends 1–5 realistic examples per tool where the schema alone is ambiguous, and none for simple tools. — [Anthropic](https://www.anthropic.com/engineering/advanced-tool-use)
  → Us: attach 1–3 examples to the few tools with nested or interdependent parameters. If tools load on demand, the examples cost context only when used.
- **Effect-typed tool declarations** (Oct 26, 2026) **[preprint; needs training]**. Each tool declares its effect, idempotence and read/write resources.
  - Training Qwen3-4B (LoRA) on these declarations raised in-distribution success from 53% to 99%, held-out from 52% to 81%, and unseen-domain from 74% to 83%, with about ⅓ the output tokens.
  - BFCL multi-turn rose from 21.9 to 26.6.
  — [Kovalenko & Redchych](https://arxiv.org/abs/2610.35981)
  → Us: the declarations are harness metadata we could add now, and they also serve approvals and taint tracking. The big gains needed fine-tuning, so don't expect them from prompting alone.
- **OpenAI GPT-4.1 prompting guide** (published with GPT-4.1, Apr 2025; the page is undated and now archived) **[vendor]**.
  - Passing tools through the API `tools` field gave +2% on SWE-bench Verified over injecting the schemas into the system prompt.
  - Three agent reminders (persistence; "use tools, don't guess"; optional planning) raised the internal SWE-bench Verified score by "close to 20%". Induced planning alone added 4%.
  — [OpenAI cookbook](https://developers.openai.com/cookbook/examples/gpt4-1_prompting_guide)
  → Us: supports keeping reminders in guided mode for non-reasoning cheap models, and using native tool fields when the model was trained on them.
- **Harness effect isolated** (Sep 8, 2026) **[preprint]**. 256 private tasks, with 80 tasks per paired contrast.
  - A vendor-native harness versus a neutral harness on the same model: −1.25 pp for Opus 4.8 (48.8% vs 50.0%; 95% CI −10.0 to +7.5) and +1.25 pp for GPT-5.5 (CI −4.4 to +6.9).
  - Post-hoc strata differed by 9–24 pp. The neutral harness cost 1.2–1.6× as much per solved task.
  - 22 of 81 runs cancelled at the wall-clock limit had already produced a passing patch.
  — [Arjmandi](https://arxiv.org/abs/2609.11987)
  → Us: for frontier models, the harness mostly moves cost. With 50 tasks × 3 rounds, our bench can only resolve large differences (roughly 10 points). When a budget runs out, verify and keep the last passing state.
- **Pi's minimal design** (Nov 30, 2025) **[practitioner; search excerpt]**: four tools (read, write, edit, bash) and a system prompt under 1,000 tokens. — [Zechner](https://www.mariozechner.at/posts/2025-11-30-pi-coding-agent/)
  **Terminal-Bench 2.0** (Jan 2026) **[preprint; search excerpt]**: frontier models and agents resolve under 65% of tasks; smaller models score around 15%. — [arXiv 2601.11868](https://arxiv.org/html/2601.11868v1)
  → Us: a minimal tool surface is proven for frontier models. Cheap models need the interface to do more of the work, through guardrails, hints and validation.
- **SWE-bench bash-only (mini-SWE-agent)** **[search excerpt]**: Devstral Small 2 (24B, Dec 2025) scores 56.40% on SWE-bench Verified with bash alone, falling to 40.80% under SWE-ABS's stronger tests. — [SWE-ABS](https://arxiv.org/pdf/2603.00520)
  → Us: a capable ~24B open model can work with bash plus a minimal ACI in enclaves.

### Inferences
- The cheapest high-value changes are informational and don't need new tools: truncation notices with a next step, errors that list valid options, declared return shapes, readable IDs. Every study that reports results by model strength finds the largest effects in weaker models (14B/8B in the repair loop; Nemotron and Gemma for return shapes).
- Phones (typed tools, small context windows, no shell) benefit most from result-size control and return shapes, because they cannot fall back to `grep` or `head`.
- Our 50-task × 3-round bench is underpowered for 3–5-point interface effects. The paired study above needed 80 tasks per arm and still had confidence intervals of ±7–10 points. Logging well-formed-call rate, edit-apply rate and truncation-recovery rate per model gives more sensitive signals than end-to-end success.

### Gaps
- No 2025–2026 controlled ablation of a full SWE-agent-style ACI (windowed viewer, lint gate, search summaries) on small (<10B) models in coding.
- No numeric effect sizes were found for readable IDs, namespacing, or Anthropic's Claude-optimized tool descriptions; the article gives only charts.
- The Toolathlon overlong-output figures and the Terminal-Bench 2.0 small-model figure come from search excerpts.

## 2. How well do tool search, deferred loading and tool retrieval work, and how does accuracy fall with tool count for small versus frontier models?

### Takeaway
Hiding most tools and retrieving them works. Anthropic reports +25 points for Opus 4 and +8.6 points for Opus 4.5 with about 85% fewer tokens of tool definitions. GitHub reports tool coverage rising from 69% to 94.5% and +2–5 pp success with embedding-based routing done by the harness. Accuracy falls as tools grow for most models (LongFuncEval: 7%–85% drops), and more for weaker ones. For a capable model, a large tool space is mostly a token-cost problem (≈4× tokens, no change in success). Generic retrievers are poor at finding tools (nDCG@10 ≈ 34), so retrieval quality often limits large tool sets.

### Cited Findings
- **Anthropic Tool Search Tool and `defer_loading`** (Nov 24, 2025) **[vendor blog]**.
  - Five MCP servers add up to 58 tools and about 55K tokens (GitHub: 35 tools, ≈26K; Slack: 11, ≈21K).
  - With deferral, about 8.7K tokens are used before work starts instead of about 77K (85% less).
  - Accuracy on internal MCP evaluations with large tool libraries: Opus 4 rose from 49% to 74%, Opus 4.5 from 79.5% to 88.1%.
  - There are regex and BM25 search variants, and custom (e.g., embedding) search is allowed. Deferred tools do not break prompt caching.
  - It is recommended at 10 or more tools or more than 10K tokens of definitions.
  — [Anthropic](https://www.anthropic.com/engineering/advanced-tool-use)
  → Us: our lean-mode `tools_load` follows this pattern. The weaker model (Opus 4) gained about 3× more than the stronger one, so deferral helps more as capability falls, provided the model reliably searches (see section 5).
- **GitHub Copilot, "smarter with fewer tools"** (Nov 19, 2025) **[vendor blog]**.
  - The default built-in tools were cut from about 40 to 13 core tools. The rest were grouped into embedding-clustered "virtual tools".
  - Embedding-guided routing reached 94.5% Tool Use Coverage, against 87.5% for LLM-based selection and 69.0% for the static list. Online, pre-expanded tool calls rose from 19% to 72%.
  - Success rose 2–5 pp on SWE-Lancer and SWE-bench Verified (GPT-5, Sonnet 4.5). Latency fell by 400 ms on average and TTFT by 190 ms.
  — [GitHub blog](https://github.blog/ai-and-ml/github-copilot/how-were-making-github-copilot-smarter-with-fewer-tools/)
  → Us: routing done by the harness, with no model call, beat selection by the model. For cheap models, preselect tool groups from the task text before turn 1 rather than waiting for the model to call `tools_load`.
- **RAG-MCP** (May 2025) **[preprint]**: retrieving MCP servers before prompting more than tripled tool-selection accuracy (43.13% vs a 13.62% baseline) and cut prompt tokens by more than 50% in an MCP stress test. — [RAG-MCP](https://arxiv.org/abs/2505.03275)
  → Us: retrieval preselection is the cheapest lever when MCP catalogs are large.
- **LongFuncEval** (IBM, May 2025) **[preprint]**: with 128K-context models, performance dropped 7%–85% as the number of tools grew, 7%–91% as tool responses grew longer, and 13%–40% as multi-turn conversations lengthened. The size of the drop varied by model family and size. — [LongFuncEval](https://arxiv.org/abs/2505.10570v1)
  → Us: tool count, result length and history length all degrade tool calling. Guided mode (all tools up front plus a long history) is the most exposed in long sessions.
- **ToolRet** (Mar 2025; Findings of ACL 2025) **[peer-reviewed]**: 7.6k retrieval tasks over 43k tools. The best embedding model (NV-embed-v1) reached only 33.83 nDCG@10; LLM-written instructions raised the best score to 47.17 (alphaXiv listing). Training on 200k ToolRet-train examples improved retrieval and end-to-end pass rate. — [ToolRet](https://arxiv.org/abs/2503.01763v2); [ACL Anthology](https://aclanthology.org/2025.findings-acl.1258)
  → Us: don't assume a generic embedder finds the right tool. Write descriptions that say which tasks a tool is for, and measure recall@k on our own tool sets.
- **"Route, Don't Overload"** (NeurIPS 2026 workshop poster, session Dec 11, 2026) **[workshop]**. τ-bench with injected distractors up to 400 tools; four open-weight models.
  - For a capable model, giving one agent every tool left success statistically unchanged but raised raw token cost about 4×. Per-turn retrieval or prompt caching recovered most of that cost.
  - At 120 tools (airline domain, 30 tasks), subagents with per-subtask retrieval scored 0.67, against 0.28 for a single dynamic agent.
  - A control that ran the same plan in one context was equally accurate, so the gain came from decomposition plus per-subtask retrieval.
  — [NeurIPS listing](https://neurips.cc/virtual/2026/169814)
  → Us: sub-agents with per-agent tool profiles are the right shape. Give each sub-agent a retrieved tool subset for its subtask.
- **Beyond Plain MCP** (Nov 14, 2026) **[preprint]**. 12 MCP servers with up to 1,958 distractor tools; a fine-tuned 4B router preselects tools for JSON calling.
  - Nemotron-3-Nano-30B-A3B rose from 0.361 to 0.563 success, with tokens per task falling from 74.6K to 35.5K.
  - Gemma-4-26B-A4B stayed at 0.866 (16.8K → 10.4K tokens). Qwen3.8-27B went from 0.857 to 0.824 (26.6K → 15.1K).
  - A router in front of code mode was not significant (pooled over 238 instances: −0.028, +0.099, +0.109).
  — [Beyond Plain MCP](https://arxiv.org/html/2611.19123v1)
  → Us: routing helps the weakest model most. Stronger mid-size models mainly save tokens.
- **Tool-DC** (Mar 12, 2026) **[preprint]**: a training-free "Try-Check-Retry" divide-and-conquer over candidate tools gave up to +25.10% average gains on BFCL and ACEBench. A search excerpt of the paper says all models degrade as candidates grow from under 10 to 20, "especially the smaller models". — [Tool-DC](https://arxiv.org/abs/2603.11495)
  → Us: splitting a large tool list into small groups and checking the choice is a harness-side fix for cheap models.
- **MCPVerse** (Aug 22, 2025; v2 Oct 11, 2025) **[preprint]**: more than 550 real tools and an action space over 140K tokens. "Most models suffer performance degradation" with larger tool sets, but agentic models such as Claude-4-Sonnet use the bigger space to improve accuracy. — [MCPVerse](https://arxiv.org/abs/2508.16260)
  → Us: deferral can cost strong agentic models a little, which justifies setting it per model, as our modes do.
- **"Less is More"** (Nov 2024; DATE 2025) **[peer-reviewed; background]**: dynamically reducing the tools offered to edge LLMs improved success (no figure in the abstract) and cut execution time by up to 70% and power by up to 40%. — [Less is More](https://arxiv.org/abs/2411.15399)
  → Us: on phones, fewer visible tools saves battery and latency as well as accuracy.
- **Practitioner tool-count tests** **[practitioner; search excerpts]**: a six-model test found degradation starting between 25 and 50 tools. A Gemini stress test reported one model at 0% with 98 tools. — [dev.to](https://dev.to/craigtracey/we-gave-llms-150-tools-heres-what-broke-2jaj); [Fullstory](https://www.fullstory.com/blog/benchmarking-geminis-tool-calling-limits/)
  → Us: treat about 20–30 visible tools as a soft ceiling for cheap models until our bench shows otherwise.

### Inferences
- For cheap models, the evidence favors retrieval by the harness at task start and per sub-agent, with BM25 or a small embedding model over task-oriented descriptions, and `tools_load` kept as a fallback. Selection driven by the model alone is weaker (GitHub: 87.5% vs 94.5% coverage), and section 5 shows small models often fail to call tools at all.
- For frontier models with large profiles, putting all tools up front is mostly a cost problem, which prompt caching or retrieval solves. Guided mode for frontier models can keep all of a profile's tools when the profile is small (<~20 tools).
- Loaded tools should be appended after the cached prefix, not inserted into the system prompt, so caching survives. Anthropic's implementation keeps caching intact; our harness would need to do the same.

### Gaps
- No controlled study was found that isolates tool count × model size across a matched set of small and frontier models. LongFuncEval's per-model numbers were not retrieved.
- The Anthropic and GitHub evaluations are internal and contain no small-model results.
- No source measures whether small models reliably call a tool-search tool themselves, as opposed to having the harness preselect tools.

## 3. Code as action versus JSON tool calls: gains in success and tokens, and do they hold for small models?

### Takeaway
Code mode reliably cuts tokens: −37% (Anthropic PTC), −70% to −90% (open 27–30B models), and −99.9% of definition tokens for a huge API (Cloudflare). It often raises success for frontier models and for ~27–30B open models, mainly on multi-call, fan-out and filtering tasks. It is not universally better. Three of 14 models on BFCL v4 lost 20–27 points by writing literal "\n" escapes. Hugging Face recommends code agents only for 32B+ or frontier models. On SWE-style tasks, pass rates were tied across tool surfaces. No study tested code mode at 8B or below.

### Cited Findings
- **Anthropic, code execution with MCP** (Nov 4, 2025) **[vendor blog]**.
  - Tools are presented as a filesystem of TypeScript files (one file per tool) or through a `search_tools` tool with detail levels (name only, name plus description, full schema).
  - An example workflow went from 150,000 to 2,000 tokens (−98.7%). Intermediate data stays in the sandbox, and PII can be tokenized before the model sees it.
  - It requires sandboxing, resource limits and monitoring.
  — [Anthropic](https://www.anthropic.com/engineering/code-execution-with-mcp)
  → Us: fits enclaves, which already have bash with timeouts. The PII-placeholder pattern matches our taint tracking. Not available on phones (no shell).
- **Anthropic Programmatic Tool Calling** (Nov 24, 2025) **[vendor blog]**.
  - On complex research tasks, average tokens fell from 43,588 to 27,297 (−37%).
  - Internal knowledge retrieval rose from 25.6% to 28.5%, and the "GIA" benchmark (as named on the page) from 46.5% to 51.2%.
  - 20+ calls in one code block remove 19+ inference passes. It is less useful for single calls or when the model must reason over every intermediate result.
  — [Anthropic](https://www.anthropic.com/engineering/advanced-tool-use)
  → Us: the value is concentrated in fan-out and aggregation; code mode adds little for single lookups.
- **Cloudflare Code Mode MCP server** (Feb 20, 2026) **[vendor blog]**.
  - The whole Cloudflare API sits behind two tools, `search()` and `execute()`, each taking code.
  - The two tool definitions take about 1,000 tokens, against 1.17M for an equivalent native MCP server (−99.9%, measured with tiktoken; the page's meta description says "over 2 million").
  - The code runs in a V8 isolate without filesystem or environment variables, and outbound fetch is off by default.
  - It reports no accuracy data and no small-model data.
  — [Cloudflare](https://blog.cloudflare.com/code-mode-mcp/)
  A secondary write-up of Cloudflare's 2025 tests **[search excerpt]** reports 32% fewer tokens on a simple task and 81% fewer on a complex 31-event task. — [WorkOS](https://workos.com/blog/cloudflare-code-mode-cuts-token-usage-by-81)
  → Us: "search plus execute over a spec" fits any API into any context window, including small ones, but only if the model can write the code.
- **"The Bitter Lesson of Tool Calling"** (Aug 6, 2026) **[preprint]**. BFCL v4, 14 API models, programmatic tool calling (PTC) with Python stubs against JSON calling.
  - PTC matched or beat JSON on 11 of 14 models: Claude Haiku 4.5 81.9 → 85.8; GPT-5-nano 66.7 → 68.3; GPT-5.6 variants +4.2 to +10.6.
  - GPT-4o lost 26.9 points, GPT-4.1 19.8 and GPT-5.4-mini 24.3. All three wrote literal "\n" escapes that broke multiline scripts; GPT-4.1's chaining score fell from 98.1% to 40.4%.
  - PTC used about 1.5× the input tokens on chaining. The token cost crosses over near 26 parallel calls (at N=48: 5,097 tokens for JSON vs 3,535 for PTC).
  - Wall-clock time was about halved for 13 of 14 models; GPT-5 was 2.8× slower.
  - Caveats: the stubs echo their arguments, so the study measures serialization rather than real tool use, and each ablation has only 31–52 entries.
  — [Patel et al.](https://arxiv.org/html/2608.06370v1)
  → Us: before enabling code mode for a model, test it for systematic syntax failures. A harness fix (asking for code in a fenced block instead of inside a JSON string, or unescaping a one-line script with literal "\n") might recover most of the loss (inference, untested).
- **Beyond Plain MCP** (Nov 14, 2026) **[preprint]**. Local quantized open-weight models; code mode against plain MCP.
  - Qwen3.8-27B: 0.857 → 0.992 success, with tokens per task falling from 26.6K to 4.4K.
  - Gemma-4-26B-A4B: 0.866 → 0.891 (16.8K → 5.1K tokens; not significant).
  - Nemotron-3-Nano-30B-A3B: 0.361 → 0.555 (74.6K → 7.6K tokens).
  - Tokens fell 70–90%, and return-shape hints were worth up to 39.5 points.
  - Limits: synthetic mock tools, 21 task families, and single runs at temperature 0 with thinking disabled.
  — [Rai](https://arxiv.org/html/2611.19123v1)
  → Us: the best evidence that code mode holds for cheap ~30B open models. Nothing at 8B or below was tested.
- **Restricting a coding agent to `execute_code`** (Jul 12, 2026; KDD 2026 SE 3.0 workshop, non-archival) **[workshop]**. Claude Code and Codex CLI on synthetic computation tasks and SWE-bench Mini.
  - Pass rates were statistically tied across baseline, bash-only and code-only.
  - Code-only was cheaper or tied in 3 of 4 cells. In the SWE-bench/Claude cell, it cost 14.4% more (not significant).
  — [Yang et al.](https://arxiv.org/abs/2607.10569)
  → Us: for frontier coding, code-only does not raise success, so choose the tool surface on cost.
- **Hugging Face structured CodeAgent** (May 28, 2025) **[vendor blog]**.
  - Generating `{thoughts, code}` JSON under structured generation beat the plain CodeAgent by 2–7 points on average for capable models.
  - A first-call parsing error (2.4% of traces) cut success from 51.3% to 42.3% and raised average steps from 3.18 to 4.63.
  - It recommends code agents for 32B+ or frontier models and alternatives for smaller models that struggle with structure (its example: Mistral-7B producing malformed Python inside JSON).
  — [Hugging Face](https://huggingface.co/blog/structured-codeagent)
  → Us: keep typed JSON tools for 8B and below, including phones. Enable code mode only above a capability threshold that the bench measures.
- **CodeAct** (Feb 2024; ICML 2024) **[peer-reviewed; background; search excerpt]**: code actions matched or beat text and JSON actions for most models, with larger gains for open-source models. JSON was consistently the weakest format for open-source models. — [CodeAct](https://arxiv.org/pdf/2402.01030)
  → Us: older evidence that open models benefit from code actions. The 2025–2026 data above limits this to models of roughly 27B and up.
- **Third-party "16-tool crossover" benchmark** (Towards Data Science, 2026) **[secondary; page blocked (403); search excerpt]**: code mode was 120× cheaper and 18× faster on 100-item fan-outs but less reliable on single lookups. — [TDS](https://towardsdatascience.com/code-mode-vs-tool-calling-benchmarks-find-a-16-tool-crossover/)
  → Us: consistent with the ~26-call token crossover above, but unverified.

### Inferences
- Code mode should be a per-model, per-task-shape setting. It fits enclave models of about 27B and up on fan-out, filtering and aggregation tasks, and is neutral for edit-test coding loops.
- Our enclaves already have a code-action surface (bash with timeouts). The cheapest code mode is a typed stub library (CLI or Python/TS modules) callable from bash, with return shapes declared in the stubs.
- Each stub must call back into the harness, so approvals, taint tracking and budgets still apply to every underlying tool call. Otherwise a single `execute` bypasses per-call policy. Cloudflare's explicit outbound fetch handlers and Anthropic's MCP-client-in-the-loop design are examples.
- On phones, code mode would need an embedded sandboxed interpreter. With no evidence below 8B, it is not worth doing now.

### Gaps
- No controlled 2025–2026 study of code mode for models of 8B or below.
- The vendor token numbers (Cloudflare, Anthropic code execution) come without success measures.
- No study was found on how approvals or security policies interact with code-mode scripts.

## 4. Which file-edit formats work best for which models?

### Takeaway
No edit format wins everywhere.
- **Search/replace** is best for strong models at generating diffs (Diff-XYZ: GPT-4.1 0.95 exact match vs 0.81 for unified diff).
- **Whole-file writes** are how Aider runs the weakest models, which stay ≥94% well-formed that way.
- **Line-number-marked unified diffs** do poorly for generation.
- **OpenAI's apply_patch** suits OpenAI Codex-trained models but cost non-OpenAI models up to 65 points in one benchmark.
- **Hash-anchored line edits ("hashline")** helped most cheap models by 0–11 points over str_replace in one JavaScript benchmark. A small replication found no consistent winner, with Python worse.

The format should be bench-selected per model.

### Cited Findings
- **Aider polyglot leaderboard** (225 Exercism exercises; last updated Nov 20, 2025) **[open benchmark]**. The table reports "percent cases well formed": how often responses used the expected edit format.
  - Frontier models using diff: 91.6% (gpt-5 high, 88.0% pass) to 99.6% (gemini-2.5-pro, diff-fenced).
  - Cheap models using diff: DeepSeek-V3.2-Exp chat 98.2% (70.2% pass, $0.88), Kimi K2 92.9% (59.1%), Qwen3-235B-A22B 92.9% (59.6%), gpt-4.1-mini 92.4% (32.4%), gemini-2.5-flash 85.3–95.6%, Qwen3-32B 83.6% (40.0%), gpt-oss-120b 79.1% (41.8%).
  - The weakest models run with whole-file edits: Qwen2.5-Coder-32B 99.6% (16.4%), gpt-4.1-nano 94.2% (8.9%), Gemma-3-27B 100% (4.9%), gpt-4o-mini 100% (3.6%), Grok 3 Mini 99.6–100%.
  — [Aider leaderboard](https://aider.chat/docs/leaderboards/)
  → Us: a well-formed rate below about 90% on diffs (gpt-oss-120b, Qwen3-32B) signals that a model needs whole-file writes for small files or a more forgiving edit tool. Measure well-formedness per model in the bench.
- **Diff-XYZ** (JetBrains; Oct 2025, v2 Nov 17, 2025; NeurIPS 2025 workshop) **[workshop]**. 1,000 real edits from CommitPackFT across 5 languages; each prompt had a format description and one example.
  - Diff-generation exact match, search-replace vs udiff: GPT-4.1 0.95 vs 0.81; Claude 4 Sonnet 0.94 vs 0.82; GPT-4.1-mini 0.92 vs 0.78; Gemini 2.5 Flash 0.88 vs 0.72; Qwen2.5-Coder-32B 0.68 vs 0.23; Qwen2.5-Coder-7B 0.28 vs 0.06.
  - GPT-4.1-nano was inverted: 0.07 for search-replace vs 0.50 for udiff.
  - Udiff with explicit line markers (udiff-l) nearly failed at generation (0.00–0.08 for most models; Claude 0.66).
  - On applying diffs, search-replace was again best (e.g., Qwen-7B 0.75 vs 0.58). Qwen 0.5B–3B were poor in every format, and reliable apply emerged around 7B.
  - A format description in the system prompt stopped GPT-4.1 from emitting V4A patches.
  — [Diff-XYZ](https://arxiv.org/html/2510.12487v2)
  → Us: search/replace (our str_replace-style edit) is the right default for cloud cheap models of about 30B and up. Nano-class models can invert, so test them, and don't make the model write line numbers.
- **Hashline** (Can Bölük, Stencil, Feb 12, 2026) **[practitioner/vendor]**.
  - Setup: 180 mutation tasks × 3 runs on React JavaScript files, with read/edit/write tools. Each line is shown with a 2–3-character content hash, edits reference the hashes, and a stale hash rejects the edit.
  - Hashline beat apply_patch on 14 of 16 models. Grok Code Fast 1 went from 6.7% to 68.3%, though the post's table gives its gain over patch as +64.6, not the +61.6 those figures imply.
  - Against str_replace: MiniMax M2.1 +10, Claude Haiku 4.5 +11.3, Gemini 3 Flash +11.3 (reaching 78.3%), GLM-4.7 +8.3, Kimi K2.5 +5, GPT-5.1 Codex Mini +4.2, Claude Sonnet 4.5 +3.3, Grok 4 Fast −0.4, Qwen Turbo −1.7, DeepSeek V3.2 −8.3.
  - Output tokens fell 17–61% for most models; GPT-5.2 Codex used 26% more.
  - The bugs were mechanical, and the benchmark cost about $300.
  — [Stencil](https://stencil.so/blog/the-harness-problem)
  → Us: the strongest evidence that the edit tool should be set per model. Offer apply_patch only to OpenAI Codex-trained models.
- **Hashline replication** (nwyin, Mar 23, 2026, year inferred) **[practitioner]**. 20 tasks per language (Python, TypeScript, Rust), one-shot, three models.
  - Results, hashline vs replace, given as Python/TS/Rust: gemini-3-flash 70/85/90% vs 95/80/95%; qwen3.5-397b 85/85/90% vs 90/85/85%; gpt-4.1-mini 50/70/55% vs 65/75/45%.
  - A fuzzy-match fallback never triggered across 114 successful and 20 failed replace edits. Failures came from hallucinated content or line numbers left in `old_string`.
  - The gaps between models (55–65% vs 90%+) were bigger than the gaps between formats.
  - The author notes that the original benchmark's LSP feedback may confound its results.
  — [dev.to](https://dev.to/nwyin/hashline-vs-replace-does-the-edit-format-matter-15n2)
  → Us: don't switch formats globally; bench per model and language. Strip line-number prefixes from `old_string` in the harness, since that was a failure the replication saw.
- **OpenAI GPT-4.1 guide** (Apr 2025) **[vendor]**: the V4A patch format uses no line numbers, and GPT-4.1 was "extensively trained" on it. SEARCH/REPLACE and a pseudo-XML format also had high success; both avoid line numbers and give the exact old and new code with clear delimiters. — [OpenAI](https://developers.openai.com/cookbook/examples/gpt4-1_prompting_guide)
  **GPT-5.1** (Nov 2025) **[vendor; search excerpt]** added a native `apply_patch` tool "designed to edit code more reliably" and a `shell` tool. No failure rates were published. — [OpenAI](https://openai.com/index/gpt-5-1-for-developers/)
  → Us: give OpenAI models apply_patch in its native tool form, and other models str_replace.
- **EDIT-Bench** (Nov 2025; ICLR 2026) **[peer-reviewed]**: 540–545 real instructed edits; only 5 of 40 models score above 60%. The amount of context changes success by up to 11%. Highlighting the target code helps most models; cursor position has mixed effects. — [EDIT-Bench](https://arxiv.org/abs/2511.04486)
  → Us: pointing the model at the exact target region (selected lines) improves edits. Real edit tasks stay hard even for frontier models.
- **Fast-apply models** **[vendor]**.
  - Morph v3-fast (7B) runs at 10,500 tok/s and v3-large (14B) at 2,600 tok/s; another Morph page says 5,000.
  - Morph claims 98% accuracy; OpenRouter's listing for the same model says 96%.
  - Relace Apply 3 costs $0.85/M input and $1.25/M output tokens.
  - No independent accuracy data was found.
  - Cursor reportedly found full-file rewrites beat diffs for files under 400 lines (secondhand, via the hashline post).
  — [Morph](https://www.morphllm.com/fast-apply-model); [OpenRouter](https://openrouter.ai/models/morph/morph-v3-fast); [OpenRouter compare](https://openrouter.ai/compare/morph/morph-v3-fast/relace/relace-apply-3)
  → Us: an apply model would let a cheap planner write loose edit snippets, but it sends code to another model. That is only acceptable if the apply model is self-hosted inside the same trust boundary.

### Inferences
- Treat the edit format as a per-model setting chosen by the bench, like guided/lean mode. Candidates: str_replace (default); whole-file (weakest models, small files, on-device); native apply_patch (OpenAI models); anchored lines (hashline-style) to try on weak cloud models.
- Several guardrails are harness-side and independent of format: reject stale anchors or non-unique matches with an error that shows the candidate locations; strip line-number prefixes copied from read output; parse or syntax-check the result before writing (section 6).
- Whole-file writes cost output tokens in proportion to file size. On phones, small files plus whole-file writes are likely the most reliable choice, because Diff-XYZ shows models under 3B fail at every diff format.

### Gaps
- No independent 2025–2026 benchmark of fast-apply models (Morph, Relace) was found.
- No 2025–2026 data on code edits by on-device models (≤4B) with any format, beyond Diff-XYZ's Qwen 0.5B–3B results (poor everywhere).
- The Aider leaderboard has not been updated since Nov 2025, so 2026 models are missing. The hashline results rest on one practitioner benchmark and a 20-task replication.

## 5. How do cheap, small and open models fail at tool calling, and which harness-side fixes work?

### Takeaway
Small models fail mostly in procedure, not reasoning. They don't call a tool at all, emit malformed JSON, use wrong or invented tool names and parameters, or are broken by serving-stack template bugs. Grammar constraints repair syntax: +12.7 points on average for 13 models under 4B on bash, and schema validity reaches 100%. But hard schemas can cut semantic accuracy (−43.5 points on a 1.5B calendar task) and hurt abstention, so the rule is "reason free, constrain late". Plain-text tool-selection protocols (NLT) beat native JSON for weaker and open models (+15 to +26 points) but not for top frontier models. A model's own errors left in context make later errors more likely (self-conditioning).

### Cited Findings
- **Tool-invocation failure taxonomy** (Jan 22, 2026) **[preprint]**.
  - It defines 12 failure categories across initialization, parameter handling, execution and result interpretation.
  - Tool-initialization failures are the main bottleneck for small models. qwen2.5:14b reached 96.6% success, and qwen2.5:32b was flawless, matching GPT-4.1.
  - A search excerpt of the full text says that of 200 failures from qwen2.5:3b/7b and Functionary-Small, about ⅔ never issued a call and about ⅓ were malformed (wrong names, invalid JSON, invented parameters).
  — [Huang et al.](https://arxiv.org/abs/2601.16280)
  → Us: detect "should have called a tool but answered in prose" and re-prompt. For on-device models, force a tool call on turns where one is clearly needed (tool_choice=required).
- **Closed-world tool hallucination** (Sep 16, 2026) **[preprint]**.
  - The study measured 322 genuine hallucinations. Fabricated-tool calls numbered 34 on a raw-JSON invocation surface against 3 on the other surface.
  - A 675B model hallucinated about as much as a 7–8B model.
  - Merging MCP servers produced 154 hallucinations on a live surface, including from frontier models that were clean elsewhere.
  - It proposes a training-free check (registry membership plus signature) placed before any other gate. Schema-valid "borrowed" arguments cannot be caught this way.
  — [Iyer](https://arxiv.org/abs/2609.19425)
  → Us: validate every call against the agent's tool profile before approvals and taint checks, and return the valid tool list on failure. Namespace MCP tools to avoid collisions.
- **Kimi K2 tool calling on vLLM** (Oct 28, 2025) **[vendor/OSS blog]**.
  - At first, 218 tool calls succeeded on vLLM against 1,286 on Moonshot's own API (under 20% parsed).
  - Causes: the server dropped `add_generation_prompt`; empty `content` was rendered as a literal list; and a strict tool-call ID parser met malformed historical IDs (`search:2` instead of `functions.name:idx`).
  - After the fixes, schema accuracy was 76.00%, while the official API had 0 schema errors.
  - Moonshot's API uses an "Enforcer" that constrains output to the declared tools, which vLLM lacked.
  — [vLLM](https://vllm.ai/blog/2025-10-28-kimi-k2-accuracy)
  → Us: run a template and tool-parse conformance probe for each remote provider. Normalize tool-call IDs in history to the model's native format, and prefer providers with constrained tool decoding.
- **K2 Vendor Verifier** **[vendor; search excerpt]**: the official API scores 100% schema accuracy (e.g., 1,958/1,958 for kimi-k2-thinking). The acceptance threshold is a tool-call trigger similarity of at least 0.73. — [evalscope docs](https://evalscope.readthedocs.io/en/latest/benchmarks/k2_verifier.html); [Kimi blog](https://www.kimi.com/en/blog/kimi-vendor-verifier)
  → Us: a ready-made pattern for checking a provider's tool calls against a reference before trusting it.
- **OpenRouter Exacto** (Oct 21, 2025) **[vendor]**: tool-call accuracy (valid JSON, known tool name, schema match) and tool-call propensity "vary between providers significantly more than standard benchmarking would suggest". Provider differences for gpt-oss-120b were large on Aug 11, 2025 and had narrowed by Sep 2025. — [OpenRouter](https://openrouter.ai/blog/announcements/provider-variance-introducing-exacto/)
  → Us: pin verified providers per model and re-verify when a provider changes its stack.
- **Natural Language Tools (NLT)** (Oct 16, 2025) **[preprint]**. 10 models, 6,400 trials, single-turn parameterless tool selection among 7–8 tools.
  - Accuracy rose from 69.1% with structured JSON to 87.5% with NLT (+18.4). Open-weight models went from 58.7% to 84.8% (+26.1), closed models from 79.6% to 90.2% (+10.6).
  - By model: Kimi K2 0.40 → 0.90; Llama 4 Scout 0.38 → 0.72; GPT-5 nano 0.72 → 0.82; GPT-5 0.86 → 0.92.
  - Variance fell 70%. Input tokens fell 47.4% and output tokens rose 37.9%. NLT needs two model calls, which adds latency.
  — [NLT](https://arxiv.org/html/2510.14453v1)
- **NLT replication** (Jul 4, 2026) **[preprint]**: 14 models, 8,560 trials. NLT scored 62.3% against 47.4% for structured calls (+14.9), with 51 vs 755 critical errors (−93%) and 25.2% fewer tokens. Models without native tool calling, reasoning models and smaller models gained 24.0 to 43.1 points; GPT-5 and Gemini 2.5 Pro gained little or lost. — [Somma et al.](https://arxiv.org/abs/2607.03953)
  → Us: a plain-text tool-selection protocol is a credible per-model fallback for cheap models with weak native tool calling. It has been tested only for choosing tools, not for filling arguments or multi-turn use.
- **BFCL v4 format sensitivity** (Gorilla, 2025) **[benchmark blog]**. Tested only on prompt-based (non-native) models, 200 cases per configuration.
  - Return format has the largest effect: smaller models score higher with Python or JSON call syntax than with XML.
  - Wrapping calls in tags drops small models (Llama-3.1-8B, BitAgent-8B) significantly.
  - JSON function docs score best; the page conflicts on whether Python or XML docs come second.
  - Plain vs Markdown prompts and reworded prompts showed no consistent effect.
  — [Gorilla blog](https://gorilla.cs.berkeley.edu/blogs/17_bfcl_v4_prompt_variation.html)
  → Us: when prompting a small model instead of using its native tools, use JSON or Python call syntax, not XML wrappers.
- **Native vs prompted templates**.
  - MCPVerse **[preprint; search excerpt]**: prompt-based and native function calling differed only marginally with few tools, but one model hallucinated tool responses more than 70% of the time with a prompt template unlike its training format. — [MCPVerse](https://arxiv.org/pdf/2508.16260)
  - OpenAI **[vendor]** reports +2% on SWE-bench Verified from the native `tools` field over prompt-injected schemas (GPT-4.1). — [OpenAI](https://developers.openai.com/cookbook/examples/gpt4-1_prompting_guide)
  - An anecdotal test of two 9B models (25 tasks per tier) found the native path worse on easy tasks and the prompt path worse on medium ones. — [dev.to](https://dev.to/dhanush_g_/qwen-35-vs-ornith-10-9b-models-same-hardware-same-quant-as-coding-agents-15k3) **[practitioner]**
  → Us: default to the model's native template, and let the bench choose native vs text protocol per model.
- **Grammar-constrained bash for small models** (NVIDIA, May 8, 2026) **[vendor blog]**. 13 models from 360M to 4B on 299 execution-graded bash tasks.
  - The mean pass rate rose from 62.5% native to 75.2% with grammar-constrained retry.
  - By model: Qwen3-0.6B 16.7 → 59.2; SmolLM2-360M 29.4 → 57.2; Qwen2.5-0.5B 44.5 → 68.6; gemma-3n-E2B 63.5 → 75.9; Qwen3-4B 78.3 → 82.6; Qwen3.5-4B 84.3 → 86.3.
  - The shell-constructs tier (loops, heredocs) did not improve (69.4 → 69.0), and there were 181 regressions against 676 fixes.
  - Method: grammars generated from `--help`, enforced with llguidance in llama.cpp, output checked with tree-sitter-bash, and parse errors fed back for a retry.
  — [NVIDIA](https://developer.nvidia.com/blog/improving-bash-generation-in-small-language-models-with-grammar-constrained-decoding/)
  → Us: for on-device or self-hosted small models, constrain the call's syntax and retry on parse failure. Gains shrink to 2–4 points by 4B.
- **"The Constraint Tax"** (May 20, 2026) **[preprint]**. Qwen2.5-0.5B/1.5B and SmolLM2-1.7B, 15,000 generations.
  - Hard schema decoding raised validity from 61.5% to 100% but cut answer accuracy from 19.7% to 11.0%.
  - On a calendar tool-call task, Qwen2.5-1.5B reached 91.5% executable accuracy with prompt-only JSON but 48.0% under the hard tool-call schema, though both were 100% valid.
  - It recommends "reason free, constrain late".
  — [Ray](https://arxiv.org/abs/2605.26128)
- **Constrained decoding: structure vs semantics** (Sep 20, 2026) **[preprint]**: five 0.6B–4B models on 14 tasks. Schema validity rose from 78.6–92.9% to 100% with Outlines or XGrammar. Type-coercion failures were fixed; multi-step function calling was not. — [Chavan](https://arxiv.org/abs/2609.23742)
- **"Repair, Not Improvement"** (Aug 14, 2026; v2 Sep 5) **[preprint]**.
  - On router tasks with 0.6B–4B models, restricting output to the declared tool names plus stop rules hurt abstention in 4 of 6 cells (worst −29.5 points) and never helped it.
  - Of 698 abstentions the restriction "repaired", 545 previously had no readable answer.
  - The effect was positive on items that needed a tool.
  — [Lee](https://arxiv.org/abs/2608.13959)
- **"Thinking Before Constraining"** (Jan 12, 2026; v2 May 28, 2026, marked EMNLP) **[peer-reviewed per v2 note]**: free reasoning first, then constrained output after a trigger token, gave gains of up to 27% over unconstrained generation. — [Nguyen et al.](https://arxiv.org/abs/2601.07525)
  → Us (last four): constrain only the tool-call envelope (tool name and JSON shape), after free thinking. Keep a "no tool / answer" path in the grammar, and measure abstention separately.
- **Validate and retry**: Tool-DC's training-free Try-Check-Retry gave up to +25.10% on BFCL and ACEBench (section 2). — [Tool-DC](https://arxiv.org/abs/2603.11495)
  → Us: a check-and-retry step on the tool choice pays off for cheap models.
- **Parameters are the hard part** (Aug 4, 2026) **[preprint; probe and training methods]**: ParamBench grades parameters by nesting depth, cross-parameter dependencies and derived values. "Even frontier models correctly complete fewer than half" of cloud-networking tool calls. A linear probe on hidden states predicts whether a parameter value is correct. Probe-filtered training plus probe-guided reranking raised open models' average exact match from 19.7% to 59.6%. — [ParamBench](https://arxiv.org/abs/2608.03071)
  → Us: flatten nested or dependent parameters where possible. Probe-guided reranking is only possible where we see hidden states (on-device models we run ourselves), not through APIs (inference).
- **Few-shot examples**: Anthropic reports 72% → 90% (above). LangChain's 2024 test **[vendor blog; background; search excerpt]** took Claude 3 Sonnet from 16% to 52% with 3 semantically similar examples given as messages, which beat 3 static examples. — [LangChain](https://blog.langchain.com/few-shot-prompting-to-improve-tool-calling-performance)
  → Us: retrieve examples by similarity to the task rather than fixing them in the prompt. This costs context, so it suits lean mode's on-demand loading.
- **Loop detection** **[secondhand; search excerpt]**: Gemini CLI stops after 5 identical consecutive tool calls (same name and arguments) and injects a "take a step back" message. — [koda-core docs describing Gemini CLI](https://docs.rs/koda-core/0.2.13/src/koda_core/loop_guard.rs.html)
  → Us: add identical-call detection to the loop. It is cheap and catches the loops cheap models fall into.
- **Self-conditioning** (Sep 2025; ICLR 2026) **[peer-reviewed; search excerpt]**: models make more mistakes when their own earlier errors are in context. Larger models are not immune, and thinking mitigates the effect. Shrinking the visible context helped; self-verification prompts were not enough. — [Sinha et al.](https://arxiv.org/abs/2509.09677v2)
  → Us: once a failed call is fixed, collapse the failed attempt in context. In guided mode the harness should do it; in lean mode the model can use `context_edit`.
- **FunctionGemma** (Google, Dec 2025) **[vendor]**: a 270M function-calling model scored 58% on Mobile Actions before and 85% after fine-tuning. 0-shot BFCL: Simple 61.6, Multiple 63.5, Parallel 39. — [Google](https://blog.google/technology/developers/functiongemma/); [model card](https://ai.google.dev/gemma/docs/functiongemma/model_card)
  → Us: a tiny on-device tool caller or router is feasible, but parallel calling is weak. Keep phone tool sets small and one call per turn.

### Inferences
- The harness-side fixes with the best evidence for cheap models are, in order of cost:
  1. Validate the tool name and arguments against the profile, and answer failures with the valid options.
  2. Normalize history to the model's native template and tool-call ID format.
  3. Use constrained decoding for the call envelope only, after free reasoning, on models we serve ourselves.
  4. Retry with a parse-error message.
  5. Let the bench pick native vs text protocol per model.
- Constrained decoding is a syntax fix, not a reasoning fix. On phones it pays most below about 2B parameters and least near 4B, and it can hurt abstention and semantic accuracy if the grammar forces content.
- Low-cost remote open-weight models carry a serving-stack risk that frontier APIs don't. The same weights can lose most tool calls on a misconfigured server. Provider verification belongs in the bench before mode selection, or bad serving gets mistaken for a bad model.

### Gaps
- No 2025–2026 breakdown of BFCL v3/v4 failures by model size was retrieved. No pass^k data for small open-weight models on tau2-bench was found; aggregators report only single-attempt scores across mixed harnesses. Recent NESTFUL and ACEBench small-model numbers were not retrieved.
- Evidence that simpler schemas help is indirect (ParamBench difficulty grading, Anthropic's advice to consolidate). No controlled study of flattening schemas for small models was found.
- No quantified effect of loop detectors on success or cost was found.

## 6. How much does in-loop environment feedback help (linters, type checkers, LSP diagnostics, running tests), especially for cheap models?

### Takeaway
External checks help, but measured effects vary widely:
- A lint gate on edits added 3 points for GPT-4 Turbo (2024).
- Feedback naming the valid alternatives added about 42–44 points for 8–14B models in a text game.
- A parse check plus grammar retry added 12.7 points on average for sub-4B models writing bash.
- Running tests helped a 32B open agent mainly as a verifier across multiple rollouts (34.4% → 51%).

Linter feedback alone can trade correctness for fewer lint warnings. No rigorous ablation of LSP diagnostics was found.

### Cited Findings
- **SWE-agent lint gate** (May 2024) **[peer-reviewed; background]**: edits with the syntax/lint guard scored 18.0% on SWE-bench Lite against 15.0% without it (GPT-4 Turbo). — [SWE-agent paper](https://arxiv.org/html/2405.15793)
  → Us: reject edits that make the file unparsable (tree-sitter per language) and say why. It is cheap, works on phones too, and is likely worth more for weaker models.
- **Structured repair feedback** (Jul 15, 2026) **[preprint]**: success rose from 14/50 to 36/50 (Qwen2.5-Coder-14B) and from 8/50 to 29/50 (Llama-3.1-8B) when feedback included the admissible alternatives. — [Ray & Goyal](https://arxiv.org/abs/2607.14167)
  → Us: diagnostics shown to the model should include candidate fixes where the tool knows them (e.g., the "did you mean" from the type checker, valid symbol names).
- **Parse check plus grammar retry for bash** (NVIDIA, May 8, 2026) **[vendor blog]**: tree-sitter-bash validation before execution, feeding parse errors back for a retry, gave 62.5% → 75.2% on average across 13 sub-4B models (details in section 5). — [NVIDIA](https://developer.nvidia.com/blog/improving-bash-generation-in-small-language-models-with-grammar-constrained-decoding/)
  → Us: validate bash before running it in enclaves. This also strengthens approvals, since a parsed command can be checked against policy.
- **LintEval** (Oct 14, 2026; Findings of EMNLP 2026) **[peer-reviewed]**.
  - Closed models reach up to 90.4% lint-alert reduction among passing programs (Reduction@P), but only 67.1–68.3% Pass@1.
  - Several open small models show low or negative Reduction@P. Refactoring-focused fine-tuning raised Qwen2.5-Coder-7B's Reduction@P from 24.7% to 76.0%.
  - A search excerpt adds that three rounds of linter feedback in a mini-swe-agent loop raised Reduction@P while Pass@1 fell slightly.
  — [LintEval](https://arxiv.org/abs/2610.20027)
  → Us: show only the diagnostics an edit introduced, pair them with tests, and never ask cheap models to "fix all lint".
- **R2E-Gym** (Apr 2025; NeurIPS 2025) **[peer-reviewed]**: a 32B open SWE agent rose from 34.4% pass@1 to 51% on SWE-bench Verified with hybrid test-time scaling. Execution-based (test-running) and execution-free verifiers each saturated around 42–43% alone. — [R2E-Gym](https://arxiv.org/abs/2504.07164v1)
  → Us: for cheap models in enclaves, best-of-n with test execution is a budget lever, where several cheap rollouts may beat one expensive one (inference). It needs runnable tests and n× the rollouts.
- **Harness effect study** (Sep 8, 2026) **[preprint]**: 22 of 81 runs cancelled at the wall-clock limit had already produced a passing patch. — [Arjmandi](https://arxiv.org/abs/2609.11987)
  → Us: when a budget or turn cap is hit, run the tests and keep the last passing state instead of discarding the work.
- **LSP diagnostics in practice** **[implementation docs; practitioner; search excerpts]**: harnesses filter LSP output to the diagnostics an edit introduced (e.g., Hermes compares against the pre-edit state). One practitioner reports LSP cut token use 16–22% and run time 30–40% on the author's own codebase, with no success rate. — [Hermes docs](https://hermes-agent.nousresearch.com/docs/user-guide/features/lsp); [dev.to](https://dev.to/empiree/lsp-for-ai-coding-agents-the-protocol-your-agent-isnt-using-yet-1l33)
  → Us: if we add LSP or type-check feedback in enclaves, diff it against the pre-edit state and attach it to the edit result, in the same turn, without an extra model call.
- **Hashline replication note** (Mar 2026) **[practitioner]**: the author argues the original hashline benchmark's LSP type-error feedback "likely boosts results and interacts with edit format". This is a claim, not a measurement. — [dev.to](https://dev.to/nwyin/hashline-vs-replace-does-the-edit-format-matter-15n2)
  → Us: test edit formats with and without diagnostics, or the comparison will be confounded.

### Inferences
- The most reliable feedback for cheap models is fast, deterministic and attached to the action's own result: a parse or syntax check and new diagnostics returned by the edit tool. This adds no turns, which matters because turns drive cost (TurnCost: 84% of cost variance).
- Running tests helps most as a verifier: selecting among attempts, or deciding to stop and keep a passing state. As a constant per-edit loop, it adds turns and can push small models into lint-chasing.

### Gaps
- No rigorous 2025–2026 ablation of LSP or type-checker feedback on agent success was found, for small or frontier models.
- No study isolates per-edit test runs against end-of-task test runs for cheap models.
- The structured-feedback result (+42–44 points) comes from TextWorld, not code.

### Ranked list: most promising changes for our harness (synthesis across all six questions)
1. **Validate every tool call before it runs, and return errors that list the valid alternatives.** This covers a registry and schema check, the nearest valid tool names, paths and enum values, normalized tool-call IDs in history, and namespaced MCP tools.
   - Expected impact: high for 14B-and-below and cheap open models (+42–44 points in one study; fabricated-tool calls were 34 on a raw-JSON surface vs 3 on the other surface tested). Low cost; works in both modes and on phones.
   - Evidence: moderate. One controlled preprint on non-coding tasks, a hallucination measurement study, and strong first-hand evidence from the K2 serving debug log.
2. **Make the edit tool a per-model setting chosen by the bench.** Options: str_replace by default; whole-file for the weakest models, small files and phones; native apply_patch only for OpenAI models; a trial of hash-anchored line edits for weak cloud models. Also reject stale or ambiguous anchors with candidate locations, and strip copied line-number prefixes.
   - Expected impact: high where the default format fits a model badly (up to +60 points vs apply_patch; 0 to +11 vs str_replace in one benchmark); near zero for frontier models.
   - Evidence: moderate but mixed (a workshop paper, Aider data, one practitioner benchmark partly contradicted by a small replication).
3. **Verify the serving stack for each cheap remote open-weight model before benchmarking its mode.** Run a template and tool-parse conformance probe, pin verified providers, and prefer ones with constrained tool decoding.
   - Expected impact: prevents silent collapses (K2 on a misconfigured stack: under 20% of calls parsed, 76% schema accuracy after fixes, vs 100% on the official API). Also keeps the guided/lean choice from absorbing provider bugs.
   - Evidence: strong that the failure exists and is common (vendor and OSS reports); the effect on task success is not quantified.
4. **Truncation notices that say how to get the rest, plus paginated or windowed reads, concise formats and a per-result cap.**
   - Expected impact: moderate. Guided truncation led to 76.9% narrowing vs 44.0% for bare truncation. A 100-line window beat 30 lines or the full file by 3.7–5.3 points for GPT-4 Turbo. Matters most on small-context phones. Low cost.
   - Evidence: moderate (one 2026 trajectory analysis, a 2024 peer-reviewed ablation, vendor guidance).
5. **Harness-side tool retrieval for large profiles.** Use BM25 or embedding preselection at task start and per sub-agent, keep `tools_load` as the fallback, and append loaded tools after the cached prefix.
   - Expected impact: high above about 20–30 tools (Opus 4 +25 points; GitHub +2–5 pp; routing +20 points for the weakest open model; 0.28 → 0.67 with subagents and per-subtask retrieval at 120 tools); small for small profiles.
   - Evidence: moderate to strong (several vendors and preprints agree), but almost no small-model vendor data.
6. **For on-device or self-hosted small models, constrain the tool-call envelope but not the content.** Think freely first, then apply a grammar over tool names and argument JSON that keeps a no-tool path. Add a parse check and retry.
   - Expected impact: +12.7 points on average (up to +42.5) for sub-4B models on syntax-heavy outputs. Risk of −43.5 points and lost abstentions if the grammar forces semantic content.
   - Evidence: moderate (one vendor study and four 2026 papers agree that constraints fix syntax but not semantics).
7. **Code mode for enclave models of about 27B and up, on fan-out and aggregation tasks.** Use typed stubs with declared return shapes, behind one execute tool, with every stub calling back into the harness so approvals, taint and budgets still apply. Guard against the literal-"\n" failure.
   - Expected impact: 70–90% fewer tokens and +2 to +19 points for ~27–30B open models in mock tests; neutral on SWE-style coding; harmful for some models (−20 to −27 on BFCL); unproven at 8B and below.
   - Evidence: moderate (vendor blogs and two small-sample 2026 preprints).
8. **Better tool metadata.** Declare return shapes or output schemas for every tool, write compact purpose-first descriptions, and add 1–3 input examples for complex tools. Optionally declare effects and idempotence, which also feed approvals.
   - Expected impact: up to +23–40 points for weaker models in code mode (return shapes); median +5.85 pp from description fixes, with 17% of cases regressing; 72 → 90% from examples (vendor).
   - Evidence: moderate.
9. **A per-model plain-text tool-selection protocol (NLT-style) as a fallback** for cheap models with weak native tool calling, chosen by the bench.
   - Expected impact: +15 to +26 points on tool selection for open and small models; none or negative for frontier models. Costs a second call.
   - Evidence: moderate for selection only (two preprints); untested for arguments and multi-turn use.
10. **Loop and error hygiene.** Detect repeated identical calls (e.g., 5) and inject a step-back message. Collapse fixed failures from context, done by the harness in guided mode and by `context_edit` in lean mode. When the budget runs out, run the tests and keep the last passing state.
    - Expected impact: moderate, mostly in turns and cost.
    - Evidence: weak to moderate (self-conditioning at ICLR 2026; production practice; 22 of 81 runs cancelled with a passing patch).

On measurement: the bench, at 50 tasks × 3 rounds, can only detect differences of roughly 10 points or more. Items 1, 2, 4 and 6 are best judged on direct per-call metrics (well-formed call rate, edit-apply rate, truncation-recovery rate, abstention accuracy), logged from the append-only session record, rather than on end-to-end success alone.
