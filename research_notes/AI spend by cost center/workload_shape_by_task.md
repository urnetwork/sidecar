# Token workload shape of common AI task categories (as of December 2026)

Notation used throughout: **[M]** = measured in a published trace, paper or official doc; **[V]** = vendor or secondary-source figure (not independently verified); **[E]** = my estimate or derivation (shown with its arithmetic or reasoning). "Ratio" means input tokens : output tokens. All dates are the measurement period where the source gives one, otherwise the publication date.

## Q1. What do published traces and workload studies measure?

### Takeaway
Measured data is rich for coding agents and chat, and thin for every other category. Three 2026 production studies (GitHub Copilot, FreeInference, OpenRouter) agree: agentic coding requests carry 60K–130K+ tokens of context per call, input outnumbers output by ~100–400:1, 90–97% of input is a cache hit within a working burst, and cache hits fall sharply across user idle gaps. Older chat-era traces show ratios of medians of ~8:1 for conversation and ~115:1 for code completion (Azure 2023, in Splitwise), and about 47:1 by volume for long-document chat (Mooncake, whose own figure, ~720, averages each request's ratio); BurstGPT gives no lengths.

### Cited Findings

**Microsoft / GitHub Copilot agent traces (arXiv 2608.00101).** Listed title "Agentic Coding in the Wild: Characterizing GitHub Copilot Traces at Production Scale"; the v2 PDF (20 Nov 2026) is headed "Agents in the Wild: Characterizing and Optimizing Coding Agents Workload at GitHub Copilot". Authors Banruo Liu, Haoran Qiu, Íñigo Goiri, Rodrigo Fonseca, Ricardo Bianchini, Esha Choukse. — [arXiv 2608.00101](https://arxiv.org/abs/2608.00101); [MSR page](https://www.microsoft.com/en-us/research/publication/agentic-coding-in-the-wild-characterizing-github-copilot-at-production-scale/)
- [M] Sampled traces, June–July 2026: 7.4M users, 103.7M sessions, 819.3M user turns, 5.7B LLM calls, 7.2B tool calls, 942.2T prompt tokens and 4.1T completion tokens, at least 92 models and 197 tools. — [arXiv 2608.00101](https://arxiv.org/abs/2608.00101)
  - [E] Prompt:completion ratio = 942.2T / 4.1T ≈ **230:1**.
  - Note: an earlier search-engine summary quoted much smaller totals (3.2M users, 13M sessions, 761M calls, 95T tokens); the v2 PDF text above is authoritative, the smaller figures may be from v1 or a mis-summary.
- [M] Median LLM call: **61K prompt tokens, 179 completion tokens**; the paper contrasts this with 750 / 105 (text-only API traces) and 1,050 / 80 (multimodal API traces) from earlier Azure studies (Stojkovic et al. 2025; Qiu et al. 2025). — [arXiv 2608.00101](https://arxiv.org/abs/2608.00101)
- [M] Session shape: median session = 3 user turns, 20 LLM calls, 3.8 minutes; mean = 7.9 turns, 55.4 LLM calls, 52.5 minutes; P90 = 19 user turns and ~150 LLM+tool invocations; session duration P95 > 4 hours. — [arXiv 2608.00101](https://arxiv.org/abs/2608.00101)
- [M] Turn shape: median turn = 3 LLM calls + 3 tool calls, **359.8K prompt tokens and 1.8K completion tokens** (summed over the turn's calls); P90 turn ≈ 16 LLM calls, 23 tool calls, > 2.6M prompt tokens. — [arXiv 2608.00101](https://arxiv.org/abs/2608.00101)
- [M] 86% of LLM calls are agent-initiated; LLM calls and tool calls are ~1:1. Parallelism is shallow: median concurrency 1.17, P90 1.38–1.4. — [arXiv 2608.00101](https://arxiv.org/abs/2608.00101)
- [M] Prefix-cache hit rate: 90% average within a turn (43% on a turn's first call, 93–98% on later calls); 52% across turn boundaries; 6% after a model switch (model switches are mostly reactive to rate limiting). — [arXiv 2608.00101](https://arxiv.org/abs/2608.00101)
- [M] Idle at turn boundaries: median 4.0 minutes (container) and 2.7 minutes (KV cache). A keep-alive policy cut token costs 14.9% at turn boundaries; an idle-aware KV residency policy cut TTFT 3–33% vs LRU. — [arXiv 2608.00101](https://arxiv.org/abs/2608.00101)
- [M] Five user archetypes span **23K to 1.1M tokens per turn** (50×). Tool failures hit 9% of turns and retry loops amplify compute up to 4×. — [arXiv 2608.00101](https://arxiv.org/abs/2608.00101)
- [M] Volume: strong diurnal pattern, daytime peaks ~4–5× the overnight baseline; weekends have fewer but heavier sessions (avg prompt tokens per session 1.2M–1.7M on weekdays vs 1.9M–2.4M on weekends; ~22–28 LLM calls per session weekdays vs ~27–33 weekends). — [arXiv 2608.00101](https://arxiv.org/abs/2608.00101)
- [M] LLM calls take 88% of wall-clock time but tool results contribute ~3× more tokens than the median 179 tokens a call generates. — [arXiv 2608.00101](https://arxiv.org/abs/2608.00101)

**FreeInference production agent trace (arXiv 2612.11778).** "From Requests to Sessions: A Large-Scale Characterization of Human-Driven Agentic Workloads", William Nixon, Muxin Tian, Yunjia Zheng, Haryadi S. Gunawi, Juncheng Yang (v1, 20 Nov 2026). FreeInference is a free OpenAI/Anthropic-compatible inference API serving open-weight models. Trace and pipeline released at github.com/HarvardMadSys/freeinference_agentic_trace. — [arXiv 2612.11778](https://arxiv.org/abs/2612.11778)
- [M] 3.7 months; 12,002 sessions; 1,186,582 requests; 209.2B input tokens of which 197.1B cached; 552.5M output tokens; 1,213,347 tool calls; 13 agent harnesses (Hermes, Pi, Kilo, OpenCode, Codex, Claude Code, Copilot, Cline, OpenHands and others). — [arXiv 2612.11778](https://arxiv.org/abs/2612.11778)
  - [E] Ratio = 209.2B / 552.5M ≈ **379:1**; cached share = 197.1 / 209.2 ≈ 94%; mean input per request ≈ 176K, mean output ≈ 466 tokens.
- [M] **Median request: ~129K input tokens, only ~500 uncached, ~200 output tokens.** Uncached input is ~10K per request in a session's first few steps (system prompt, repo exploration) and falls to ~1K. The cached prefix grows ~2.5K tokens per step over the first 10 steps and ~330 per step after 100 steps. — [arXiv 2612.11778](https://arxiv.org/abs/2612.11778)
- [M] Cost: cached input is 97.4% of tokens and 72.9% of API cost (at $1 / $10 / $50 per M for cached / uncached / output); uncached input 17.4% and output 9.7% of cost. — [arXiv 2612.11778](https://arxiv.org/abs/2612.11778)
- [M] Sessions: median 4 user steps, 36 tool steps, 42 LLM steps; median user turn ~1 minute; median session 30 minutes; longest 10% > 7.7 hours. 84.5% of requests issue a single tool call; subagents in 10.4% of sessions. — [arXiv 2612.11778](https://arxiv.org/abs/2612.11778)
- [M] Latency: median TTFT ~4 s, mostly queueing/serving overhead (prefill of < 1K uncached tokens takes < 0.1 s at ~8K tokens/s); decode 1–3 s. Halving tool latency speeds sessions 1.38×, vs 1.09× for halving prefill and 1.16× for halving decode. P90 gaps: 17.2 s ordinary tool gaps, 6.3 minutes Ask-User, 6.2 minutes subagents, 17.4 minutes user turns. — [arXiv 2612.11778](https://arxiv.org/abs/2612.11778)
- [M] Context mutations (compaction, environment injection, re-serialization) touch only 4.0% of requests but 56% of sessions and cause 62% of newly prefilled tokens even with infinite retention. 15-minute KV retention captures most reuse; capturing nearly all needs ~1 day at 25.6× storage. — [arXiv 2612.11778](https://arxiv.org/abs/2612.11778)
- [M] Benchmarks understate production: SWE-Bench replay sessions are 9.4× shorter and carry 5.1× smaller contexts; median request 25K (SWE-Bench) vs 129K (human-driven); median session 3.2 vs 30 minutes; SWE-Bench prompts median 1.4K tokens. — [arXiv 2612.11778](https://arxiv.org/abs/2612.11778)

**Yuan et al., IISWC 2026 (arXiv 2605.26297).** PDF v2 (21 Sep 2026) title "Agentic AI Workload Characterization" (alphaXiv lists it as "Agentic AI Workload Characteristics"); Yichao Yuan, Ankita Nayak, Souvik Kundu, Nishil Talati (UIUC, Gimlet Labs, Intel). Venue confirmed by its IISWC 2026 artifact-evaluation appendix. Claude Code agents run via Harbor against vLLM-served Gemma and Qwen (thinking and instant) on ADE-Bench, DABstep, GAIA, SWE-bench Pro and Terminal-Bench 2.0. — [arXiv 2605.26297](https://arxiv.org/abs/2605.26297)
- [M] Turns per task average 12–62 in most configurations, with long tails (Gemma Instant max 786 turns on ADE, 640 DABStep, 617 GAIA, 470 Terminal Bench; Gemma Thinking averages 18.0 turns on ADE vs 108.8 for Gemma Instant). — [arXiv 2605.26297](https://arxiv.org/abs/2605.26297)
- [M] Context: SWE-bench Pro mean 68.7K–80.1K tokens, max 146K–166K; Terminal Bench 63.5K–65.1K and GAIA 52.5K–54.5K (Qwen); ADE Gemma Instant mean 60.3K, max 171K; DABStep max 176K (Gemma Instant) and Terminal Bench maxima 161K–177K (Figure 4, p. 5). Failed runs carry up to 1.8× larger mean contexts. — [arXiv 2605.26297](https://arxiv.org/abs/2605.26297)
- [M] Cache: empirical prefix-cache hit 84.6–99.5%; decode is 91.0–98.6% of LLM time, prefill 1.4–9.0%. Raw mean input:output 53.9×–559.8×, but **append-to-output only 1.5×–7.3×** (medians often < 1.5×). Under concurrency-driven thrashing, hit rate falls from ~98% to 16–26% and generation throughput drops up to 66%. — [arXiv 2605.26297](https://arxiv.org/abs/2605.26297)
- [M] Tools: tool time is 2–29% of runtime (GAIA up to 28.7% from WebFetch/WebSearch; SWE-bench Pro 17.7%, Terminal Bench 17.6%); LLM inference 71–98%. Bash is 50.5–87.8% of tool calls on DABStep (data analytics) and 53.2–79.5% on Terminal Bench; WebFetch 29–42% on GAIA. 70–98% of instant models' output tokens are tool calls. — [arXiv 2605.26297](https://arxiv.org/abs/2605.26297)

**OpenRouter "State of AI, 2026"** (Dec 2025 – Nov 2026; 3.13 quadrillion tokens, 209B requests as summarized). — [OpenRouter State of AI 2026](https://openrouter.ai/state-of-ai/2026) ([markdown](https://openrouter.ai/state-of-ai-2026.md))
- [M] Oct 2026: agentic-key requests average **86.2K tokens vs ~3.5K for human-classified keys** (24×; was 11× in Dec 2025). Input is 99% of agentic tokens. Agentic output per request roughly doubled Dec 2025 → Oct 2026, 59% of it reasoning.
- [M] Input:output: all paid traffic 11.5 (Jan 2026) → **45.7** (late Nov 2026); agentic keys 61 → **94**; human keys **~8** all year.
- [M] Oct 2026: tool use in 80% of agentic requests vs 1% human; structured output in 25% of human requests vs 5% agentic; 112 turns per conversation agentic vs 6 human; median inter-request gap 8.5 s agentic vs 47 s human.
- [M] Cached share of input: agentic 55% (week of 1 Dec 2025) → 91% (week of 9 Nov 2026); human 20% → 27%; platform paid input 28% → 85% (Jan–Nov 2026). Average uncached input token costs ~8× a cached one; output ~28× a cached one.
- [M] Nov 2026: agentic traffic = 79% of tokens, 54% of spend, 21% of generations.
- [M] Task mix of classified tokens: software implementation 18% (avg $0.15/M), classification and tagging 16% (avg $0.10/M); debugging avg $0.12/M; math/logic $1.01/M.

**OpenRouter / a16z 2025 study (arXiv 2601.10088)**, "State of AI: An Empirical 100 Trillion Token Study with OpenRouter" (window to Nov 2025; category tags from May 2025). — [arXiv 2601.10088](https://arxiv.org/abs/2601.10088)
- [M] Average prompt tokens per request rose ~1.5K → > 6K; completion ~150 → ~400; programming prompts average 3–4× general prompts and routinely exceed 20K tokens; programming went from ~11% of tokens (early 2025) to > 50%. Roleplay ~52% of open-weight-model tokens. Reasoning-model share of tokens > 50%.

**Azure chat-era traces.**
- [M] Splitwise (arXiv 2311.18677, "Splitwise: Efficient Generative LLM Inference Using Phase Splitting", ISCA 2024), two Azure services on 11 Nov 2023: **coding** (completion) median prompt 1,500 / output 13 tokens ([E] ≈ 115:1); **conversation** median prompt 1,020 / output 129 ([E] ≈ 8:1). Over 20% of coding-service time runs with a single active token. — [Splitwise slides, CMU](https://www.cs.cmu.edu/~18742/lectures/19-splitwise.pdf); [arXiv 2311.18677](https://arxiv.org/abs/2311.18677)
- [M] BurstGPT (arXiv 2401.17644, "BurstGPT: A Real-World Workload Dataset to Optimize LLM Serving Systems"): 10.31M traces over 213 days from regional Azure OpenAI GPT services; ~95% API traffic; conversation traffic periodic (weekday working hours), API traffic aperiodic and bursty; > 35% of conversations have one request, median 2, 75% ≤ 4; request lengths Zipf-like; ChatGPT conversation failure rate > 5%. — [arXiv 2401.17644](https://arxiv.org/abs/2401.17644)
- [M] Mooncake (arXiv 2407.00079, "Mooncake: A KVCache-centric Disaggregated Architecture for LLM Serving"), Kimi long-context traffic, 1-hour sample of 23,608 requests: average input 8,590 tokens, output 182 (about 47:1 by volume; the paper's "approximately 720" averages each request's ratio, p. 7); up to ~50–55% of KV cache reusable; TTFT limit 30 s, TBT 0.1 s. (Table 2 gives 7,955 / 194 instead; the paper is internally inconsistent.) — [arXiv 2407.00079](https://arxiv.org/abs/2407.00079)
- [M] DistServe (arXiv 2401.09670, "DistServe: Disaggregating Prefill and Decoding for Goodput-optimized Large Language Model Serving", OSDI 2024) SLOs: chatbot TTFT 0.25–4.0 s, TPOT 0.1–0.2 s; code completion TTFT 0.125 s, TPOT 0.2 s; summarization (LongBench) TTFT 15 s, TPOT 0.15 s. — [arXiv 2401.09670](https://arxiv.org/abs/2401.09670)
- ServeGen (arXiv 2505.09999, "ServeGen: Workload Characterization and Generation of Large Language Model Serving in Production", NSDI '26): Alibaba Cloud Model Studio, 4 months, 12 models, language/multimodal/reasoning workloads; avoids 50% under-provisioning vs naive generators. Its length numbers were not retrieved. — [arXiv 2505.09999](https://arxiv.org/abs/2505.09999)

### Inferences
- The only categories with production-trace token shapes are coding (completion, chat, agent) and generic chat/API. Everything else must be built from benchmark studies, provider docs and vendor material.
- Raw input:output ratios exaggerate prefill cost for agents: Yuan's append-to-output of 1.5–7.3× and FreeInference's ~500 uncached tokens per 129K-token request show that per-call *new* work is small. Billing (cache reads) and memory (KV residency) are what scale with context.
- The jump from ~8:1 (human chat, stable 2023–2026) to ~94:1 (agentic, Nov 2026) is the single biggest shift in workload shape; it is driven by agents, not by longer human prompts.

### Gaps
- No full text read for arXiv 2608.15127 ("From LLM Inference to Agentic Workloads: Characterization and Implications for Serving Systems"), which may add non-coding agent data.
- ServeGen and the Azure 2024 traces' per-category length numbers were not retrieved.
- No public trace labels requests by business task (support, extraction, marketing etc.); OpenRouter's classifier shares are the nearest thing.

## Q2. What do provider and vendor case studies say (batch use, support bots, RAG chunk sizes, documents)?

### Takeaway
Providers publish limits and discounts, not workload shapes: batch is 50% off with a 24-hour window, PDFs cost ~1.5K–3K text tokens per page, and default RAG retrieval is 800-token chunks with up to 20 chunks (~16K tokens). Support vendors publish per-resolution prices, not token profiles. Anthropic's Economic Index gives the API task mix (44% computer/math, 77% automation) but only relative token indices per category.

### Cited Findings
- [M] Anthropic Message Batches: all usage at 50% of standard prices; a batch is ≤ 100,000 requests or 256 MB; most batches complete within 1 hour, hard expiry at 24 hours; results kept 29 days; docs recommend the 1-hour prompt-cache duration for batches with shared context since batches can outlast the 5-minute cache. Listed use cases: large-volume data processing, evaluations, anything not needing immediate responses. — [Claude batch processing docs](https://platform.claude.com/docs/en/build-with-claude/batch-processing)
- [M] PDFs: each page typically uses 1,500–3,000 text tokens plus at most 1,568 image tokens; max 600 pages per request (100 when the context window is under 1M); 128 MB request limit. Docs point to prompt caching for repeated analysis of one document and to batches for high-volume document processing. — [Claude PDF support docs](https://platform.claude.com/docs/en/build-with-claude/pdf-support)
- [M] OpenAI file search (hosted RAG) defaults: 800-token chunks, 400-token overlap, up to 20 chunks added to context; chunk size configurable 100–4,096 with overlap ≤ half the chunk. — [OpenAI file search docs](https://developers.openai.com/docs/assistants/tools/file-search)
  - [E] 20 × 800 = **~16K tokens of retrieved context** per query by default.
- [M] Anthropic Economic Index (Sept 2025 report; 1M 1P-API transcripts from Aug 2025): computer and mathematical tasks ~44% of API traffic; office/admin ~10%; creating marketing materials 4.7%; processing business and recruitment data 1.9%; 77% of API transcripts are automation (vs ~50% on Claude.ai). Each 1% more input is associated with 0.38% more output; P90 output length > 4× P10. Computer/math tasks cost > 50% more per task than sales-related tasks. — [Anthropic Economic Index, Sept 2025](https://www.anthropic.com/research/anthropic-economic-index-september-2025-report)
- [M] March 2026 Economic Index: Claude Code splits coding work into many smaller API calls, so coding is spread across many task categories in API traffic. — [Anthropic Economic Index, March 2026](https://www.anthropic.com/research/economic-index-march-2026-report) (via search snippet)
- [V] Support pricing (no token data): Intercom Fin $0.99 per outcome (resolution, procedure handoff, lead disqualification), 50-outcome minimum on non-Intercom helpdesks; Decagon and Sierra estimated at ~$1.50 per resolution (Sacra); Sierra first-year cost estimated $200K–$350K+ by a competitor. — [Fin: Decagon pricing](https://fin.ai/learn/decagon-ai-pricing); [Sacra: Decagon vs Sierra](https://sacra.com/research/decagon-vs-sierra/); [Fin vs Sierra](https://fin.ai/learn/fin-vs-sierra)
- [V] Voice support latency budgets: target 600–1,200 ms from caller's last word to first audio; Twilio cites a 1,115 ms median target, 1,400 ms upper limit (Nov 2025); a March 2026 playbook measured tool-free turns at 1,392 ms median / 3,384 ms P95 with LLM TTFT 566 ms median / 2,246 ms P95; Deepgram budgets 200–400 ms for LLM TTFT and says tool calls can be 30–80% of pre-answer latency. — [Twilio](https://www.twilio.com/en-us/blog/developers/best-practices/guide-core-latency-ai-voice-agents); [Hugging Face playbook](https://huggingface.co/blog/dvalle08/voice-agent-latency-playbook); [Deepgram](https://deepgram.com/learn/real-time-voice-ai-stack-agents-architecture-guide)
- [V] τ-bench (arXiv 2406.12045, "τ-bench: A Benchmark for Tool-Agent-User Interaction in Real-World Domains"; Sierra; the arXiv version reads "Preprint. Under review." and names no venue) customer-service tasks: a secondary site says retail tasks take ~4–7 turns with 3–6 tool calls and airline ~6–10 turns with 5–9 tool calls. The paper gives no turn or tool-call counts; it caps each task at 30 agent actions (p. 6). — [benchmarkingagents.com](https://benchmarkingagents.com/tau-bench); [arXiv 2406.12045](https://arxiv.org/abs/2406.12045)
- [V] Text-to-SQL / BI: a vendor whitepaper measured ~4,428 schema-context tokens per query for a 28-table model and says 100–500+ table enterprise schemas reach 100K+ tokens per query, uncached on stateless calls; a semantic layer cut schema context 53% (to 2,073). Neo4j demos: an 18K-token YAML schema agent vs 1.8K–7.3K tokens with graph retrieval; a full Census schema ≈ 475K tokens. — [Strategy benchmark](https://www.strategy.com/software/ai-token-cost-and-accuracy-benchmark); [Neo4j blog](https://neo4j.com/blog/genai/cut-text2sql-token-costs-up-to-81-and-stop-paying-for-wrong-answers-a-neo4j-semantic-layer/); [Neo4j blog 2](https://neo4j.com/blog/agentic-ai/how-a-neo4j-semantic-layer-makes-your-text-to-sql-agent-smarter-and-cheaper/)
- [V] Translation token inflation: same passage on one model, Korean 1.85× and Hindi 1.70× English tokens, Chinese 1.07×; worst-served FLORES-200 languages up to 17× (CLEAR study via DeepLearning.AI). — [Synthorai on dev.to](https://dev.to/synthorai/which-llm-is-cheapest-for-your-language-tokenizer-costs-measured-1k5m); [DeepLearning.AI](https://www.deeplearning.ai/the-batch/how-the-token-tax-hurts-non-english-users). None of these figures is in TokLens (ACL SRW 2026), which measures tokens per character against English on Wikipedia text: Hindi 1.2× to 8.6× and Korean 2.2× to 7.9× across tokenizers, DeepSeek-V3 at 2.4× and 2.8× (Table 3, p. 11). — [TokLens, ACL Anthology 2026.acl-srw.18](https://aclanthology.org/2026.acl-srw.18.pdf)
- [M] SRE/ops agent benchmarks report accuracy, and tokens too: Cloud-OpsBench (arXiv 2603.00468 v3) has 754 Kubernetes fault cases over 57 fault types (pp. 1, 8), and GLM-5.1 took 55K to 361K tokens a case (Table 7, p. 19); ORCA-bench (arXiv 2607.28545) finds agents name an implausible root cause in 7% (DeepSeek-V4-Pro) to 40% (GLM-5) of incident reports (p. 2), with incident trials averaging 0.54M to 2.47M tokens (Table J.9, p. 31). — [arXiv 2603.00468](https://arxiv.org/abs/2603.00468); [arXiv 2607.28545](https://arxiv.org/abs/2607.28545)

### Inferences
- Batch is now operationally fast (most Anthropic batches finish within an hour), so "batch" fits anything with a deadline of hours, not only overnight jobs.
- Default RAG retrieval (~16K tokens) plus system prompt and history means most RAG turns fit comfortably in 32K.
- Support vendors price per outcome (~$1–1.50), which hides the token profile; a support turn's cost is set by KB retrieval size, number of tool calls and model tier.

### Gaps
- No vendor engineering post found with tokens per support conversation (Intercom Fin, Zendesk, Sierra, Decagon), tokens per Cursor/Cognition task, or Google Cloud batch case-study volumes in this pass.
- The June 2026 Anthropic Economic Index appendix (1P API output mix) and the Hugging Face per-task token indices were not retrieved.
- No measured input:output ratio for machine translation; no production tokens-per-incident for SRE agents (benchmark trials average 0.54M to 2.47M tokens in ORCA-bench).

## Q3. Per-category workload shape (the ten categories)

### Takeaway
Two families: (1) **agentic, cache-heavy, long-context** work (coding agents, IT/DevOps, BI/data agents, deep support agents) with ratios of 50–400:1, 50K–200K+ contexts and 85–97% cache hits; (2) **single-shot or short-turn** work (classification, translation, content, extraction, RAG answers, CRM drafting) with ratios from ~1:1 (translation) to ~1,000:1 (classification, extraction), small contexts and low cross-request cache reuse except on shared instruction prefixes.

### Cited Findings
Measured anchors per category (details and links in Q1/Q2):
- Coding: completion 1,500 / 13 tokens median (Azure, Nov 2023) — [Splitwise slides](https://www.cs.cmu.edu/~18742/lectures/19-splitwise.pdf); agent call 61K / 179 median, ~230:1 overall, 90% in-turn cache hit (Jun–Jul 2026) — [arXiv 2608.00101](https://arxiv.org/abs/2608.00101); median request 129K input / ~200 output, 94–97% cached (2026) — [arXiv 2612.11778](https://arxiv.org/abs/2612.11778); programming prompts routinely > 20K tokens (2025) — [arXiv 2601.10088](https://arxiv.org/abs/2601.10088).
- Customer support chat: conversation traces median 1,020 / 129 tokens — [Splitwise slides](https://www.cs.cmu.edu/~18742/lectures/19-splitwise.pdf); human-key traffic ~8:1, ~3.5K tokens per request, 6 turns per conversation (Oct 2026) — [OpenRouter 2026](https://openrouter.ai/state-of-ai/2026); voice turn budget ~1 s — [Twilio](https://www.twilio.com/en-us/blog/developers/best-practices/guide-core-latency-ai-voice-agents).
- Document processing: 1,500–3,000 text tokens + ≤ 1,568 image tokens per PDF page; 600 pages max — [Claude PDF docs](https://platform.claude.com/docs/en/build-with-claude/pdf-support); long-document chat ~8.6K / 182 tokens, ~47:1 by volume (~720 averaged per request) — [arXiv 2407.00079](https://arxiv.org/abs/2407.00079); summarization TTFT SLO 15 s — [arXiv 2401.09670](https://arxiv.org/abs/2401.09670).
- IT/DevOps: Terminal-Bench agent contexts 63.5K–65.1K mean (Qwen), Bash 53–80% of tool calls, 17.6% of runtime in tools — [arXiv 2605.26297](https://arxiv.org/abs/2605.26297).
- Content and marketing: 4.7% of 1P API traffic is "creating marketing materials" (Aug 2025) — [Anthropic EI Sept 2025](https://www.anthropic.com/research/anthropic-economic-index-september-2025-report).
- Search/RAG: default 800-token chunks × up to 20 — [OpenAI file search](https://developers.openai.com/docs/assistants/tools/file-search); GAIA web-research agents spend up to 28.7% of time in WebFetch/WebSearch with 52.5K–54.5K mean contexts — [arXiv 2605.26297](https://arxiv.org/abs/2605.26297).
- Analytics/BI: DABStep/ADE data-agent contexts 37K–60K mean (max 176K), Bash 50.5–87.8% of DABStep tool calls — [arXiv 2605.26297](https://arxiv.org/abs/2605.26297); schema context 4.4K (28 tables) to 100K+ (100–500 tables) per text-to-SQL query — [Strategy](https://www.strategy.com/software/ai-token-cost-and-accuracy-benchmark).
- Sales/CRM: sales tasks cost < 2/3 per task of computer/math tasks; business/recruitment data processing 1.9% of API traffic — [Anthropic EI Sept 2025](https://www.anthropic.com/research/anthropic-economic-index-september-2025-report).
- Translation: target-language token inflation 1.07×–1.85× typical, up to 17× worst case — [Synthorai](https://dev.to/synthorai/which-llm-is-cheapest-for-your-language-tokenizer-costs-measured-1k5m); [DeepLearning.AI](https://www.deeplearning.ai/the-batch/how-the-token-tax-hurts-non-english-users).
- Classification/moderation/routing: classification and tagging = 16% of OpenRouter classified tokens at an average $0.10/M (cheap models); structured output in 25% of human-key requests (2026) — [OpenRouter 2026](https://openrouter.ai/state-of-ai/2026).

### Inferences
Summary table. M = measured anchor exists (see Cited Findings); E = estimate by me from the task's mechanics and the nearest measured anchor. Treat every E cell as a modeling assumption, not data.

| Category | Input:output | Typical / max context | Prompt-cache reuse | Turns / tool calls | Latency | Volume pattern |
|---|---|---|---|---|---|---|
| Coding: completion (tab) | ~115:1 (M, 2023) | 1.5K median (M) / ~8K–32K (E) | High per file prefix (E) | Single shot | ~100–150 ms TTFT (M SLO 0.125 s) | Diurnal, working hours (M) |
| Coding: chat | 3–4× general prompts, > 20K common (M); ~20–50:1 (E) | 20K–60K / 200K (E) | Medium (E) | 2–10 turns (E) | Interactive, seconds | Diurnal (M) |
| Coding: agents | 230:1 (M Copilot), 379:1 (M FreeInference), 94:1 agentic avg (M OpenRouter) | 61K–129K median per call (M) / 200K–1M; P90 turn sums > 2.6M (M) | 90–97% in a turn, ~52% across idle gaps, 6% after model switch (M) | Median 3 turns, 20–42 LLM calls per session; ~1:1 LLM:tool (M); 12–62 turns per benchmark task (M) | TTFT ~4 s tolerated; minutes per turn (M); background agents async | Diurnal 4–5× peak, heavier weekend sessions (M) |
| Customer support chat | ~8:1 for plain chat (M); 20–60:1 with KB retrieval and tools (E) | 4K–16K / 32K–64K (E) | High on system prompt/policies, low on retrieved KB (E) | 2–10 user turns; 3–9 tool calls in τ-bench-like tasks (V) | Chat: first token < 1–2 s (E); voice ~1 s to first audio (V) | Business hours, seasonal and incident spikes (E) |
| Document / data extraction | ~47:1 by volume for long-doc chat (M; ~720 averaged per request); 50–1,000:1 for JSON extraction (E) | 2K–30K per doc (E: 1.5–3K tokens/page) / 150K–1M for 100–600 page files (M limits) | Low across documents; high per document when asking many questions; instruction prefix shared (E) | Single shot or short pipelines (E) | Batch-tolerant; 15 s TTFT acceptable even interactively (M SLO) | Scheduled batch / backlog drains (E) |
| IT & DevOps ops | 50–500:1 (E, by analogy with Terminal-Bench agents) | 43K–65K mean on Terminal Bench / 161K–177K max (M benchmark) | 85–99% within a run (M benchmark) | Tens of turns, Bash-heavy (M benchmark) | Incident response interactive; routine runbooks async (E) | Event-driven bursts on alerts and deploys, plus scheduled jobs (E) |
| Content & marketing | ~1:1 to 10:1 (E: briefs + brand guide in, 500–2,000 words out) | 2K–20K / 64K (E) | Medium: brand guide and templates as shared prefix (E) | Few-turn drafting (E) | Interactive for drafting; bulk SEO/product copy batch (E) | Campaign-driven, bulk jobs (E) |
| Search & RAG | 20–50:1 (E: ~16K retrieved + prompt vs 300–800 out) | 8K–20K (E; M default retrieval ≤ 16K) / 128K; long-doc chat ~8K avg (M) | Low on retrieved chunks; Mooncake saw ≤ 50–55% reusable KV (M) | Single turn or short chat; agentic research 50K+ contexts (M GAIA) | Interactive, sub-second retrieval + seconds to answer (E) | Steady with user traffic, diurnal (E) |
| Analytics & BI | 20–200:1 (E) | 4K–100K+ schema per query (V); data agents 37K–60K mean, max 176K (M benchmark) | High if schema is cached; vendor says often uncached on stateless calls (V) | Text-to-SQL 1–3 calls; data agents 18–108 turns, Bash-heavy (M benchmark) | Ad-hoc interactive; scheduled reports batch (E) | Business hours + scheduled (E) |
| Sales & CRM | 5–30:1 (E) | 2K–20K; call transcripts ~5–10K per 30–60 min (E) | Medium on templates/playbooks (E) | Mostly single shot; enrichment agents do web search loops (E) | Drafting interactive; enrichment/scoring batch (E) | Business hours; nightly CRM syncs (E) |
| Translation & localization | ~1:1 × target/source token inflation (≈ 1:1 to 1:1.85, up to 1:17) (E from V fertility data) | 1K–8K segments + glossary (E) / 32K | High on glossary/style guide prefix (E) | Single shot | Bulk localization batch; live chat/UI interactive (E) | Release-driven bursts and continuous pipelines (E) |
| Classification, moderation, routing | ~100–1,000:1 (E: 100–2K in, 1–20 tokens out) | 0.5K–4K / 16K (E) | Very high on the shared instruction/few-shot prefix (E) | Single shot | Inline moderation/routing: tens–hundreds of ms (E); bulk tagging batch (E) | Steady, follows upstream traffic; backfills in batch (E) |

Per-category notes:
- **Coding** is three workloads, not one. Completion is tiny-output and latency-critical; chat is mid-size; agents dominate tokens (programming > 50% of OpenRouter tokens in late 2025; agentic 79% of tokens by Nov 2026). Agents are the only category with good production data.
- **Support** pairs a cacheable policy/system prefix with per-turn retrieval and a few tool calls (order lookup, refunds). Voice support has the tightest latency of any category (~1 s).
- **Document extraction** is the clearest batch fit: large input, small structured output, no human waiting. Per-page token costs make a 100-page contract 150K–300K text tokens.
- **IT/DevOps** agents look like coding agents (shell-heavy loops) but with event-driven arrival; incident work is latency-sensitive at the turn level and bursty in aggregate.
- **Analytics/BI** cost is dominated by schema and data context, not by the question. Caching the schema prefix or retrieving only relevant tables changes cost by 2–10× (V).
- **Translation** is the only output-heavy category: output tokens roughly equal input, more when the target language tokenizes worse.
- **Classification/moderation** is the most input-dominated single-shot task and the most price-sensitive (OpenRouter: 16% of classified tokens at ~$0.10/M).

### Gaps
- No measured token profiles for support agents, IT/DevOps in production, content/marketing, sales/CRM, translation or moderation; all such cells are estimates.
- No measured per-category multi-turn counts outside coding, except τ-bench secondary figures, OpenRouter's human-vs-agentic split, and IT ops benchmarks: ORCA-bench agents issue 28.2 to 75.5 telemetry commands per task (p. 9), and Cloud-OpsBench models take 5.6 to 15.8 steps a case (Table 5, p. 16).

## Q4. Which categories suit batch or async pricing, and which need low latency?

### Takeaway
Batch/async fits document extraction, bulk classification/tagging, bulk translation/localization, bulk content generation, scheduled analytics and CRM enrichment, and evaluations. Low latency is needed for voice support (~1 s), code completion (~100–150 ms TTFT), inline moderation/routing, and interactive chat/RAG. Interactive coding agents sit in between: humans wait on a turn, but per-request TTFT of ~4 s is tolerated and background agents are fully async.

### Cited Findings
- [M] Batch: 50% off, ≤ 100K requests or 256 MB per batch, most done within 1 hour, 24-hour expiry; meant for large-volume data processing and evaluations. — [Claude batch docs](https://platform.claude.com/docs/en/build-with-claude/batch-processing)
- [M] Docs recommend batches for high-volume PDF processing. — [Claude PDF docs](https://platform.claude.com/docs/en/build-with-claude/pdf-support)
- [M] SLOs used in serving research: code completion TTFT 0.125 s; chatbot TTFT 0.25–4.0 s; summarization TTFT 15 s. — [arXiv 2401.09670](https://arxiv.org/abs/2401.09670)
- [M] Mooncake (long-context chat) used a 30 s TTFT ceiling and 0.1 s TBT. — [arXiv 2407.00079](https://arxiv.org/abs/2407.00079)
- [M] Coding agents: median TTFT ~4 s dominated by queueing; tool execution, not inference, dominates active session time; users idle minutes between turns. — [arXiv 2612.11778](https://arxiv.org/abs/2612.11778); [arXiv 2608.00101](https://arxiv.org/abs/2608.00101)
- [V] Voice: ~600–1,400 ms to first audio; LLM TTFT budget 200–400 ms. — [Twilio](https://www.twilio.com/en-us/blog/developers/best-practices/guide-core-latency-ai-voice-agents); [Deepgram](https://deepgram.com/learn/real-time-voice-ai-stack-agents-architecture-guide)
- [M] API traffic is aperiodic and bursty; conversation traffic follows working hours. — [arXiv 2401.17644](https://arxiv.org/abs/2401.17644)

### Inferences
- Latency tiers (E): **< 300 ms TTFT**: code completion, voice support, inline moderation/routing. **1–5 s**: chat support, RAG answers, coding chat, interactive BI, sales drafting. **Turn-level minutes OK**: interactive coding/IT agents. **Hours OK (batch)**: extraction, bulk tagging, localization, bulk content, scheduled reports, CRM enrichment, evals, background coding agents.
- The batch discount stacks with prompt caching only if the shared prefix survives; the docs' 1-hour cache advice matters for batch extraction with a common instruction block.
- Agent workloads are not batchable in the provider sense (each call depends on the previous tool result) but they are delay-tolerant between turns, which is why idle-aware KV retention (Copilot, FreeInference) is the lever rather than batch pricing.

### Gaps
- No public figure on what share of any provider's tokens runs through batch APIs, or per-category batch adoption.

## Q5. Which categories need long context (1M), and which fit in 32K–128K?

### Takeaway
Only long coding/IT agent sessions, whole-document or multi-document analysis (hundreds of pages), and BI over very large schemas push toward 200K–1M. Classification, translation, content, sales/CRM, support chat and standard RAG fit in 32K; most single coding-agent calls fit in 128K–200K, but long human-driven sessions grow past it and rely on compaction.

### Cited Findings
- [M] Coding-agent production requests: median 129K input; cached prefix grows to hundreds of thousands of tokens. — [arXiv 2612.11778](https://arxiv.org/abs/2612.11778)
- [M] Copilot median call 61K prompt tokens; per-turn summed prompt tokens 23K–1.1M across archetypes. — [arXiv 2608.00101](https://arxiv.org/abs/2608.00101)
- [M] Benchmark agent contexts: means 37K–80K, maxima 86K–177K (Figure 4, p. 5). — [arXiv 2605.26297](https://arxiv.org/abs/2605.26297)
- [M] Agentic requests on OpenRouter average 86.2K tokens vs ~3.5K human (Oct 2026). — [OpenRouter 2026](https://openrouter.ai/state-of-ai/2026)
- [M] PDFs: 1,500–3,000 text tokens per page; 600-page limit applies only with a ≥ 1M context window (100 pages otherwise). — [Claude PDF docs](https://platform.claude.com/docs/en/build-with-claude/pdf-support)
- [V] Enterprise schemas of 100–500+ tables reach 100K+ tokens per query; a full Census schema ≈ 475K tokens. — [Strategy](https://www.strategy.com/software/ai-token-cost-and-accuracy-benchmark); [Neo4j](https://neo4j.com/blog/agentic-ai/how-a-neo4j-semantic-layer-makes-your-text-to-sql-agent-smarter-and-cheaper/)
- [M] Each 1% more input brings only 0.38% more output on the API (diminishing returns to context). — [Anthropic EI Sept 2025](https://www.anthropic.com/research/anthropic-economic-index-september-2025-report)
- [M] Context mutation (compaction etc.) occurs in 56% of agent sessions; removing it raises context length and cost. — [arXiv 2612.11778](https://arxiv.org/abs/2612.11778)

### Inferences
- **Needs 200K–1M (E):** long coding/IT agent sessions without aggressive compaction; whole-contract or filing analysis (100–600 pages ≈ 150K–1.8M text tokens by the per-page figure); BI/data agents over large schemas or raw data dumps; deep research agents accumulating fetched pages.
- **Fits 32K–128K (E):** support chat and support agents, standard RAG (≤ ~16K retrieved), content/marketing, sales/CRM drafting and call summaries, single-document extraction under ~40 pages, text-to-SQL with retrieved schema.
- **Fits ≤ 16K (E):** classification, moderation, routing, segment-level translation.
- Long context changes cost mainly through cache reads (FreeInference: cached input = 73% of API cost), so cache pricing and retention policy matter more than the context-window ceiling for agent categories.

### Gaps
- No production distribution of context length by business category outside coding; the long-context share of document workloads is unmeasured.
- The Copilot paper's per-call context distribution (P90/P99/max) was not extracted beyond medians.
