# Hosted LLM API prompt caching: mechanics and economics (as of 2026-12-15)

All provider docs below were fetched on 2026-12-15 unless noted. Model names (Claude Opus 5.5, GPT-6.x Astra/Sol/Terra/Luna, Gemini 4 Neon/Carbon, Grok 4.7, DeepSeek V4.x, Kimi K3.x, Qwen 4) are as they appear in those docs on that date. Prices are USD per 1M tokens. "x" means a multiple of the model's base (uncached) input price.

## Anthropic Messages API

### Takeaway
Anthropic caching is opt-in, exact-hash prefix caching in the order tools → system → messages. It allows up to 4 breakpoints, or one automatic top-level breakpoint that moves forward each turn, with a 20-block lookback. TTL is 5 min (write 1.25x) or 1 h (write 2x). Reads cost 0.1x by default, but newer models read much cheaper: 0.05x on Opus 5.5 and Sonnet 5.5, 0.025x on Fable/Mythos 5.1/5.2. The minimum cacheable prefix is now 512 tokens on current models. Caches are isolated per workspace on the first-party API, and per organization on Bedrock and Google-managed Vertex.

### Cited Findings
**Breakpoints, placement, lookback**
- At most **4 explicit `cache_control` breakpoints** per request. Automatic caching (top-level `"cache_control": {"type":"ephemeral"}`) uses one of the 4 slots. It puts the breakpoint on the last cacheable block and moves it forward as the conversation grows. The API returns HTTP 400 if 4 explicit breakpoints already exist, or if the last block has a different TTL. If the last block is ineligible, the breakpoint walks back to the nearest eligible block. — [Anthropic prompt caching docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- Amazon Bedrock (`bedrock-runtime`) returns HTTP 400 for top-level automatic `cache_control`; use explicit breakpoints there. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- Cacheable blocks: tool definitions, system blocks, text in user/assistant turns, images and documents in user turns, `tool_use` and `tool_result`. Thinking blocks cannot carry `cache_control` directly. Neither can sub-content such as citations, or empty text blocks. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- Writes happen only at breakpoints; each writes one entry, a hash of the prefix ending at that block. Reads walk backward from a breakpoint, checking up to **20 blocks**, with the breakpoint itself as position 1. A run of consecutive `tool_use` blocks counts as one position, and so does a run of consecutive `tool_result` blocks. If no match is found within 20 positions, lookup stops or resumes at the next explicit breakpoint. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- FAQ: a single breakpoint at the end of the stable content is enough in most cases. Use more only when the conversation pushes the breakpoint 20+ blocks past the last write, or to cache sections that change at different rates. Breakpoints cost nothing in themselves. — [Anthropic docs, FAQ](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)

**Minimum cacheable length** (shorter prompts are silently not cached; no error)
- **512 tokens:** Fable 5.2, Mythos 5.2, Fable 5.1, Mythos 5.1, Opus 5.5, Opus 5, Sonnet 5.5, Fable 5, Mythos 5, Haiku 5.5.
- **1,024:** Opus 4.8, Sonnet 5, Sonnet 4.6, Opus 4.1, Opus 4, Sonnet 4.
- **2,048:** Mythos Preview, Opus 4.7.
- **4,096:** Opus 4.6, Opus 4.5, Haiku 4.5.
- These minimums apply on the Claude API, Claude Platform on AWS, Microsoft Foundry and Google-managed Claude on Google Cloud. Bedrock (`bedrock-mantle`) uses its own minimums and field names. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)

**TTL and pricing**
- TTLs: `5m` (default) and `1h` (`"ttl":"1h"`). Each hit refreshes the lifetime at no charge. The lifetime starts at the **start of the request**, not at the end of the response: a 4-minute stream leaves about 1 minute for the follow-up to reuse the prefix. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- Multipliers: 5-min write **1.25x**; 1-hour write **2x**; read **0.1x** by default. Exceptions: **0.05x** for Opus 5.5 and Sonnet 5.5; **0.025x** for Fable 5.2, Mythos 5.2, Fable 5.1 and Mythos 5.1. The multipliers stack with the Batch discount, long-context pricing and data-residency pricing. On models priced by prompt length, cache reads and writes count toward that length. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- Selected prices (base / 5m write / 1h write / read / output): Opus 5.5 $4 / $5 / $8 / $0.20 / $20. Sonnet 5.5 $2 / $2.50 / $4 / $0.10 / $10. Fable 5.2 $8 / $10 / $16 / $0.20 / $40. Opus 4.5–4.8 $5 / $6.25 / $10 / $0.50 / $25. Sonnet 4.x $3 / $3.75 / $6 / $0.30 / $15. Haiku 5.5 (≤100K-token prompts) $0.10 / $0.125 / $0.20 / $0.01 / $0.50, and above 100K $0.50 / $0.625 / $1 / $0.05 / $2.50. Haiku 4.5 $1 / $1.25 / $2 / $0.10 / $5. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- Mixing TTLs: 1-h entries must come **before** 5-min entries. Billing uses three positions: A = tokens at the last hit, B = the last 1-h breakpoint after A, C = the last breakpoint. A is billed as read, (B−A) as a 1-h write, (C−B) as a 5-min write. A request that reads a 5-min entry restarts its 5-min lifetime even if it sets `ttl:"1h"`. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- Rate limits: cache hits are not deducted against rate limits (stated in the 1-hour cache section). — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- Batch API: hits are best-effort. Suggested pattern: send one request with the shared prefix and a 1-h breakpoint, wait for it to complete, then submit the rest. — [Anthropic docs, FAQ](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- Pre-warming: send `max_tokens: 0`. Output is not billed, but a write is billed if the prefix was not cached. Pre-warming is rejected with `stream:true`, with extended thinking, with structured outputs, with forced `tool_choice` (`tool`/`any`) and inside Message Batches. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- Concurrency: an entry becomes usable only after the first response **starts**. For parallel fan-out, send one request and wait for its stream to begin before sending the rest. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)

**What invalidates the cache** (hierarchy tools → system → messages; a change invalidates its own level and every later level)
- Tool definitions (names, descriptions, parameters): invalidate tools, system and messages.
- Web-search toggle, citations toggle, speed setting (`speed:"fast"` vs standard): invalidate system and messages.
- `tool_choice` change: invalidates messages only.
- Adding or removing images anywhere: invalidates messages only.
- Thinking parameters (mode, `budget_tokens`): always invalidate messages, and on some models tools and system too, because the configuration is rendered into the prompt.
- `output_config.effort`: can invalidate messages, and on some models tools and system. Setting effort to the model default is the same as omitting it. A per-message effort change in a `role:"system"` message keeps the prefix.
- Thinking blocks: on Opus 4.5+, Sonnet 4.6+, Haiku 5.5 and all Fable/Mythos models, thinking blocks are preserved by default, so non-tool-result user turns don't break the cache. On other models, earlier thinking blocks are stripped and later messages leave the cache. A dropped, non-preserved thinking block changes the prefix from that block onward. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- A mid-conversation `{"role":"system"}` message inside `messages` keeps the cache, where editing the top-level `system` would break it. This works on Fable 5.x, Mythos 5.x, Opus 5.5, Opus 5, Opus 4.8, Sonnet 5.5 and Haiku 5.5, but not on Sonnet 5. The beta header `inline-tools-2026-09-15` lets you add or change tools mid-conversation through a `tool_addition` block in such a system message, leaving `tools` unchanged. Exception: a `tools` array with no non-deferred tool takes one full miss on the first such addition. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- Matching is exact: 100% identical text and images up to the marked block. The troubleshooting note warns that `tool_use` input keys must keep a stable order, since Swift and Go randomize map key order. The docs mention a "cache diagnostics" tip that compares consecutive requests and reports where the prefix diverged. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)

**Isolation and data handling**
- Caches are never shared across organizations, even for identical prompts. On the Claude API, Claude Platform on AWS and Microsoft Foundry, caches are also isolated **per workspace**. On Google-managed Claude on Google Cloud and on Amazon Bedrock, isolation is per organization only. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- KV-cache representations and cryptographic hashes are held **in memory only, not at rest**. Raw prompt text is not stored. Entries live at least 5 min or 1 h, then are deleted "promptly, though not immediately". Caching is ZDR-eligible and HIPAA-ready. There is no manual cache clear. — [Anthropic docs, Data retention + FAQ](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)

**Usage reporting**
- `cache_creation_input_tokens` (equals `cache_creation.ephemeral_5m_input_tokens + ephemeral_1h_input_tokens`), `cache_read_input_tokens`, and `input_tokens`. `input_tokens` counts only the uncached tokens **after the last breakpoint**, not the whole input. Total input = read + creation + input_tokens; for example, 100,000 + 0 + 50 = 100,050. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- Managed Agents: caching is always on with a 5-min default, and reads and writes appear in session usage. — [Anthropic docs, Availability](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)

### Inferences
- Agent-turn cost on Anthropic is roughly 0.1x (or 0.05x/0.025x) × the cached prefix, plus 1.25x × the new delta (the last assistant turn and the tool results). A 5-min write pays back on the first hit: 1.25 + 0.1 = 1.35 against 2.0 uncached. A 1-h write (2x) pays back only from the **second** hit: 2 + 0.1 = 2.1 against 2.0 after one hit, 2.2 against 3.0 after two. Use 1 h only when gaps between turns can pass 5 min, for example a human in the loop or long tool runs.
- The 20-block lookback with collapsed tool_use/tool_result runs means one automatic breakpoint follows a normal agent loop. A harness that inserts many small non-tool blocks per turn should add an explicit second breakpoint so the previous write stays inside the window.
- Because the lifetime counts from the request start, long streamed generations eat into the 5-min window. Agents with slow tools or long outputs should consider 1 h on the stable head (tools + system + skills) and 5 min on the conversation tail, keeping the required order: 1 h before 5 min.
- Thinking and effort settings are rendered into the prompt. A harness that changes effort or thinking budget per turn breaks the cache unless it uses the per-message system-role mechanism on models that support it.

### Gaps
- The docs give no date for the change from per-organization to per-workspace isolation. I did not verify the exact effective date and it should be checked in the API release notes.
- The beta header name and response shape of the "cache diagnostics" feature were not captured; the docs only mention it as a tip.
- Whether "cache hits are not deducted against rate limits" applies to every model and tier (ITPM vs older models) was not confirmed beyond that one statement.

## OpenAI (Chat Completions and Responses)

### Takeaway
OpenAI now runs two regimes. **Before GPT-5.6**, caching is automatic with no write fee: 1,024-token minimum, `cached_tokens` rounded down to 128-token steps, routing by a prefix hash plus `prompt_cache_key` (about 15 RPM per key/prefix before overflow), and `prompt_cache_retention` `in_memory` (about 5–10 min, up to 1 h) or `24h`. **From GPT-5.6** (announced 2026-09-22), there are explicit breakpoints, implicit/explicit modes and pre-warming. TTLs are `30m` (write 1.25x) or `12h` (write 2.5x, Responses only), reads 0.1x (0.05x on GPT-6.1+ Sol/Terra and 6.2+/6.3 Astra), and `cached_tokens` counts are exact. Cached tokens still count toward TPM.

### Cited Findings
**Basics and minimums**
- Caching is enabled by default and caches KV tensors for a shared prefix, not prompt text. Discounts reach "up to 95%". The cacheable prefix includes instructions, developer messages, tool definitions and history with text, images, documents and supported audio. — [OpenAI prompt caching guide](https://developers.openai.com/api/docs/guides/prompt-caching)
- Minimum: **1,024 visible input tokens on GPT-5.6+**; OpenAI's hidden system content doesn't count. On earlier models the minimum varies with tools, images, output schemas, reasoning effort and verbosity. — [OpenAI guide](https://developers.openai.com/api/docs/guides/prompt-caching)
- Reported tokens: on earlier models, `cached_tokens` = the last matched breakpoint minus hidden system tokens, **rounded down to a multiple of 128**. On GPT-5.6+, `cached_tokens` reports the exact eligible boundary. New fields: `usage.input_tokens_details.cache_write_tokens`, with `cache_write_tokens_details.ttl_30m_tokens` / `ttl_12h_tokens`. — [OpenAI guide](https://developers.openai.com/api/docs/guides/prompt-caching)

**Retention and pricing**
- GPT-5.6+: `prompt_cache_options.ttl` = `"30m"` (minimum 30 min, the default) or `"12h"` (minimum 12 h, Responses API only). A per-breakpoint `prompt_cache_breakpoint.ttl` can override it. Invalid values return 400. OpenAI may keep entries longer than the minimum. — [OpenAI guide](https://developers.openai.com/api/docs/guides/prompt-caching)
- GPT-5.6+ writes: **1.25x** (30m) or **2.5x** (12h). These are total rates, not surcharges. Reads: **0.1x**, or **0.05x** for GPT-6.3 Astra, GPT-6.2 Astra, GPT-6.2 Sol, GPT-6.1 Sol and GPT-6.1 Terra. Earlier models: no write charge, and the cached rate depends on the model. — [OpenAI guide](https://developers.openai.com/api/docs/guides/prompt-caching)
- Earlier models: `prompt_cache_retention` = `in_memory` (about 5–10 min of inactivity, up to 1 h) or `24h` (typically about 30 min, up to 24 h). Extended `24h` retention is supported on gpt-5.5, gpt-5.5-pro, gpt-5.4, gpt-5.2, gpt-5.1-codex-max, gpt-5.1, gpt-5.1-codex, gpt-5.1-codex-mini, gpt-5.1-chat-latest, gpt-5, gpt-5-codex and gpt-4.1. GPT-5.5 and 5.5 Pro support `24h` only. Orgs without ZDR default to `24h`; ZDR orgs default to `in_memory`. — [OpenAI guide](https://developers.openai.com/api/docs/guides/prompt-caching)
- Pricing page (input / cached / 30m write / 12h write / output):
  - gpt-6.3-astra and gpt-6.2-astra: $8 / $0.40 / $10 / $20 / $40.
  - gpt-6-astra: $10 / $1.00 / $12.50 / $25 / $50.
  - gpt-6.2-sol and gpt-6.1-sol: $2 / $0.10 / $2.50 / $5 / $10.
  - gpt-6-sol: $2 / $0.20 / $2.50 / $5 / $10.
  - gpt-6.1-terra: $1 / $0.05 / $1.25 / $2.50 / $5.
  - gpt-6-luna: $0.10 / $0.01 / $0.125 / $0.25 / $0.50.
  - gpt-5.6-sol: $5 / $0.50 / $6.25 / $12.50 / $30.
  - gpt-5.5 (<272K): $5 / $0.50, no write prices.
  - gpt-5.4: $2.50 / $0.25. gpt-5.1: $1.25 / $0.125.
  - gpt-4.1: $2 / $0.50 (0.25x). gpt-4.1-mini: $0.40 / $0.10.
  - Above 272K input tokens, long-context rates apply to the whole request. — [OpenAI pricing](https://developers.openai.com/api/docs/pricing)
- Cached input tokens **still count toward TPM** rate limits. — [OpenAI guide](https://developers.openai.com/api/docs/guides/prompt-caching)
- **Gotcha:** on GPT-6.2+ models, top-level `instructions` are billed at the uncached rate on every request. OpenAI advises putting reusable instructions in a `developer` message at the start of `input`. — [OpenAI guide](https://developers.openai.com/api/docs/guides/prompt-caching)

**Routing and `prompt_cache_key`**
- Caches live on individual machines. Routing depends on machine load, on a hash of the initial tokens after hidden OpenAI content (tool definitions included when present), and on `prompt_cache_key`. The number of hashed tokens is not specified and varies by model. Traffic above **about 15 requests/min** can overflow to other machines. — [OpenAI guide](https://developers.openai.com/api/docs/guides/prompt-caching)
- Before GPT-5.6: use a stable key for requests that share a prefix, aim for about 15 RPM total per key, and split heavier traffic across keys with a deterministic mapping. 15 RPM is guidance, not a hard limit. On GPT-5.6+, the key is optional and serves per-customer/user/workspace cache accounting; the guide says it "also helps prevent cache-hit probing across users". — [OpenAI guide](https://developers.openai.com/api/docs/guides/prompt-caching)

**GPT-5.6+ controls and what breaks the cache**
- `prompt_cache_options.mode` = `implicit` | `explicit`, plus `prompt_cache_breakpoint`. Explicit-only mode avoids cache writes for changing suffixes. `prompt_cache_options.prewarm: true` prepares the cache without generating output. — [OpenAI guide](https://developers.openai.com/api/docs/guides/prompt-caching)
- Settings that alter the prefix: `model`, `tools`, `parallel_tool_calls`, `text.format` (structured-output schema), `reasoning.effort`, `text.verbosity`, `image.context_compression`, `context_management` (compaction). Recommended workarounds:
  - Change effort with a `configuration_update` input item instead of editing top-level `reasoning.effort`.
  - On GPT-6+, append a format update so the original schema stays in the prefix.
  - Use `tool_choice:"none"` or `allowed_tools` instead of removing tools.
  - Set `image.context_compression` to the same explicit value over WebSocket and HTTP. — [OpenAI guide](https://developers.openai.com/api/docs/guides/prompt-caching)
- Diagnostics (Responses API, GPT-5.6+): set `prompt_cache_options.comparison_response_id` to a recent response ID and read `prompt_cache_diagnostics`.
  - Results: `cache_hit`, `cache_miss`, `comparison_response_not_found`, `unavailable`.
  - Miss reasons: `model_changed`, `prompt_cache_key_changed`, `service_tier_changed`, `tools_changed`, `text_format_changed`, `reasoning_effort_changed`, `verbosity_changed`, `context_compacted`, `input_changed` (for example, a timestamp or request ID in a developer message).
  - Each report gives only the first reason, plus `comparison_reusable_tokens` and `cache_missed_tokens`. There is no extra cost. — [OpenAI cache diagnostics](https://developers.openai.com/api/docs/guides/prompt-caching/diagnostics)
- Note that `service_tier_changed` and `model_changed` are miss reasons, so switching to Flex or Fast mode, or falling back to another model, breaks reuse. — [OpenAI cache diagnostics](https://developers.openai.com/api/docs/guides/prompt-caching/diagnostics)

**Hit-rate evidence and `previous_response_id`**
- OpenAI's "better prompt caching for GPT-6" post (2026-09-22) reports:
  - Discounts on prefixes "reused within a 30-minute window".
  - GitHub Copilot cut the share of prompt tokens needing fresh processing by >50%.
  - Manus's hit rate went from about 85% to consistently >90%.
  - A session-agent team went from 83% to 91%, with cache writes down about two-thirds and inference cost down 36%.
  - Another customer saw a 20% cost reduction. — [OpenAI blog](https://openai.com/index/better-prompt-caching-for-gpt-6/)
- No official statement was found that `previous_response_id` guarantees cache reuse. Community reports conflict. One forum thread reports consistent cache breaks with o4-mini plus `previous_response_id`; another reports that moving GPT-5 traffic to the Responses API largely fixed low hit rates. Both are anecdotal. — [OpenAI community: o4-mini](https://community.openai.com/t/consistent-cache-breaks-with-o4-mini-and-previous-response-id/1252963); [OpenAI community: GPT-5 caching](https://community.openai.com/t/caching-is-borked-for-gpt-5-models/1359574)

**Isolation and retention**
- Caches are not shared across organizations or regional processing boundaries. All caching features are ZDR-compatible. KV tensors may be stored as encrypted application state in **GPU-local storage, for at most 24 h**. There is no manual clear. — [OpenAI guide](https://developers.openai.com/api/docs/guides/prompt-caching)

### Inferences
- On GPT-5.6+, implicit mode writes (and bills 1.25x) every new eligible prefix, including volatile suffixes. An agent harness should use explicit mode with breakpoints on the stable head and on the last stable turn, so that tool results which will never be reused are not written.
- A 12h write (2.5x) needs two reads to beat no caching (2.5 + 0.2 = 2.7 vs 3.0), or one read at 0.05x plus more. It suits shared skill and tool heads reused across many sessions, not single conversations.
- With pre-5.6 models, `prompt_cache_key` = session ID is the main lever, and agents above about 15 RPM on one prefix should shard keys deterministically.
- Put the system prompt in a leading `developer` message, not `instructions`, on GPT-6.2+.

### Gaps
- The exact number of prefix tokens used for the routing hash is undocumented ("varies by model"). The guide no longer states the historic "first ~256 tokens" figure, so that should not be relied on.
- No official hit-rate statistics for `previous_response_id` vs full-history resend were found.
- The release date of GPT-5.6, and whether pre-5.6 models will get the new controls, were not confirmed.
- The "up to 95%" figure in the guide and the "up to 90%" figure in the September 2026 blog are consistent with the later addition of 0.05x read models, but this is not stated explicitly.

## Google Gemini API

### Takeaway
Implicit caching is on by default for Gemini 2.5 and newer. Minimums are 4,096 tokens on Gemini 3.x/4 and 2,048 on 2.5. Read discounts are 95% on Gemini 4 and 90% on 3.x (80% for 3.1 Pro on Flex/Batch). There is no storage or write fee today, but **from 2027-01-12 Gemini 4 cache writes cost 1.25x**, with a 5-min minimum TTL. Explicit `CachedContent` (default TTL 1 h, no TTL bounds, hourly storage fee) exists only on Gemini 2.5/3 via `generateContent`, not on Gemini 4 or the Interactions API.

### Cited Findings
- Implicit caching is enabled by default on all Gemini 2.5+ models. Minimum input: **4,096** tokens for Gemini 4 and 3 models, **2,048** for Gemini 2.5. Discounts:
  - Gemini 4 Neon/Carbon/Hydrogen/Argon: 95% on all tiers.
  - Gemini 3.8 Flash and 3.6 Flash: 90%.
  - Gemini 3.1 Pro Preview: 90% on Standard/Priority, 80% on Flex/Batch. — [Gemini caching docs](https://aistudio.google.com/docs/caching)
- Implicit retention is best-effort with no guaranteed window: up to 24 h in RAM. On Gemini 4, evicted prefixes may persist in **encrypted SSD storage up to 12 h** from creation. Projects with an approved ZDR exception stay RAM-only. Entries are isolated to the project. — [Gemini caching docs](https://aistudio.google.com/docs/caching)
- **Gemini 4 trailing window:** every request recomputes at least a trailing **2,050-token** window at standard input rates. — [Gemini caching docs](https://aistudio.google.com/docs/caching)
- Upcoming change on **2027-01-12**: Gemini 4 cache writes cost **1.25x** the tier's base input rate. Reads stay at **0.05x**. The default TTL becomes a minimum of 5 min for the read discount. Opt out of writes per request with `cache_control={"mode":"off"}`. Gemini 3 and earlier, and Batch jobs, are unchanged "for now". — [Gemini caching docs](https://aistudio.google.com/docs/caching); [Gemini pricing](https://aistudio.google.com/docs/pricing)
- Explicit caching (`caches.create`, `v1beta`, Beta): Gemini 3 and 2.5 via `generateContent` only, "not supported" on Gemini 4 or the Interactions API.
  - Default TTL is **1 hour**, with "no minimum or maximum bounds".
  - Only `ttl`/`expire_time` can be updated.
  - Examples cache `system_instruction` and `contents`.
  - Storage is billed by TTL × cached tokens.
  - Implicit caching does not apply when a request uses an explicit cache. — [Gemini caching docs (generateContent)](https://aistudio.google.com/docs/caching?generate-content=true)
- Pricing (standard tier; input / cached read / storage per 1M tokens per hour):
  - gemini-4-carbon $4.00 / $0.20 / n/a (implicit only); gemini-4-neon $3.00 / $0.15; gemini-4-hydrogen $1.50 / $0.075.
  - gemini-3.8-flash and 3.6-flash $0.75 / $0.075 / $0.50 through 2026-12-31, then $1.50 / $0.15 / $1.00 from 2027-01-01.
  - gemini-3.5-flash-lite $0.30 / $0.03 / $1.00. gemini-3.1-flash-lite $0.25 / $0.025 / $1.00.
  - gemini-3.1-pro-preview $2.00 / $0.20 / **$4.50** (≤200k), $4.00 / $0.40 (>200k).
  - gemini-2.5-flash-lite $0.10 / $0.01 / $1.00.
  - gemini-4-argon is deprecated and routes to Carbon after 2026-12-15. — [Gemini pricing](https://aistudio.google.com/docs/pricing)
- Usage fields: the Interactions API reports `usage.total_cached_tokens` and `usage.total_input_tokens` (hit rate = cached/input). `generateContent` reports `usage_metadata.cached_content_token_count`. — [Gemini caching docs](https://aistudio.google.com/docs/caching)
- Guidance:
  - Order content static to volatile: tools → `system_instruction` → shared context → timestamps, IDs and the user query last.
  - Send requests that share a prefix close together in time.
  - Keep `tools`, `system_instruction` and `generation_config` identical across calls.
  - Keep `thinking_level` constant within a session.
  - Keep-alive or priming requests do not guarantee retention. — [Gemini caching docs](https://aistudio.google.com/docs/caching)

### Inferences
- For a Gemini 4 harness, the 4,096-token minimum and the 2,050-token trailing recompute mean short agent turns get little benefit. The stable head (tools + system + skills) should clearly exceed 4K tokens to be worth anything.
- After 2027-01-12, Gemini 4 economics will look like Anthropic's 5-min tier: 1.25x write, 0.05x read. Volatile one-off requests should send `cache_control={"mode":"off"}` to avoid paying write fees.
- Explicit `CachedContent` storage on 3.1 Pro ($4.50 per M tokens per hour) is worthwhile only for large, heavily reused contexts. For example, a 100K-token cache costs about $0.45/h, while each read saves $0.18 against uncached input ($0.20 vs $0.02 per 100K at the cached rate), so you need more than 2.5 reads per hour to break even.

### Gaps
- Per-model minimum token counts for explicit caching are not on the current page ("varies by model").
- The page gave no explicit-cache discount percentage separate from the pricing table.
- Whether Vertex AI pricing and isolation differ from the Gemini Developer API was not researched.

## xAI Grok and others (DeepSeek, Moonshot/Kimi, Alibaba Qwen, Mistral)

### Takeaway
xAI, DeepSeek and Mistral run automatic, best-effort prefix caching with no write fee. xAI's cached input is about 15–25% of the input price and it routes with `x-grok-conv-id` / `prompt_cache_key`. DeepSeek's disk cache charges about 2–3.3% of the miss price. Mistral uses 64-token blocks at 10%. Kimi and Alibaba Model Studio have copied Anthropic's design: 5m/1h TTL, separately billed writes, `cache_control`, 4 markers and a 20-block lookback on Alibaba.

### Cited Findings
**xAI Grok**
- Caching is automatic on all `grok` language models. Matching starts at the beginning of the messages array, and the leading run of exactly matching messages is served from cache. Entries can be evicted at any time under memory pressure, restarts or load. Caches are **per server**. — [xAI: how it works](https://docs.grok.com/developers/advanced-api-usage/prompt-caching/how-it-works); [xAI: best practices](https://docs.grok.com/developers/advanced-api-usage/prompt-caching/best-practices)
- Routing hint: the `x-grok-conv-id` HTTP header, or the `prompt_cache_key` body field (equivalent), sends requests with the same ID to the same server. xAI advises always setting a stable UUID or session ID. Changing or omitting the key cannot reliably force a miss; to prevent matches, change the start of the prompt. — [xAI: best practices](https://docs.grok.com/developers/advanced-api-usage/prompt-caching/best-practices); [xAI: maximizing hits](https://docs.x.ai/developers/advanced-api-usage/prompt-caching/maximizing-cache-hits)
- "Any edit, removal, or reorder breaks the cache from that point onward." Only append messages. Tool calls and tool results are part of the cacheable prefix. Caching works with streaming. — [xAI: best practices](https://docs.grok.com/developers/advanced-api-usage/prompt-caching/best-practices)
- Usage fields: `usage.prompt_tokens_details.cached_tokens` (Chat Completions) and `usage.input_tokens_details.cached_tokens` (Responses). No write fee is mentioned. Reasoning tokens are billed at the completion price. Above the long-context threshold, cached and uncached tokens both move to long-context rates. — [xAI: usage and pricing](https://docs.grok.com/developers/advanced-api-usage/prompt-caching/usage-and-pricing)
- Prices (input / cached / output, <200k prompt): grok-4.7 and grok-4.6 $2.00 / $0.50 / $6.00 (cached = 0.25x). grok-4.5 $2.00 / $0.30 / $6.00 (0.15x). grok-4.3 and the grok-4.20-0309 family $1.25 / $0.20 / $2.50 (0.16x). At ≥200k, all rates double for the whole request. — [xAI models](https://docs.grok.com/docs/models)
- xAI docs state no minimum token count, no TTL and no isolation scope. — [xAI: how it works](https://docs.grok.com/developers/advanced-api-usage/prompt-caching/how-it-works)

**DeepSeek**
- A disk-based context cache is on for all users with no code changes. A hit requires a full match of a stored "cache prefix unit". Prefixes are stored at the end of user input and of model output, when a common prefix is detected across requests, and at fixed intervals for long inputs (interval not stated). Building the cache takes seconds. Unused caches clear within "a few hours to a few days". Caching is best-effort. — [DeepSeek KV cache guide](https://api-docs.deepseek.com/guides/kv_cache)
- Usage fields: `prompt_cache_hit_tokens` and `prompt_cache_miss_tokens`. — [DeepSeek KV cache guide](https://api-docs.deepseek.com/guides/kv_cache)
- Prices (hit / miss / output, off-peak vs peak):
  - deepseek-flash (V4.1-Flash-1214): $0.003 / $0.15 / $0.60 off-peak; $0.006 / $0.30 / $1.20 peak. A hit costs 2% of a miss.
  - deepseek-v4-pro (V4-Pro-0813): $0.022 / $0.66 / $1.98 off-peak; $0.044 / $1.32 / $3.96 peak. A hit costs about 3.3% of a miss.
  - Peak hours are 01:00–04:00 and 06:00–10:00 UTC, Monday to Friday; all other times are off-peak at half price. — [DeepSeek pricing](https://api-docs.deepseek.com/quick_start/pricing)

**Moonshot / Kimi (platform.kimi.ai)**
- Chat Completions and Responses: if `prompt_cache_options` is omitted, eligible prefixes are written automatically with a `5m` TTL and **Cache Write is billed**. Options are `{"mode":"implicit","ttl":"5m"|"1h"}`. The Anthropic-compatible Messages endpoint uses top-level `cache_control` only; markers inside the body are ignored. The TTL is locked at first write. Hits renew the entry for its TTL at no charge. 5m and 1h entries don't share. Content smaller than one block is billed as a miss; the block size is not stated. — [Kimi context caching](https://platform.kimi.ai/docs/guide/context-caching)
- kimi-k3.1-pro: miss $2.00, 5m write $2.00 (1.0x), 1h write $4.00 (2x), hit $0.20 (0.1x). Cache is shared within an organization and isolated across organizations. Usage fields include `prompt_tokens_details.cache_write_tokens` and headers `Msh-Usage-Cache-Write-Tokens-5m` / `-1h`. — [Kimi context caching](https://platform.kimi.ai/docs/guide/context-caching)

**Alibaba Model Studio (Qwen, plus hosted Kimi, GLM and DeepSeek)**
- **Explicit:** `cache_control: {"type":"ephemeral"}` on a content block.
  - At least **1,024 tokens** per cache block.
  - **5-min TTL** that resets on each hit; `ttl:"1h"` only for kimi-k3.1-pro and kimi-k3.
  - Up to **4 markers**; with more, only the last 4 take effect.
  - Backward lookback of **20 content blocks**.
  - The cache is created after the model responds.
  - Pricing: creation **125%** (Kimi 100% for 5m, 200% for 1h), hits **10%**. — [Alibaba context cache](https://www.alibabacloud.com/help/en/model-studio/context-cache)
- **Implicit:** automatic and **cannot be disabled**. Minimum common prefix is 1,024 tokens (512 for Zhipu-deployed GLM). Hits typically cost **20%** of input (10% for deepseek-v4-pro-0813 and deepseek-v4-flash-0731). There is no fixed TTL. OpenAI-compatible Batch with file input gets no discount. — [Alibaba context cache](https://www.alibabacloud.com/help/en/model-studio/context-cache)
- Explicit and implicit modes are mutually exclusive per request. Cache data is isolated **per account and per model**. — [Alibaba context cache](https://www.alibabacloud.com/help/en/model-studio/context-cache)

**Mistral**
- The `prompt_cache_key` (stable conversation, session or workflow ID; no secrets) raises the chance of a hit without guaranteeing one. Cache blocks are **64 tokens**, so `cached_tokens` is a multiple of 64 and prompts under 64 tokens never hit. Cached input is billed at **10%** of standard for most models. Usage field: `usage.prompt_tokens_details.cached_tokens`. TTL and isolation are not stated. — [Mistral prompt caching](https://docs.mistral.ai/inference/conversations/advanced/prompt-caching)

### Inferences
- xAI's cached discount (75–85%) is noticeably shallower than Anthropic, OpenAI or Gemini (90–97.5%). The key-based routing hint matters more there than any layout trick.
- DeepSeek's disk cache also stores at the end of model output, so an appended-history agent loop should hit almost all of the previous turn. Because peak pricing doubles every rate, scheduling batch agent work off-peak stacks with the cache discount.
- On Alibaba, the explicit and implicit modes are exclusive, and the explicit mode charges a 125% write. Agent loops with highly regular prefixes may do better on implicit mode (20%, no write fee) than explicit mode (125% write, 10% read) unless turns reuse the prefix many times within 5 min. Explicit wins after roughly 3+ reuses per write.

### Gaps
- xAI documents no minimum length, TTL or isolation scope; the "What breaks caching" subpage was not fetched.
- DeepSeek's prefix unit size (historically 64 tokens) and its current isolation guarantee are not on the current docs page. Per-user isolation was observed in 2024 by Gu et al.; see the isolation section.
- Kimi's block size and minimum are unstated. Search results mentioned a Kimi K3 price of $3.00 miss / $0.30 hit, which I did not verify on the official page.
- Mistral's TTL, isolation, and whether caching happens without a key are unstated.

## Across providers: what breaks caches, best practice for agents, routing hints

### Takeaway
Every provider matches exact token prefixes, so any byte change before a point invalidates everything after it. The documented breakers are: timestamps or IDs in the head; tool add, remove, reorder or schema edits; unstable JSON key order; model, tier or reasoning-setting changes; image toggles; compaction or rewriting history; and switching the output schema. Official guidance converges on the same plan: static head (tools → system → shared docs), append-only history, state changes delivered as new messages, never swapping tools or models mid-session, cache-safe forks for compaction, and monitoring hit rate. Routing hints exist only on OpenAI (`prompt_cache_key`), xAI (`x-grok-conv-id`/`prompt_cache_key`) and Mistral (`prompt_cache_key`). Anthropic, Gemini, DeepSeek and Kimi rely on content hashing alone.

### Cited Findings
- Anthropic's Claude Code engineering post (Thariq Shihipar, 2026-04-30) gives this prompt order: static system prompt + tools (cached globally) → CLAUDE.md (per project) → session context → messages. — [Claude blog: Prompt caching is everything](https://claude.dev/blog/lessons-from-building-claude-code-prompt-caching-is-everything/)
  - Past breakages came from a timestamp in the static system prompt, nondeterministic shuffling of tool definitions, and changing tool parameters (which agents the Agent tool may call).
  - Updates go in the next user message or tool result inside a `<system-reminder>`, not in system-prompt edits.
  - Don't switch models mid-session, because caches are model-specific. Switching from Opus to Haiku at 100K tokens costs more than letting Opus answer; use subagents with a hand-off instead.
  - Never add or remove tools. Plan mode is itself a tool, and deferred tools are sent as stable `defer_loading: true` stubs.
  - Compaction should be a "cache-safe fork" that reuses the parent's exact system prompt, context and tools, and appends the compaction prompt as the last user message.
  - The team alerts on cache hit rate and declares SEVs when it drops; "a few percentage points" of miss rate significantly affect cost and latency.
- OpenAI: keep the prefix stable with static content first; append rather than rewrite history, since summarization, compaction or truncation can reset reuse; keep tools stable, using `tool_choice:"none"` or `allowed_tools` instead of removal; change effort with `configuration_update`; track `cached_tokens` and `cache_write_tokens`. — [OpenAI guide](https://developers.openai.com/api/docs/guides/prompt-caching)
- Gemini: tools → `system_instruction` → shared context → timestamps, IDs and query last; keep `generation_config` and `thinking_level` constant; send related requests close together. — [Gemini caching docs](https://aistudio.google.com/docs/caching)
- Kimi: no timestamps or random IDs in the prefix; keep fixed content identical in order and text; schedule recurring tasks within the TTL. — [Kimi context caching](https://platform.kimi.ai/docs/guide/context-caching)
- xAI: always set a stable conversation key; only append; put system prompt, few-shot examples and documents first; watch `cached_tokens`. — [xAI best practices](https://docs.grok.com/developers/advanced-api-usage/prompt-caching/best-practices)
- JSON key order: Anthropic's troubleshooting note says Swift and Go randomize key order, so `tool_use` input keys must be serialized stably. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- Exactness: Anthropic requires 100% identical segments, text and images included, and keys caches on a cryptographic hash of the prompt up to the breakpoint. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- Routing and affinity hints:
  - OpenAI: `prompt_cache_key`, about 15 RPM per key before overflow. — [OpenAI guide](https://developers.openai.com/api/docs/guides/prompt-caching)
  - xAI: `x-grok-conv-id` / `prompt_cache_key` for same-server routing. — [xAI best practices](https://docs.grok.com/developers/advanced-api-usage/prompt-caching/best-practices)
  - Mistral: `prompt_cache_key`. — [Mistral docs](https://docs.mistral.ai/inference/conversations/advanced/prompt-caching)
  - Anthropic: the only placement advice is about warm-up ordering; for parallel requests, wait for the first response to start. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)

### Inferences
Cross-provider summary as of 2026-12-15, compiled from the sources above. "Read" is the cached-read multiple of base input.

| Provider | Mode | Min tokens | TTL options | Write cost | Read | Routing hint | Isolation |
|---|---|---|---|---|---|---|---|
| Anthropic (current models) | opt-in, ≤4 breakpoints or auto; 20-block lookback | 512 (newest) to 4,096 | 5m / 1h, refreshed on hit | 1.25x / 2x | 0.1x; 0.05x Opus/Sonnet 5.5; 0.025x Fable/Mythos 5.1–5.2 | none | workspace (1P API, AWS, Foundry); org (Bedrock, Vertex) |
| OpenAI GPT-5.6+ | implicit or explicit breakpoints, prewarm | 1,024 visible | 30m / 12h (Responses only) | 1.25x / 2.5x | 0.1x; 0.05x newest GPT-6.x | `prompt_cache_key` (accounting, anti-probing) | org + region |
| OpenAI pre-5.6 | automatic | ~1,024, 128-token steps | in_memory (5–10 min, ≤1h) / 24h | none | model-specific, e.g. 0.1x GPT-5.x, 0.25x GPT-4.1 | `prompt_cache_key`, ~15 RPM | org + region |
| Gemini 4 | implicit only | 4,096 (+2,050 trailing recompute) | best-effort, ≤24h RAM, ≤12h SSD | none; **1.25x from 2027-01-12** | 0.05x | none | project |
| Gemini 2.5/3.x | implicit + explicit CachedContent | 2,048 (2.5) / 4,096 (3.x) implicit | explicit default 1h, unbounded | storage per hour (e.g. $4.50/M/h on 3.1 Pro) | 0.1x (0.2x Flex/Batch on 3.1 Pro) | none | project |
| xAI Grok | automatic, per server | unstated | eviction any time | none stated | 0.15–0.25x | `x-grok-conv-id` / `prompt_cache_key` | unstated |
| DeepSeek | automatic, disk | prefix units (size unstated) | hours to days | none | ~0.02–0.033x | none | not stated now |
| Kimi (platform.kimi.ai) | automatic implicit, TTL selectable | block size unstated | 5m / 1h | 1.0x / 2x | 0.1x | none | organization |
| Alibaba Model Studio | implicit (always on) or explicit (`cache_control`) | 1,024 | explicit 5m (refresh on hit) | implicit none; explicit 1.25x | implicit 0.2x; explicit 0.1x | none | account + model |
| Mistral | key-assisted | 64 (64-token blocks) | unstated | none stated | 0.1x | `prompt_cache_key` | unstated |

- Design rules that hold on every provider:
  - Put a byte-stable head first: tools serialized deterministically with sorted keys, then the system prompt, then skills.
  - Never put clocks, request IDs or per-session nonces in the head. Deliver them as appended messages instead.
  - Keep the tool set fixed for the whole session. Defer or stub tools, or use the provider's mid-conversation tool-addition or `allowed_tools` mechanism, instead of editing `tools`.
  - Keep the model, service tier, reasoning effort, thinking config and output schema constant per session, or use the provider's in-band update item (Anthropic in-messages system role, OpenAI `configuration_update`).
  - Run compaction and summarization as forks that share the exact parent prefix.
- Whitespace: no provider documents normalization. Since matching is on exact tokens or hashes, trailing whitespace, CRLF vs LF, or Unicode normalization differences in the head will break the cache. This is an inference from the exact-match language, not a documented statement.
- Routing hint for the harness: send the session or conversation ID as `prompt_cache_key` on OpenAI, Mistral and xAI (or `x-grok-conv-id` on xAI). Use a per-tenant key on OpenAI GPT-5.6+ to segment accounting and probing exposure. On Anthropic, rely on hashing plus warm-then-fan-out ordering for parallel subagents.

### Gaps
- None of the major providers documents whitespace or Unicode normalization; behavior is inferred.
- No cross-provider, independently measured hit-rate benchmark for agent workloads was found. The only figures are vendor anecdotes (OpenAI blog customers at 83–91%+).

## Isolation, privacy, and timing side channels

### Takeaway
Since the 2024 disclosures, every major first-party API documents caches scoped at least to the organization: Anthropic per workspace on its own API, OpenAI per org and region, Gemini per project, Kimi per org, Alibaba per account and model. Gu et al. (arXiv 2502.07776, ICML 2025) found **global cross-customer sharing at 7 of 8** caching providers in late 2024, including OpenAI's embedding endpoint (since patched). At least 5 providers changed behavior after disclosure. Within an org or workspace, timing and usage-field side channels remain by design. OpenAI GPT-5.6+ positions `prompt_cache_key` as a defense against cross-user probing, but CacheProbe (arXiv 2605.30613) calls the key "a routing hint rather than a true cache namespace". CacheProbe also finds that a gateway pooling users under one provider account pools their caches: through OpenRouter's default credentials, caches were shared across accounts at all three providers tested.

### Cited Findings
- **Gu, Li, Kuditipudi, Liang, Hashimoto, "Auditing Prompt Caching in Language Model APIs"**: arXiv **2502.07776**, v1 2025-02-11, v2 2025-07-13, ICML 2025 (PMLR 267). — [arXiv](https://arxiv.org/abs/2502.07776); [PMLR](https://proceedings.mlr.press/v267/gu25b.html)
  - The study audited 17 providers and detected caching in 8.
  - Global (cross-org) sharing: Azure (text-embedding-3-small), Deep Infra, Fireworks, Lepton, OpenAI (text-embedding-3-small), Perplexity and Replicate.
  - Per-org only: Anthropic (Claude 3 Haiku) and OpenAI GPT-4o mini.
  - No caching detected: Amazon, Cohere, DeepSeek, Google, Groq, Hyperbolic, Mistral, OctoAI and Together. For DeepSeek, per-user isolation was confirmed through the cache-hit token counts, but timing showed no difference.
  - Results were disclosed in October 2024 with a 60-day window. At least 5 providers made changes, such as disabling cross-org sharing or updating docs. OpenAI's embedding global sharing was patched before publication.
  - Main audits used 5,000-token prompts; detection precision was stable at about 1,000+ tokens. Most APIs needed 1 victim request; Deep Infra and Lepton needed 5; OpenAI and Azure embeddings needed 25, which the authors say may suggest multiple servers with separate caches (Figure 3, p. 6). OpenAI's global sharing was on its embedding endpoint only. [factury notes](file:///Users/brien/urnetwork/factury/research/papers/auditing-prompt-caching-2502.07776.md)
  - The audit also showed that OpenAI's text-embedding-3-small is decoder-only, an architecture leak.
  - Recommended mitigations: per-user caching, disclosing the sharing level, disabling caching, or delaying hit responses. — [arXiv HTML v2](https://arxiv.org/html/2502.07776v2)
- **"The Early Bird Catches the Leak: Unveiling Timing Side Channels in LLM Serving Systems"** (Song et al.), arXiv **2409.20002**.
  - The paper uses a classifier on timing to detect token-level KV-cache hits and recovers prompts token by token with an incremental search. It also covers semantic-cache channels.
  - It confirmed leaks in SGLang, LangChain and GPTCache, and reports a black-box study suggesting Claude, DeepSeek and Azure OpenAI use KV or semantic cache sharing.
  - v5 (2025-10-21, read): "the accuracy of detecting per-token cache hits or misses in the KV cache is 99%, with a false positive rate (FPR) of 0.003", and prompt recovery averages 112.72 queries per token at 89.0% accuracy (p. 2). The 86%-at-5%-FPR figure attributed to v1 came from a search summary and is not in v5.
  - Proposed defense: share prefixes only in chunks of k ≥ 2 tokens. — [arXiv](https://arxiv.org/abs/2409.20002); [factury notes](file:///Users/brien/urnetwork/factury/research/papers/early-bird-timing-side-channels-2409.20002.md)
- **"I Know What You Asked: Prompt Leakage via KV-Cache Sharing in Multi-Tenant LLM Serving"**: Guanlong Wu, Zheng Zhang, Yao Zhang, Weili Wang, Jianyu Niu, Ye Wu, Yinqian Zhang, NDSS 2025. It reconstructs other tenants' prompts on SGLang only (vLLM is described, not attacked), through SGLang's longest-prefix-match scheduling order rather than timing (pp. 3–6, 9). [factury notes](file:///Users/brien/urnetwork/factury/research/papers/i-know-what-you-asked-2025.md) — [NDSS](https://www.ndss-symposium.org/ndss-paper/i-know-what-you-asked-prompt-leakage-via-kv-cache-sharing-in-multi-tenant-llm-serving/)
- **"CacheProbe: Auditing Prompt Cache Isolation in Gateway APIs"**: Ryan Fahey, arXiv **2605.30613**, 2026-05-28. It builds on Gu et al. and asks whether routing through OpenRouter's gateway with shared organizational credentials bypasses provider per-account or per-org cache isolation. Results (pp. 3–4):
  - "When routing through OpenRouter with default credentials, we observe cache sharing across accounts for all three providers." Groq's usage field showed 100% cross-account hits; Fireworks' timing gave p = 4.08 × 10⁻¹⁵; at OpenAI, 4.8% of cross-account requests reported cached tokens above the prefix threshold.
  - OpenAI's `prompt_cache_key` "is a routing hint rather than a true cache namespace; with a finite number of cache servers, collisions remain possible and isolation is not guaranteed" (p. 4).
  - Limits: three providers, one small model each, random prompts, one region (p. 4). — [arXiv](https://arxiv.org/abs/2605.30613); [factury notes](file:///Users/brien/urnetwork/factury/research/papers/cacheprobe-2605.30613.md)
- Defense papers (titles from the search index; only CacheSolidarity has been read):
  - "Selective KV-Cache Sharing to Mitigate Timing Side-Channels in LLM Inference", arXiv **2508.08438**. — [arXiv](https://arxiv.org/abs/2508.08438)
  - "CacheSolidarity", Middleware '26 (arXiv **2603.10726**). Built on vLLM, it isolates a prefix once a second user reuses it, and its Activator turns that on only where hits and misses are distinguishable in time. — [arXiv](https://arxiv.org/abs/2603.10726); [factury notes](file:///Users/brien/urnetwork/factury/research/papers/cachesolidarity-2603.10726.md)
  - "Governing the KV Cache: Preventing Timing Side-Channel Leakage in Multi-Tenant LLM Inference", arXiv **2608.09225**. — [arXiv](https://arxiv.org/abs/2608.09225)
- Provider statements, current:
  - Anthropic: never shared across orgs; per workspace on the 1P API, AWS and Foundry; KV and hashes in memory only. — [Anthropic docs](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
  - OpenAI: not shared across orgs or regional boundaries; KV may persist as encrypted state in GPU-local storage for ≤24 h; on GPT-5.6+, `prompt_cache_key` "helps prevent cache-hit probing across users". — [OpenAI guide](https://developers.openai.com/api/docs/guides/prompt-caching)
  - Gemini: isolated to the project; Gemini 4 evicted prefixes may sit in encrypted SSD for ≤12 h, except ZDR projects, which stay RAM-only. — [Gemini caching docs](https://aistudio.google.com/docs/caching)
  - Kimi: shared within an org. — [Kimi docs](https://platform.kimi.ai/docs/guide/context-caching)
  - Alibaba: isolated per account and model. — [Alibaba docs](https://www.alibabacloud.com/help/en/model-studio/context-cache)

### Inferences
- The residual risk for a multi-user harness is intra-org or intra-workspace probing. All users behind one API key, org or workspace share a cache, so one user can learn through latency or `cached_tokens` whether another user's prefix exists. Mitigations:
  - Anthropic: separate workspaces per tenant.
  - OpenAI GPT-5.6+: a per-tenant `prompt_cache_key`, which narrows probing but is a routing hint, not isolation (CacheProbe, p. 4).
  - Any provider: a per-tenant salt at the very start of the prompt. This deliberately prevents sharing; xAI documents "change the start of the prompt" as the way to prevent matches.
- A shared stable head (tools + system + skills) is safe to share across tenants because it contains no user data. Keep tenant content strictly after it.
- Aggregators and gateways that pool customers under one upstream org collapse provider isolation: CacheProbe (2605.30613) found cross-account cache sharing at all three providers it tested through OpenRouter's default credentials. Treat any shared upstream account as one cache, and a routing key as a hint, not a namespace.
- Retention differs for privacy reviews. Anthropic keeps KV in memory only. OpenAI may keep encrypted KV in GPU-local storage for ≤24 h, even under ZDR. Gemini 4 may keep encrypted SSD copies for ≤12 h, unless the project is ZDR.

### Gaps
- Full author lists and conclusions for 2508.08438 and 2608.09225 were not read; titles and IDs come from search results. 2409.20002 (v5), 2603.10726 and 2605.30613 have been read (factury notes).
- No public statement was found from xAI, DeepSeek or Mistral on current cache isolation scope. Gu et al.'s 2024 per-user finding for DeepSeek may be stale.
- No provider was found to document artificial delay or jitter on cache hits as a side-channel mitigation.
