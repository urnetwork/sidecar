# Pin the instance, freeze the head

The Harness's two biggest cache levers are sending each call to the GPU instance that already holds its prefix, and keeping that prefix's bytes identical from call to call. The first is the largest gap in today's plan. On a Chutes TEE model, losing instance affinity cut a 20K-token prefix's hit rate from 100% to 43% and raised the effective input price 6.1× ([chutesai/e2ee-proxy #8](https://github.com/chutesai/e2ee-proxy/issues/8)). Yet the per-run instance pin (D-TEE-8) sits in the second pass, and the first-pass TEE path still draws a new instance for every call. Entry 25 already proposes most of what published practice recommends. Of its thirteen open questions, the research supports five as written and five with a refinement, changes three (Q-CACHE-4, Q-CACHE-9, Q-CACHE-15) and contradicts none. Five additions are new:
- run every compaction summary as a cache-safe fork of the agent's own request;
- attribute each miss to its cause on the device;
- verify each TEE model's real cached-input price;
- send the Harness's OpenAI head as a developer message, not `instructions`;
- weigh putting the public Harness head before the salt.

On the owner's cost question, 5 credits of Qwen3.8 27B do not buy 1B agent tokens. Output costs 320 times cached input, which caps 5 credits at about 150M to 530M tokens at a 95% hit rate. 1B would need about 4,700 input tokens per output token, with every input token cached. The 95% goal is realistic when measured token-weighted across long runs: one production trace served 97.4% of its input from cache. On the 16K to 32K working budgets of cheap open models, though, compaction holds a run near 80% to 85% unless each turn appends fewer tokens.

## Output, not the cache, caps what 5 credits buy

The "1.07B tokens" figure is 5 credits divided by the cached-input price of 0.00468 credits per million tokens. It assumes every token is input and every input token is cached. Output costs 1.50 credits per million, **320 times cached input and 32 times fresh input**, so even a thin slice of output dominates the bill. At a 100% hit rate, 1B tokens on 5 credits leaves room for output of at most 0.021% of tokens, about **4,700 input tokens per output token**. No published agent workload comes close:
- benchmark agents run 54 to 560 input tokens per output token ([Yuan et al., IISWC 2026](https://arxiv.org/html/2605.26297v2); [factury notes](file:///Users/brien/urnetwork/factury/research/papers/yuan-agentic-workload-characteristics-2026.md));
- GitHub Copilot's production traces run about 230:1 by token volume, 942.2T prompt to 4.1T output tokens; the often-quoted "exceeds 341:1" is median prompt over median completion per call ([Liu et al.](https://arxiv.org/html/2608.00101v2), Table 3, p. 2, and p. 7; [factury notes](file:///Users/brien/urnetwork/factury/research/papers/agentic-coding-in-the-wild-2608.00101.md));
- Manus reports about 100:1 ([Manus](https://manus.im/blog/Context-Engineering-for-AI-Agents-Lessons-from-Building-Manus));
- the median request in a 1.2M-request coding-agent trace carried 129.1K input tokens for 227 output tokens ([Harvard Systems Group](https://systems.seas.harvard.edu/blog/agentic-traces-freeinference/)).

**Tokens that 5 credits buy on Qwen3.8 27B.** Prices are 0.0468 input, 0.00468 cached and 1.50 output, per million tokens. The arithmetic is mine; h is the share of input served from cache.

| Input tokens per output token | Where that mix comes from | h = 100% | h = 95% | h = 80% |
|---|---|---|---|---|
| no output | the "1.07B" case | 1,068M | 737M | 382M |
| 560:1 | Yuan et al., highest | 681M | 529M | 317M |
| 230:1 | Copilot traces, by token volume | 448M | 377M | 256M |
| 99:1 | 1% output, near Manus | 255M | 230M | 179M |
| 54:1 | Yuan et al., lowest | 157M | 147M | 125M |

The best case in the literature is the Harvard trace's median request: 569:1, with 99.6% of input cached. At those figures, 5 credits buy about **670M tokens**.

Two consequences follow. First, output takes a large share of spend once the hit rate is high: **49% of spend at Copilot's mix and h = 95%, 80% at 54:1**. Second, the gains from caching shrink as h rises. At Copilot's mix, each move cuts the cost of a task by:
- **32%** for raising h from 80% to 95%;
- **13%** for raising h from 95% to 99%;
- **25%** for halving output tokens.

So cache work comes first, up to about 95%. Above that, halving output saves nearly twice what the last four points of hit rate do, so the next lever is output: reasoning tokens, which §9.6 bills as output ([DC §9.6, L3044](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)), effort settings and terse turns. One rounding detail also moves the ceiling. §9.6 rounds per-million prices up to $0.001, which makes cached input 0.005 and the no-output ceiling 1.00B rather than 1.07B ([DC L3055](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)).

The cached price is the least certain number in this arithmetic. Chutes' sources disagree:
- Chutes' own post says cached prefixes bill at **50% of base input** ([Chutes on X](https://x.com/chutes_ai/status/2050316949490409529)).
- A measurement through the E2EE path on `Kimi-K3-TEE` implies cached input at **about 11% of the base price**: fully cached, the prefix cost 88% less than uncached ([e2ee-proxy #8](https://github.com/chutesai/e2ee-proxy/issues/8)).
- Chutes' own documentation never mentions caching or cached prices ([chutes.ai/llms.txt](https://chutes.ai/llms.txt)).

Entry 23's price list says "Cached input costs a tenth of input" ([SP L48999–49011](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)). If a seller bills half instead, then at 1% output and h = 95%, 5 credits buy **127M tokens instead of 230M**. Worse, either the list is wrong for that model or URnetwork sells cached tokens below cost. The router already reads `cached_tokens` on every call, and URnetwork receives the seller's bill. Comparing the two settles the price per model without asking Chutes anything, so it is consistent with the owner's "After launch" on Q-TEE-5.

## Agent traces cache 85–99% of input, then lose it at boundaries

Studies agree that append-only agent loops are close to fully cacheable:
- **Yuan et al.** measured hit ratios of **84.6–99.5%** across five agent benchmarks, against a theoretical 87.9–99.3%. With caching working, decode took 91.0–98.6% of LLM time ([arXiv 2605.26297](https://arxiv.org/html/2605.26297v2)).
- **The Harvard trace** covers about 12,000 sessions over 13 harnesses. Cache reads served **97.4% of input volume** and still made up 72.9% of modeled cost ([Harvard Systems Group](https://systems.seas.harvard.edu/blog/agentic-traces-freeinference/)).
- **AgentSysBench** found Claude Code reaching hit rates "up to 99%", measured with Claude Code calling the Alibaba-Bailian API, not Anthropic's cache. DeepResearch-style apps that restructure their context each turn fell to **1% or lower** ([Chang et al.](https://arxiv.org/abs/2608.15127), pp. 6–7; [factury notes](file:///Users/brien/urnetwork/factury/research/papers/agentsysbench-2608.15127.md)).
- **OpenAI's customers** report gains after the GPT-6 caching changes. Manus went from about 85% to consistently above 90%. One team went from 83% to 91%, cutting inference cost 36% ([OpenAI](https://openai.com/index/better-prompt-caching-for-gpt-6/)).
- **On Chutes' TEE models**, one client without affinity measured 77% on `kimi-k3-tee` and 40% on `glm-5.2-tee`, against 84–91% for the same client on another provider ([e2ee-proxy #6](https://github.com/chutesai/e2ee-proxy/issues/6)).

Hits are lost at predictable points. Copilot's traces show within-turn hit rates near 90% on average (median 97.9%), but the rate varies sharply by call position:

| Point in the session | Hit rate |
|---|---|
| First call after a person's message | **43%** |
| Second call | 86% |
| Later calls | 93–98% |
| Across turn boundaries | **52%** |
| After a model switch | **6%** |

The authors put the boundary loss down to time-based eviction during idle periods, not to any change in the prompt: Copilot's harness "does not modify the prompt prefix except during context compaction, which is rare". Below 2 minutes of idle the median hit rate stays at or above 95%; at 5 minutes it falls to about 70%; beyond 10 minutes, below 5%. A single gap between turns has a median of 160 s; summed over a session, idle time has a median of 7.36 minutes ([Liu et al.](https://arxiv.org/html/2608.00101v2), pp. 8, 13, 23, Table 8 and Fig. 31b). The Harvard trace ranks the gaps the same way: hit ratio 0.97 after tool gaps, 0.91 after subagents and 0.84 after user idle. Under a fixed 5-minute lifetime, 59.4% of production sessions saw at least one eviction ([Chang et al.](https://arxiv.org/abs/2608.15127)). One loss sits outside any client's control. Past a concurrency threshold, a server's hit rate collapses from about 98% to **16–26%**, and throughput drops by up to 66% (Yuan et al.).

Each of these points has a counterpart in the Harness:
- the person's reply on an attended run;
- compaction and clearing;
- model, mentor and seller changes;
- a seller instance under load, which the device can detect but not fix.

### A 95% goal needs long runs, warm heads and small appends

The run-level arithmetic shows when 95% is reachable. These are my assumptions, not measurements: a 20K-token head and 3K tokens appended per call.
- **10 calls:** h is 86% with a cold head, 92% with a warm one.
- **30 calls:** h is 95% cold, 96% warm.

Compaction sets a lower ceiling on small working budgets. Assume an 8K head, a 2K–3K summary and a kept tail of 8K to 20K tokens, and assume the summary call reads the whole context. Then a run settles at:

| Working budget | Appended per call | h, summary as a cache-safe fork | h, summary as a separate call |
|---|---|---|---|
| 32K | 3K | 83% | 60% |
| 32K | 1K | 94% | 86% |
| 64K | 3K | 91% | 81% |
| 128K | 3K | 96% | 91% |

Cheap open models get a working budget of "often 16K to 32K" ([DC §31.8](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)), so on them the 80% floor is the realistic bar. 95% is reachable token-weighted across the fleet, and on frontier models with large working budgets. Two levers move a small-budget run toward it:
- running the summary as a fork of the agent's own request (worth 23 points in the first row);
- appending fewer tokens per turn (worth 11 points from 3K to 1K).

Providers also cap h structurally. Gemini 4 always recomputes a trailing 2,050-token window at full price ([Gemini caching docs](https://aistudio.google.com/docs/caching)), so no call under 41K tokens can reach 95% there.

### Measure each miss by its cause, not only the rate

The owner's answers fit the evidence. "On the meter line" (Q-CACHE-1) costs the cache nothing, because the meter is appended to the last tool result and written once ([DC L2019–2026](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)). Claude Code also shows its hit ratio, in `/usage`, beside the likely cause of the last miss ([Claude Code docs](https://code.claude.com/docs/en/prompt-caching)). "95% goal, 80% floor" (Q-CACHE-2) is not yet recorded: §50.5, D-CACHE-3 and the CACHE-4 and CACHE-6 tests still say "Target: 80%".

The answer also needs one definition of h. The meter counts all input, with a cache write counted as a miss. The bench counts only "calls after their first" ([SP L52385–52389](file:///Users/brien/urnetwork/sidecar/DESIGN-SECOND-PASS.md)). The two differ by several points on short runs. The all-input definition is the one that tracks cost: with cached input at a tenth of the price, input costs 1 − 0.9h of its uncached price. So the goal and the floor should use it:
- token-weighted;
- per model and task type in the bench, over runs of 10 calls or more;
- also fleet-wide, through the existing daily share.

The bench should report beside it a computed ceiling: what a perfect harness could have served, given the run's planned breaks, the provider's minimum prefix and its reporting granularity. Yuan et al. publish exactly this pair (theoretical against empirical), and the gap between the two is the part worth fixing.

Usage fields need care:
- Anthropic's `input_tokens` counts only tokens after the last breakpoint, so total input is reads plus creation plus `input_tokens` ([Anthropic](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)).
- OpenAI's models before GPT-5.6 round `cached_tokens` down to 128-token steps ([OpenAI](https://developers.openai.com/api/docs/guides/prompt-caching)).
- Chutes' SGLang models report in 128-token steps ([chutes #78](https://github.com/chutesai/chutes/issues/78)).

The rate is worth guarding closely. With a 1.25× write premium, **each lost point costs about 1.15 points of base input price**. A fall from 95% to 90% raises input cost 31% on Chutes and 36% where writes carry the premium. That supports entry 25's 5-point release gate, and Claude Code's practice of declaring an incident when the hit rate drops ([Claude blog](https://claude.com/blog/lessons-from-building-claude-code-prompt-caching-is-everything)).

The missing piece is attribution in the field. Codex diffs each request against the one before and labels why they diverge: model, tools, service tier, cache key or text ([codex client.rs](https://github.com/openai/codex/blob/main/codex-rs/core/src/client.rs)). OpenAI's diagnostics return the first miss reason from a list that includes `input_changed` and `context_compacted` ([OpenAI diagnostics](https://developers.openai.com/api/docs/guides/prompt-caching/diagnostics)). The Harness owns its bytes, so it can do better on the device. For every call, it can compute the prefix identical to the previous request and compare that with the cached tokens served. Each miss then gets one of three labels:
- **a planned break**, named by type;
- **an unplanned byte change**, which is a bug for the release test;
- **a provider miss**: eviction, routing or an expired lifetime.

The labels stay in the record on the device, which keeps entry 25's rule that nothing new reaches the server.

## Every provider matches exact prefixes, but prices a miss differently

All the caches below match exact token prefixes, so one changed byte loses everything after it. They differ in what a write costs, how long an entry lives, and where it lives:

| Provider | How it caches | Write | Read | Lifetime | Routing hint |
|---|---|---|---|---|---|
| Anthropic Messages | Up to 4 markers, or 1 automatic, each looking back 20 blocks. Minimum prefix 512 to 4,096 tokens | 1.25× (5 min); 2× (1 h) | 0.1×; 0.05× on Opus/Sonnet 5.5; 0.025× on Fable/Mythos 5.1–5.2 | 5 min or 1 h, counted from request start; a hit renews it free | none; cache scoped per workspace |
| OpenAI GPT-5.6+ | Implicit, or explicit breakpoints. Minimum 1,024 tokens | 1.25× (30 min); 2.5× (12 h) | 0.1×; 0.05× on newer GPT-6.x | at least 30 min or 12 h | `prompt_cache_key`, for accounting and against probing |
| OpenAI before 5.6 | Automatic, in 128-token steps | none | per model, e.g. 0.1× | 5–10 min in memory, or 24 h (the default for non-ZDR orgs) | `prompt_cache_key`, about 15 requests a minute per key |
| Gemini 4 | Implicit only. Minimum 4,096 tokens; the last 2,050 always recomputed | none now; 1.25× from 2027-01-12 | 0.05× | best effort: up to 24 h in RAM, 12 h on SSD | none |
| xAI Grok | Automatic, per server | none | 0.15–0.25× | evictable at any time | `x-grok-conv-id` or `prompt_cache_key` |
| vLLM / SGLang (Chutes and other TEE sellers) | Automatic, by full token blocks or a radix tree | none at Chutes | 0.5× per Chutes' post; ~0.11× measured on one model | none: LRU under load; 23.6 min idle observed | none at Chutes: the client must pin the instance |

Sources: [Anthropic](https://platform.claude.com/docs/en/build-with-claude/prompt-caching), [OpenAI guide](https://developers.openai.com/api/docs/guides/prompt-caching), [OpenAI pricing](https://developers.openai.com/api/docs/pricing), [Gemini](https://aistudio.google.com/docs/caching), [xAI](https://docs.grok.com/developers/advanced-api-usage/prompt-caching/best-practices), [vLLM](https://docs.vllm.ai/en/latest/design/prefix_caching.html), [e2ee-proxy #8](https://github.com/chutesai/e2ee-proxy/issues/8).

### Frontier labs: markers, keys and what breaks a prefix

**Anthropic** orders its cache tools, then system, then messages. A change at one level invalidates that level and every later one:
- changing tool definitions resets all three;
- toggling web search, citations or fast mode resets system and messages;
- changing `tool_choice`, or adding or removing images, resets only messages;
- changing thinking or effort settings resets messages, and on some models tools and system too.

Some changes can avoid a reset. A mid-conversation `role: "system"` message keeps the cache where editing the top-level system text would break it. The `inline-tools-2026-09-15` beta adds tools mid-conversation through a `tool_addition` block, leaving `tools` untouched. A cache entry becomes readable only once the first response starts streaming. The lifetime clock starts at the request's start, so a 4-minute stream leaves about a minute for the follow-up call ([Anthropic](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)).

**OpenAI** lists its miss causes. Its diagnostics name model, tools, service tier, output schema, reasoning effort, verbosity, compaction and changed input as reasons for a miss. It also documents cache-safe alternatives:
- a `configuration_update` item to change effort;
- `allowed_tools` or `tool_choice: "none"` in place of removing a tool.

One trap matters for the Harness: **on GPT-6.2 and later, top-level `instructions` are billed at the uncached rate on every request**, so reusable text belongs in a leading developer message. Another matters for privacy: models before 5.6 keep entries for 24 hours by default for organizations without ZDR ([OpenAI](https://developers.openai.com/api/docs/guides/prompt-caching)).

**Google** turns Gemini 4 into a write-priced cache on 2027-01-12, four weeks from now. Writes will cost 1.25×, and a request can opt out with `cache_control={"mode":"off"}` ([Gemini](https://aistudio.google.com/docs/caching)).

**Other providers** each charge differently:
- DeepSeek's disk cache charges 2–3.3% of the miss price ([DeepSeek](https://api-docs.deepseek.com/quick_start/pricing)).
- Kimi charges 1.0× for a 5-minute write on K3.1 Pro, so a write there costs nothing extra ([Kimi](https://platform.kimi.ai/docs/guide/context-caching)).
- Alibaba's explicit mode (1.25× write, 0.1× read) and its implicit mode (no write charge, 0.2× read) cannot be mixed in one request ([Alibaba](https://www.alibabacloud.com/help/en/model-studio/context-cache)).

Entry 25's catalog fields capture all of these, provided they are filled per model and not per provider.

### Open-weight engines and TEE sellers keep the cache on one GPU

**vLLM** hashes each full KV block chained to its parent, with the `cache_salt` mixed into the first block's hash. It caches only full blocks, and it evicts free blocks least-recently-used, with no timer ([vLLM](https://docs.vllm.ai/en/latest/design/prefix_caching.html)). **SGLang** keeps a radix tree of prefixes. Its gateway routes each request to the worker with the longest cached match, which in its own benchmark raised the **hit rate from 20% to 75% and throughput 92%** ([SGLang Model Gateway](https://docs.sglang.io/advanced_features/sgl_model_gateway.html)). Adding CPU and storage tiers (HiCache) raised one provider's hit rate from 40% to 80% ([LMSYS](https://lmsys.org/blog/2025-09-10-sglang-hicache)).

Salt handling across these stacks has been unreliable. In 2026 alone, issue trackers record salts dropped or ignored in each of these places:
- the LMCache keys ([vLLM PR #58561](https://github.com/vllm-project/vllm/pull/58561));
- LMCache's SGLang integration ([LMCache #4825](https://github.com/LMCache/LMCache/issues/4825));
- Ray's KV-aware router ([ray #68676](https://github.com/ray-project/ray/issues/68676));
- SGLang's own gateway ([smg #2420](https://github.com/smg-project/smg/issues/2420)).

Chutes itself was shown in November to share one cache across all accounts on all 8 TEE models tested that warmed, and to ignore a caller's `cache_salt` ([chutes #78](https://github.com/chutesai/chutes/issues/78)).

**The design's choice holds up against all of this.** It writes the salt as the first line of the system text, not as a request field. That changes the token prefix itself, so it works whatever the engine does with `cache_salt`; xAI likewise says the only reliable way to prevent matches is to change the start of the prompt. TEE sellers that fixed their own isolation reached the same pattern from the server side:
- The dstack-TEE private AI gateway, which RedPill runs, injects a per-user HMAC salt, domain-separated by provider, with a "chutes" tag in its test vectors ([private-ai-gateway](https://github.com/Dstack-TEE/private-ai-gateway/blob/main/src/middleware/cache_salt.rs)).
- Tinfoil salts per tenant and per client secret, then routes by a salted prefix hash ([Tinfoil](https://tinfoil.sh/blog/2026-07-14-secure-prompt-caching)).
- NEAR AI's E2EE v4 path, given no salt, derives a fresh namespace per request: **zero reuse** unless the client sends a stable inner `cache_salt` ([nearai/inference-proxy](https://github.com/nearai/inference-proxy/blob/main/src/cache_salt.rs)).

For any TEE seller added to the catalog, including Partner P, the catalog should record:
- whether the seller honors a salt;
- how it keeps affinity: the client pins, the server keys, or neither;
- whether it reports cached tokens, and what it bills for them.

### Lifetimes and write premiums: most decisions reduce to three inequalities

With w and r the write and read prices as multiples of input:
- **A write pays** once (w − 1)/(1 − r) reads follow it: 0.28 reads at r = 0.1, and 0.26 at r = 0.05.
- **Anthropic's 1-hour lifetime beats 5 minutes** when n > 0.65 expected uses fall after five minutes and within the hour: entry 25's formula, which I re-derived. At r = 0.05 the threshold is 0.625.
- **Keep-alive pings beat a rewrite** while their count stays under (w − r)/r. That is 11 pings at r = 0.1, 24 at 0.05 and 49 at 0.025.

So entry 25's "up to 11" and "about 50 minutes" hold only for 0.1× models. The formulas are right, and the catalog's per-model read price makes them right everywhere.

Human gaps decide which lifetime pays:
- In Copilot's traces, the gap between turns has a **median of 160 s and a 95th percentile of about 74 minutes**.
- A harness-side keep-alive, every 290 s, at most 9 pings and gated on expected savings, **cut input cost at turn boundaries by 14.9%** in a trace-driven evaluation that priced cached tokens at 0.1× with no write premium; an oracle reached 26.9% ([Liu et al.](https://arxiv.org/html/2608.00101v2), pp. 15, 22).
- The Harvard trace puts the user-cost knee of retention at 30 minutes.

So OpenAI's 30-minute minimum on GPT-5.6 and later already covers most human pauses. Anthropic's 5-minute default does not.

## Affinity is worth up to 6× on the TEE path

### Pin the instance first

On Chutes, the prefix lives in one instance's GPU memory. Chutes' own E2EE proxy lost affinity in two ways. Its `take_nonce` always picked the first instance in a list whose order can change on refresh, and its nonces expire in about 55 s. The measurements on that bug are the strongest cost evidence in this report ([e2ee-proxy #8](https://github.com/chutesai/e2ee-proxy/issues/8)):
- 90-second gaps without pinning: **43% hit**;
- the same gaps with the instance pinned: **100%**;
- 3-second gaps, inside the nonce window, without pinning: 90%;
- effective input price: **6.1× apart**;
- a prefix stayed resident after **23.6 minutes** idle, and eviction looked capacity-driven, not timed.

Pinning fixed the cost but not the latency. Warm calls still took 3.45–5.11 s to first token, against 1.31 s inside a live nonce batch, because each paid an instance-discovery round trip.

Routers elsewhere show the same effect. llm-d's prefix-aware routing with session affinity reached an 87.4% hit rate and cut warm time to first token from 2,850 ms to 340 ms ([Red Hat](https://developers.redhat.com/articles/2025/10/07/master-kv-cache-aware-routing-llm-d-efficient-ai-inference)). NVIDIA Dynamo's KV router gave 3× better time to first token than random routing ([Dynamo](https://docs.nvidia.com/dynamo/v-0-8-0/design-docs/overall-architecture)).

D-TEE-8 already describes the right pattern: one instance per run, with the run's second instance taking over only on a refusal. But the owner placed it in the second pass (CO-116). The folded TEE path still picks "one at random, weighted by its load hint" on every call ([DC L1717](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)). Q-CACHE-16's plan to build item 3 "on M12a's TEE path" before the merge silently depends on that pin. Two details of D-TEE-8 also deserve a second look:
- **The idle rule.** It draws a fresh pair after 10 idle minutes, "when the provider's cache has lapsed anyway". The 23.6-minute observation, and LRU eviction generally, contradict that premise. Keeping the instance through an idle gap within one run widens no harvest, because the 2/N cap counts runs, not minutes.
- **Nonces.** The device should keep the pinned instance's nonces fresh, so warm calls skip the discovery round trip.

### Keys on the direct path, and a choice about the public head

On the direct path, a routing key turns a probabilistic match into a deterministic one. Entry 25 sends an opaque per-run key only "on models before GPT-5.6, where it steers routing". OpenAI says that on GPT-5.6 and later the key serves accounting and "helps prevent cache-hit probing across users" ([OpenAI](https://developers.openai.com/api/docs/guides/prompt-caching)). CacheProbe qualifies that: the key "is a routing hint rather than a true cache namespace; with a finite number of cache servers, collisions remain possible and isolation is not guaranteed". It also confirms that users pooled under one provider account share one cache: through OpenRouter's default credentials, it found cache sharing across accounts at all three providers tested ([Fahey, CacheProbe](https://arxiv.org/abs/2605.30613), pp. 3–4; [factury notes](file:///Users/brien/urnetwork/factury/research/papers/cacheprobe-2605.30613.md)). URnetwork's direct path is such an account. So the key is worth sending on every model, since it narrows probing at no cost, but only the salt isolates. That leaves one exposure: Responses hashes tools before the system text, where the salt sits, so a tool list placed before the salt is visible to other users of the shared account, key or no key.

Other providers need their keys set:
- xAI's caches live per server, and its docs say to always set a stable conversation id.
- Fireworks, Together and DeepInfra route on `prompt_cache_key` or `x-session-affinity` ([Fireworks](https://docs.fireworks.ai/guides/prompt-caching), [Together](https://docs.together.ai/docs/inference/chat/prompt-caching)).

Codex's sub-agents inherit their parent's key policy ([codex spawn.rs](https://github.com/openai/codex/blob/main/codex-rs/core/src/agent/control/spawn.rs)), the same as entry 25's children taking their root run's salt. One caution for fan-outs on models before GPT-5.6: OpenAI advises about 15 requests a minute per key before traffic overflows to cold machines. Four parallel attempts at agent pace can pass that, so overflow misses on fan-outs are worth watching for.

The salt's position is a real trade-off that entry 25 does not raise:
- **What it costs today.** Every direct-path run salts its head with a per-run value, so every run's first call writes the whole head cold. In the arithmetic above, that costs a 10-call run about 5 points of h.
- **The alternative.** The Harness's prompt, the sidecar skill and the built-in tools are release text, identical for every member. Claude Code caches exactly that layer globally across users ([Claude blog](https://claude.com/blog/lessons-from-building-claude-code-prompt-caching-is-everything)). Placing the salt after that public head would let every run, and every one-shot classifier, title and reviewer call, read it warm. The salt would still guard everything member- or program-specific that follows.
- **The case for salt-first.** It is simple and fails safe. A public head would let other customers of a shared cache learn by timing that some sidecar user ran that release on that model recently. Any byte in the head that was not truly public, such as a person's MCP tool names, would leak.

The release test could enforce the public part. It would render the pre-salt head for two different members and require identical bytes, equal to a published release artifact. Because this touches D-ATTEST-4 ("A cache salt heads every remote request"), it is an owner decision, not a default.

### Fan-out, children, mentors and model switches

The research backs entry 25's warm-then-fan-out rule directly:
- Anthropic: an entry "becomes available only after the first response starts, so send the first request and wait for it before sending parallel ones" ([Anthropic](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)).
- Claude Code holds same-prefix siblings for up to 5 seconds by default ([Claude Code docs](https://code.claude.com/docs/en/prompt-caching)).

For three attempts over a 60K-token head, the step costs **60% less input with no write premium, and 61% less with a 1.25× premium**.

Children share their parent's head only if their requests match it byte for byte. Under Q-CACHE-4, a child's tool list is its own subset in the parent's order. That works on automatic block caches, which serve the shared prefix up to the first missing tool, and on a Qwen-style template that also covers the salt, the Harness prompt and the skill. It fails on Messages. There, tools precede the system text and entries exist only at marker positions, so **a child with a different tool list reads nothing from its parent's cache, not even the system text**. Manus's "mask, don't remove" and OpenAI's `allowed_tools` are the cache-safe ways to restrict a child on those APIs ([Manus](https://manus.im/blog/Context-Engineering-for-AI-Agents-Lessons-from-Building-Manus)).

Model switches are the steepest loss in the traces: the hit rate falls to **6%** after one ([Liu et al.](https://arxiv.org/html/2608.00101v2)). Claude Code notes that 100K tokens into an Opus conversation, asking Haiku an easy question costs more than asking Opus. It hands such questions to a sub-agent with a short brief instead ([Claude blog](https://claude.com/blog/lessons-from-building-claude-code-prompt-caching-is-everything)). The mentor's first consult is the Harness's largest cold write of this kind: a 60K-token transcript written at Opus 5.5's $5 per million costs $0.30 before any advice. §50.12's mentor conversation makes later consults cheap only within the lifetime. For consults spaced more than 5 minutes apart, the 1-hour marker under Q-CACHE-8's rule is the fix. Any mid-run model change should pass the same test entry 21 applies to sellers: switch only when the price gap over the remaining input exceeds the new model's write of the context.

## Freeze the head, append the rest, fork the summary

### Layout: entry 25's contract matches published practice

Every production harness has arrived at the same rule: an immutable prefix, with state changes appended as new messages.
- **Claude Code** orders a static system prompt and tools, then CLAUDE.md, then session context, then messages. Its documented cache breaks came from a timestamp in the system prompt, non-deterministic tool order and edited tool parameters. Updates go in as reminders inside the next message ([Claude blog](https://claude.com/blog/lessons-from-building-claude-code-prompt-caching-is-everything)).
- **Codex** appends a new developer or environment message instead of editing an old one. An early bug enumerated MCP tools in an unstable order ([OpenAI](https://openai.com/index/unrolling-the-codex-agent-loop)).
- **Manus** names deterministic serialization, since an unstable JSON key order silently breaks the cache ([Manus](https://manus.im/blog/Context-Engineering-for-AI-Agents-Lessons-from-Building-Manus)).
- **Anthropic's docs** warn that Go randomizes map key order ([Anthropic](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)). That matters directly for a Go router serializing `tool_use` inputs.

Entry 25's §50.4 states the same rules, and the owner's "Head of the first message" (Q-CACHE-3) matches Claude Code's per-project layer and Codex's AGENTS.md placement.

Four refinements remain:
- **The planned-break list is shorter than the providers' miss lists.** It omits service tier, fast mode, output schema, verbosity, parallel tool calls and image settings. Each should be fixed for a run, or count as a planned break.
- **Some breaks can become in-band updates.** Effort can change through Anthropic's mid-conversation system message or OpenAI's `configuration_update`, so on those providers it need not break the prefix at all.
- **Three texts have no stated place.** Memory entries (§31.12) are task-specific and belong in the first message. Teacher packs and taught paragraphs are release text and belong in the head.
- **The chat template is out of the device's reach** ([DC L6841](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)). Anthropic documents that older models strip earlier thinking blocks, which changes the prefix from that point on. No published trace measures this for open-weight templates; Copilot's loss at turn boundaries is eviction during idle time, not re-rendering. As a precaution, the bench should run a per-model probe that checks served cached tokens across a person's reply sent with no idle gap, so a miss there can only come from the template.

### Tools and skills: keep the list fixed, load by text or deferral

Skill bodies already arrive as `skill_read` results in the body ([DC L5687](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)). Claude Code injects skills as user messages for the same reason. Tool lists are costly:
- 58 MCP tools came to about 55K tokens before a conversation began.
- Anthropic's deferred tool search cut such a list about **85%**, raised tool-use accuracy, and leaves the cached prefix intact ([Anthropic](https://www.anthropic.com/engineering/advanced-tool-use)).
- Cursor's static names, with descriptions read from files, cut total agent tokens **46.9%** ([Cursor](https://cursor.com/blog/dynamic-context-discovery)).

No controlled study isolates how the size of a defined tool list changes caching's benefit. Lumer et al.'s ablation, sometimes read that way, varies tool calls per session, not tools defined; its cost savings stayed level ([Lumer et al.](https://arxiv.org/abs/2601.06007), pp. 7–8; [factury notes](file:///Users/brien/urnetwork/factury/research/papers/dont-break-the-cache-2601.06007.md)).

Entry 25 rejects sending a loaded tool's definition at the tail. On Messages, the inline-tools beta is exactly a supported way to do that, so the rejection does not hold there. On vLLM and SGLang sellers, which have no deferred definitions, a `tools_load` rewrites the whole context. At 60K tokens and a 0.1× read, one load costs about as much as carrying a 5K-token full tool list on 108 calls. On those sellers, then, the profile's full list from the first call, or a capability reached through the weak harness's single `ur` tool, is usually cheaper than loading. Tools ordered by how many profiles use them would also let children's subsets match a longer prefix.

### Compaction: batch it, append it, and fork the summary

The evidence favors cheap, batched compaction:
- **JetBrains** found that masking old observations matched LLM summaries on SWE-bench Verified at about half the raw cost. Each summary call reads a unique slice of turns, limiting "cache reuse to the LLM-Summary system prompt", and summaries made Qwen3-Coder's trajectories about 15% longer than raw ([Lindenbauer et al.](https://arxiv.org/abs/2508.21433), pp. 8–9; [factury notes](file:///Users/brien/urnetwork/factury/research/papers/the-complexity-trap-2508.21433.md)).
- **A DiscoveryBench study** found LLM condensers raised token costs 24–94% ([Chintalapati et al.](https://arxiv.org/abs/2605.18854)).
- **SWE-agent's** rolling mask "will break prompt caching", so it batches updates with a `polling` setting ([SWE-agent](https://github.com/SWE-agent/SWE-agent/blob/main/sweagent/agent/history_processors.py)).
- **Anthropic's clearing** skips a run unless it frees `clear_at_least`, and warns of a cache write each time it clears ([Anthropic](https://platform.claude.com/docs/en/build-with-claude/context-editing)).

§31.6's design already does this: clearing first, a quarter of the working budget per batch, and summaries only as a last resort. Q-CACHE-13's appended summaries extend it correctly.

Three changes would complete it:
- **Fork the summary call.** Claude Code runs it with the parent's exact system prompt, tools and history, plus the compaction instruction as one new message, "so the only new tokens are the compaction prompt itself" ([Claude blog](https://claude.com/blog/lessons-from-building-claude-code-prompt-caching-is-everything)). In the 32K example that is the difference between an 83% and a 60% hit rate. Compaction calls are not small: one production trace averaged 176K input tokens each ([Chang et al.](https://arxiv.org/abs/2608.15127)).
- **Clear for quality, not for cost.** Clearing 20K tokens that forces a 40K rewrite pays back only after 18 calls at a 0.1× read, or 48 calls at 0.05× with a write premium. So clearing should follow the working budget, which the bench sets for quality, and the cache's expiry, as §31.6 already allows.
- **Trim at write time.** The Cursor and Manus pattern writes long tool output to a file and keeps a restorable pointer. It cuts what each turn appends, which slows compaction and raises h.

## What entry 25 should change

### Prioritized recommendations

| # | Priority | Recommendation | Evidence | Against entry 25 |
|---|---|---|---|---|
| 1 | P0 | Pin each TEE run to one instance from its first call, before the merge. Keep the instance through idle gaps, moving only on a failure, a refusal or a delisting. Keep its nonces fresh. | 43% to 100% hit; 6.1× input price; 23.6 min residency; 2–4 s of extra time to first token from discovery ([#8](https://github.com/chutesai/e2ee-proxy/issues/8)) | Covered by item 3 and D-TEE-8, but needs a change: owner to bring D-TEE-8's pin forward from CO-116's second pass; drop the 10-minute idle draw; nonce prefetch is new |
| 2 | P0 | Run every compaction summary as a cache-safe fork of the agent's own request, on the same instance. | [Claude blog](https://claude.com/blog/lessons-from-building-claude-code-prompt-caching-is-everything); [JetBrains](https://arxiv.org/abs/2508.21433); 60% to 83% in the 32K example | New |
| 3 | P0 | Fix service tier, fast mode, output schema, verbosity, parallel tool calls and image settings per run. Use in-band effort and tool updates where offered. Serialize `tool_use` inputs canonically. Place memory in the body and packs in the head. Add a per-model template probe across a person's reply, as a precaution. | [Anthropic](https://platform.claude.com/docs/en/build-with-claude/prompt-caching) (thinking blocks stripped on older models); [OpenAI diagnostics](https://developers.openai.com/api/docs/guides/prompt-caching/diagnostics); [DC L6841](file:///Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md) | Covered by item 2, but needs a change |
| 4 | P0 | Use one h for the 95% goal and 80% floor: reads over all input, token-weighted, per model and task type. Report a computed ceiling beside it. Label every miss on the device as a planned break, an unplanned change or a provider miss. Sum Anthropic's three input fields. | [Yuan et al.](https://arxiv.org/html/2605.26297v2); [codex client.rs](https://github.com/openai/codex/blob/main/codex-rs/core/src/client.rs) | Covered by item 1 (Q-CACHE-1 and -2 answered), but needs a change; the 95% and 80% figures are not yet recorded |
| 5 | P0 | Verify each TEE model's cached-input price from served usage against the seller's bill before the price list promises a tenth. | [Chutes on X](https://x.com/chutes_ai/status/2050316949490409529) says 50% off; [#8](https://github.com/chutesai/e2ee-proxy/issues/8) measured cached input at about 11% of base | New; needs no ask of Chutes, so consistent with Q-TEE-5 |
| 6 | P1 | On Responses, send the head as a leading developer message, never `instructions`. Send the opaque key on GPT-5.6+ too, as a routing hint, not as isolation. Pass Claude Code's `defer_loading` through to Messages upstreams. Opt Gemini 4 one-shot calls out of writes from 2027-01-12. | [OpenAI](https://developers.openai.com/api/docs/guides/prompt-caching); [Gemini](https://aistudio.google.com/docs/caching) | Covered by item 7, but needs a change |
| 7 | P1 | Make tool lists cache-aware per API: subsets only on automatic block caches; the full list with the guardrail or `allowed_tools` on Messages and Responses; tools ordered by how widely they are used; loads through deferral, inline tools or `ur` text. | [Anthropic](https://www.anthropic.com/engineering/advanced-tool-use); [Manus](https://manus.im/blog/Context-Engineering-for-AI-Agents-Lessons-from-Building-Manus); 108-call arithmetic | Covered (Q-CACHE-4, §31.6), but needs a change |
| 8 | P1 | Write long tool output to a file with a restorable pointer. Clear for the working budget and at expiry, not for cost alone. | [Cursor](https://cursor.com/blog/dynamic-context-discovery); 83% to 94% at 1K appends | New as a write-time rule |
| 9 | P1 | Gate mid-run model changes on cache cost, and give the mentor's transcript the 1-hour marker when consults are spaced out. | Copilot's 6% after a switch; [Claude blog](https://claude.com/blog/lessons-from-building-claude-code-prompt-caching-is-everything) | New: entry 21 covers seller changes, not model changes |
| 10 | P1 | Weigh a public Harness head before the salt, enforced by the release test. | [Claude blog](https://claude.com/blog/lessons-from-building-claude-code-prompt-caching-is-everything); [Gu et al.](https://arxiv.org/abs/2502.07776) | New; owner decision, touches D-ATTEST-4 |
| 11 | P1 | Warm once, then fan out. | [Anthropic](https://platform.claude.com/docs/en/build-with-claude/prompt-caching); Claude Code's 5 s hold | Already covered (item 4) |
| 12 | P2 | Measure pauses from the request's start. Seed n and the odds of a return from a prior in the signed policy. Test pings on LRU caches. With Settings Off, send `in_memory` retention to OpenAI models before 5.6. | [Anthropic](https://platform.claude.com/docs/en/build-with-claude/prompt-caching); [Liu et al.](https://arxiv.org/html/2608.00101v2); [OpenAI](https://developers.openai.com/api/docs/guides/prompt-caching) | Covered by item 6, but needs a change |
| 13 | P2 | Set the program-burst window from the provider's lifetime, within an owner-set cap. | OpenAI's 30 min minimum; Chutes' 23.6 min observed | Covered (Q-CACHE-5 and -6), but needs a change |
| 14 | P2 | After 95%, cut output: reasoning effort, terse turns. | 5-credit arithmetic above | Outside entry 25 |

### Q-CACHE-4 to Q-CACHE-16

| Question | Entry 25's recommended answer | Verdict | Grounds |
|---|---|---|---|
| Q-CACHE-4, children's tools | (a) the child's own subset, in its parent's order | **Changes** | Works on automatic block caches. On Messages, tools come first and entries sit only at markers, so a subset reads none of its parent's cache. There, use the parent's list with the guardrail, or `allowed_tools` on Responses ([Anthropic](https://platform.claude.com/docs/en/build-with-claude/prompt-caching), [OpenAI](https://developers.openai.com/api/docs/guides/prompt-caching)) |
| Q-CACHE-5, direct salt | (a) children take the root run's salt; a program burst within 10 min continues it | Supports, with a refinement | Codex's children inherit the parent's key ([spawn.rs](https://github.com/openai/codex/blob/main/codex-rs/core/src/agent/control/spawn.rs)). Tie the window to the provider's lifetime: OpenAI keeps entries at least 30 min |
| Q-CACHE-6, TEE burst instance | (a) keep the instance within 10 min, counted as one run | Supports | Needs D-TEE-8's pin to exist. Residency on Chutes ran past 23.6 min, so the window can come from measurement ([#8](https://github.com/chutesai/e2ee-proxy/issues/8)) |
| Q-CACHE-7, warm then fan out | (a) wait for the first call's first token, at most the p95 and 30 s | Supports | Anthropic's docs say exactly this; Claude Code holds siblings 5 s ([Claude Code docs](https://code.claude.com/docs/en/prompt-caching)) |
| Q-CACHE-8, longer lifetime | (a) per marker, when w_long − w_short < n(w_short − r) | Supports, with a refinement | Arithmetic confirmed: n > 0.65, or 0.625 at a 0.05× read. Measure gaps from the request's start, as Anthropic counts the lifetime |
| Q-CACHE-9, keep-alive pings | (a) only where cheaper; none without history; none on per-instance caches | **Changes** | Gated keep-alive cut input cost at turn boundaries by 14.9%, trace-driven, with cached tokens at 0.1× and no write premium ([Liu et al.](https://arxiv.org/html/2608.00101v2), pp. 15, 22). "None without history" should become a prior in the signed policy. "A ping can't hold memory that load reclaims" is wrong for LRU caches, where a read moves blocks to most-recently-used ([vLLM](https://docs.vllm.ai/en/latest/design/prefix_caching.html)). Keep Chutes at no pings until measured |
| Q-CACHE-10, markers before the salt | (a) drop them on shared accounts | Supports, with a refinement | Anthropic scopes caches per workspace, so all URnetwork users share one; cross-customer probing is real ([Gu et al.](https://arxiv.org/abs/2502.07776); [factury notes](file:///Users/brien/urnetwork/factury/research/papers/auditing-prompt-caching-2502.07776.md)). Automatic caches that put tools first have no marker to drop. Send the opaque key there, which OpenAI says helps against probing; but CacheProbe finds the key "is a routing hint rather than a true cache namespace … isolation is not guaranteed" ([CacheProbe](https://arxiv.org/abs/2605.30613), p. 4). So treat a tool list placed before the salt as visible to other users of the shared account |
| Q-CACHE-11, which calls to mark | (a) all but calls known to end their conversation | Supports | A write pays after 0.26–0.28 reads. Add Gemini 4's opt-out from 2027-01-12. On Kimi, a 5-minute write costs 1.0×, so every call can be marked ([Kimi](https://platform.kimi.ai/docs/guide/context-caching)) |
| Q-CACHE-12, write prices | (a) a write price for each lifetime, and write tokens on charges | Supports | Anthropic, OpenAI 5.6+, Kimi and OpenRouter all report writes separately ([OpenRouter](https://openrouter.ai/docs/features/prompt-caching)) |
| Q-CACHE-13, summaries | (a) append each one; never edit; merge once past ¼ of the working budget | Supports, with a refinement | Append-only is the consensus. Add the cache-safe fork for the summary call ([Claude blog](https://claude.com/blog/lessons-from-building-claude-code-prompt-caching-is-everything)) |
| Q-CACHE-14, retries | (a) per model, the bench deciding through goodput | Supports | No published study compares continuing against restarting on cost and success. Rewinding to a cached point is the cheap restart ([Claude Code docs](https://code.claude.com/docs/en/prompt-caching)) |
| Q-CACHE-15, Settings | (a) "Longer cache where it pays", Auto by default | **Changes** | Off must also send `in_memory` retention: OpenAI's models before 5.6 default to 24 h for non-ZDR organizations. The line should name what each provider keeps: OpenAI up to 24 h in GPU-local storage, Gemini 4 up to 12 h on SSD ([OpenAI](https://developers.openai.com/api/docs/guides/prompt-caching), [Gemini](https://aistudio.google.com/docs/caching)) |
| Q-CACHE-16, phasing | (a) items 1–3 and 7 before the merge | Supports, with a refinement | The evidence that hit rate drives cost argues for (a). But item 3's TEE affinity needs D-TEE-8's pin, which CO-116 put in the second pass. The owner should bring the pin forward or knowingly accept per-call draws |

## Conclusion

The research changes the cost picture in two ways. First, the cache problem on the TEE path is mostly a routing problem, not a layout problem. The Harness's prefix rules already match the best production harnesses, but a run that lands on a new instance each call throws them away, and that per-call draw is what the first build ships today. Second, at the hit rates entry 25 targets, the cache is no longer where most of the money goes. Output and cached reads become the bill, so the measures that follow 95% are shorter contexts, smaller appends and fewer output tokens, not more cache tricks.

Three questions remain open, and each can be settled by measurement rather than by asking anyone:
- Chutes' real cached price per model.
- How long its instances keep a prefix idle, and whether pings extend that.
- Whether each catalog model's chat template re-renders earlier turns.

Each is a few scripted calls through the existing usage fields. Together they decide whether the "a tenth" price list, the 10-minute rules and the 95% goal rest on fact.
