# KV/prefix cache reuse in open-weight serving stacks, routers, and the marketplaces that resell them (as of 2026-12-15)

Scope: vLLM, SGLang, KV-aware routers (NVIDIA Dynamo, llm-d, Mooncake, AIBrix, Ray Serve, SGLang Model Gateway), resellers and TEE sellers (Chutes, Targon, Phala/RedPill, NEAR AI, Tinfoil, Together, Fireworks, OpenRouter, DeepInfra), cache lifetime, client-side tactics, and measured agentic-workload studies. Research done 2026-12-15. Where a number came only from a search-engine snippet and not from a fetched primary page, the note says "snippet".

## 1. vLLM: automatic prefix caching (block hashing, block size, eviction), `cache_salt`, and KV offloading

### Takeaway
vLLM caches only full KV blocks, chains each block's hash to its parent (prefix plus token IDs plus extra keys for LoRA, multimodal inputs and `cache_salt`), and evicts free blocks LRU with no time-based TTL, so residency depends only on capacity pressure. `cache_salt` goes into the first block's hash, so only requests with the same salt can share a prefix. CPU or disk offloading (native OffloadingConnector, LMCache) multiplies effective capacity and is the main lever for surviving minutes-long idle gaps. Salt handling in offload and event paths has had several bugs during 2026.

### Cited Findings
- **Block hash:** a block hash is `hash(tuple[components])` over the parent hash, the block's tokens, and extra hashes. Extra hashes cover LoRA IDs, multimodal input hashes and cache salts. — [vLLM design doc: Automatic Prefix Caching](https://docs.vllm.ai/en/latest/design/prefix_caching.html)
- **Hash function:** "As of v0.11, the default hashing algorithm is `sha256`". `--prefix-caching-hash-algo` also offers `sha256_cbor`, `xxhash` and `xxhash_cbor`. The docs warn that the non-cryptographic xxhash "theoretically increases the risk of hash collisions", which can cause undefined behavior or leak private information in multi-tenant settings. Hashes "may not be reproducible across different Python or vLLM versions". — [vLLM design doc](https://docs.vllm.ai/en/latest/design/prefix_caching.html)
- **Partial blocks:** "We only cache full blocks". A prompt tail shorter than one block is never a hit. — [vLLM design doc](https://docs.vllm.ai/en/latest/design/prefix_caching.html)
- **Block size:** the design doc states no default block size; its examples use 4 and 16. The llm-d KV-routing guide configures vLLM with "block size 16" and prefix caching on. — [vLLM design doc](https://docs.vllm.ai/en/latest/design/prefix_caching.html); [Red Hat / llm-d, 2025-10-07](https://developers.redhat.com/articles/2025/10/07/master-kv-cache-aware-routing-llm-d-efficient-ai-inference)
- **Eviction:** LRU over a free-block queue. The head block is evicted first by popping it and removing its ID and hash. When a request finishes, its blocks go to the tail in reverse order, so a sequence's last block is evicted first because it "must hash more tokens and is less likely to be reused by other requests". The doc describes no time-based expiry. — [vLLM design doc](https://docs.vllm.ai/en/latest/design/prefix_caching.html)
- **`cache_salt`:** a salt in the request is injected into the first block's hash, so "cache sharing is limited to users or requests that explicitly agree on a common salt". The doc says this "prevents timing-based attacks where an adversary could infer cached content by observing latency differences". — [vLLM design doc](https://docs.vllm.ai/en/latest/design/prefix_caching.html)
- **Unsalted requests share one namespace:** the original cache-salting RFC says that with no `cache_salt` the cache stays globally shared, as before. — [vLLM RFC #16016](https://github.com/vllm-project/vllm/issues/16016)
- **The same semantics in a hosted provider:** W&B Inference documents that a request reuses a prefix only when both the prompt prefix and the `cache_salt` match. — [W&B Inference: prefix caching](https://docs.wandb.ai/inference/response-settings/prefix-caching)
- **Native CPU offloading (OffloadingConnector):** in a vLLM blog benchmark (Llama-3.1-8B-Instruct on H100), loading KV from CPU cut TTFT by 2× to 22× depending on prompt size, and throughput rose by up to 9× in a single-prefill test. Current docs configure it through `kv_connector_extra_config` with keys such as `cpu_bytes_to_use`, `block_size` and `eviction_policy`. It supports CUDA, ROCm and XPU only. (Search-summarized from the blog and docs; the blog dates to 2026-01-08.) — [vLLM blog: Inside vLLM's New KV Offloading Connector](https://vllm.ai/blog/2026-01-08-kv-offloading-connector); [vLLM KV Offloading Usage Guide v0.27.1](https://docs.vllm.ai/en/v0.27.1/features/kv_offloading_usage/)
- **LMCache, multi-round QA with CPU offload:** 1.9× to 8.1× smaller TTFT at QPS=1, and at least 4.4× to 6.6× smaller TTFT than basic vLLM at high QPS on a real trace. The authors attribute the gain to CPU memory holding far more KV, which raises hit ratios. (Checked against the PDF, pp. 11–12; [factury notes](file:///Users/brien/urnetwork/factury/research/papers/lmcache-2510.09665.md).) — [LMCache paper, arXiv 2510.09665](https://arxiv.org/pdf/2510.09665)
- **LMCache on AMD MI300X with agentic traces** (vLLM 0.19.0, MiniMax-M2.5, 32 users, 100k context): 3.0× lower average TTFT, 2.1× lower p95, and 2.3× more requests than HBM-only. (Vendor blog, snippet.) — [LMCache blog, 2026-05-12](https://blog.lmcache.ai/en/2026/05/12/benchmarking-lmcache-for-multi-turn-agentic-workloads-on-amd-mi300x/)
- **OCI single deployment** (Granite 3.3 8B, vLLM multi-turn benchmark): median TTFT fell from 18.5 s to 8.0 s with a hot LMCache, and throughput rose from 0.37 to 0.73 req/s. (Snippet.) — [Oracle AI blog](https://blogs.oracle.com/ai-and-datascience/accelerate-llm-inference-lmcache-on-oci-data-science)
- **Salt bugs in the offload and event paths (issue and PR titles, with search-engine summaries):**
  - vLLM PR #58561 "[Security] Forward cache_salt into LMCache V1 keys": before the fix, requests with different salts still shared KV through LMCache. — [vLLM PR #58561](https://github.com/vllm-project/vllm/pull/58561)
  - vLLM #65626: OffloadingConnector KV events drop the request's `extra_keys` (`cache_salt`), so an event consumer cannot place CPU-tier blocks in their salted namespace. — [vLLM issue #65626](https://github.com/vllm-project/vllm/issues/65626)
  - LMCache #4825: the SGLang integration drops `cache_salt`, giving cross-tenant prefix sharing. — [LMCache issue #4825](https://github.com/LMCache/LMCache/issues/4825)
  - vLLM #42119: LMCache keys omit `prompt_embeds` content. — [vLLM issue #42119](https://github.com/vllm-project/vllm/issues/42119)

### Inferences
- Because eviction is capacity-driven LRU, "how long a prefix stays cached" is not a constant for vLLM. It depends on the replica's GPU KV pool (plus any CPU or disk tier) and on how much other traffic flows through it.
- A client can raise its hit rate by keeping each reusable prefix at least one block long and byte-identical, so the same token IDs land in the same block boundaries. It cannot influence eviction order directly.
- For a client that sends `cache_salt`, the salt should be stable per trust domain (for example per account or per session family). A per-request salt disables reuse entirely.
- On any stack that adds LMCache or OffloadingConnector, isolation depends on the salt reaching every tier and the event stream. The 2026 bug list shows this was not guaranteed.

### Gaps
- vLLM's current default `--block-size` was not stated on any page fetched; 16 is the commonly configured value per the llm-d guide. Hybrid or Mamba models may use other sizes; not verified.
- I found no vLLM-published measurement of how long blocks survive at a given load. Residency is workload-specific.

## 2. SGLang: RadixAttention, cache-aware load balancing in the sgl-router / SGLang Model Gateway, and reported hit rates

### Takeaway
SGLang keeps reusable KV in a radix tree (RadixAttention). Its Rust router, now the "SGLang Model Gateway" (also referred to as `smg`), routes to the worker with the longest cached prefix match, built from worker KV events, and falls back to power-of-two-choices under load. The canonical number is a hit-rate rise from 20% to 75% and +92% throughput with cache-aware routing. HiCache (CPU or storage tiers) roughly doubles hit rates in long multi-turn workloads when the working set exceeds GPU memory.

### Cited Findings
- **SGLang paper:** "SGLang: Efficient Execution of Structured Language Model Programs", Lianmin Zheng, Liangsheng Yin, Zhiqiang Xie, Chuyue Sun, Jeff Huang, Cody Hao Yu and 6 others, arXiv 2312.07104 (v2, 6 Jun 2024). It reports "up to 6.4x higher throughput compared to state-of-the-art inference systems". The NeurIPS 2024 proceedings carry the paper. — [arXiv 2312.07104](https://arxiv.org/abs/2312.07104); [NeurIPS 2024 proceedings PDF](https://proceedings.neurips.cc/paper_files/paper/2024/file/724be4472168f31ba1c9ac630f15dec8-Paper-Conference.pdf)
- **Gateway routing policy:**
  - The router keeps a radix tree of each worker's cached prefixes, built from KV-cache events that workers publish (`--kv-events-config`).
  - It routes to the worker with the longest match, but only if the match is at least `--cache-affinity-min-matched-tokens` (example value 1024).
  - It falls back to `power_of_two` when no worker qualifies or the preferred worker is at an admission limit.
  - `--affinity-mode balanced` moves traffic off an overloaded preferred worker; it is tuned with `--affinity-load-factor` and `--affinity-load-gap`.
  - — [SGLang Model Gateway docs](https://docs.sglang.io/advanced_features/sgl_model_gateway.html)
- **Benchmark from the SGLang v0.4 blog** (multiple long prefix groups, 8× A100 80GB, dp-size=8): cache hit rate went from 20% to 75% and throughput from 82,665 to 158,596 tokens/s (+92%) with cache-aware routing. — [SGLang Model Gateway docs](https://docs.sglang.io/advanced_features/sgl_model_gateway.html)
- **HiCache in production:** Novita AI's hit rate went from 40% to 80% after integrating DeepSeek 3FS KVStore as a HiCache backend. Alibaba Cloud Tair reports the same 40%→80%, with average TTFT down 56% and QPS doubled. (Vendor reports.) — [LMSYS blog: SGLang HiCache, 2025-09-10](https://lmsys.org/blog/2025-09-10-sglang-hicache); [Alibaba Cloud blog](https://www.alibabacloud.com/blog/alibaba-cloud-tair-partners-with-sglang-to-build-hicache-constructing-a-new-cache-paradigm-for-agentic-inference_602767)
- **Hit rate collapses when the working set exceeds the tiers:**
  - AutoCache: Qwen3.5-9B on TraceLab coding-agent traces. With 200 GB of host memory, histories stop fitting around turn 5 and the hit rate drops to nearly zero; with 360 GB it stays above 90%, with median TTFT around 5 s. (Snippet.) — [AutoCache, arXiv 2612.03651](https://arxiv.org/pdf/2612.03651)
  - CONCUR: plain SGLang's hit rate falls to 35.41% at batch size 40, while HiCache stays high through CPU offload (Table 2, p. 7; [factury notes](file:///Users/brien/urnetwork/factury/research/papers/concur-2601.22705.md)). — [CONCUR, arXiv 2601.22705](https://arxiv.org/pdf/2601.22705)
- **Mooncake-backed HiCache** (Qwen3-235B-A22B, 8×H800, `bench_multiturn.py`): as rounds increase and KV exceeds the L2 (host) tier, the L2 hit rate gradually falls and TTFT rises noticeably, while the Mooncake tier keeps the hit rate high. (Snippet.) — [SGLang HiCache with Mooncake benchmark](https://aionw.github.io/performance/sglang-hicache-benchmark-results-v1.html)
- **Hit granularity:** on Chutes' SGLang deployments, `usage.prompt_tokens_details.cached_tokens` is "quantized to 128-token steps". — [chutesai/chutes issue #78](https://github.com/chutesai/chutes/issues/78)
- **`cache_salt` in SGLang is version-dependent:**
  - Code walkthroughs say the radix key wraps token IDs with an optional `extra_key`, used for LoRA IDs and cache salts. (Third-party, snippet.) — [radix-attention walkthrough](https://www.mintlify.com/sgl-project/sglang/concepts/radix-attention)
  - One arXiv paper reports that SGLang 0.5.20 isolates salted requests in both tiers, while on 0.5.8.post1 the same test reuses the first domain's 1,024 cached tokens. (Snippet.) — [Preserving Provenance in Shared KV Caches, arXiv 2609.38706](https://arxiv.org/pdf/2609.38706)
  - An older Dynamo doc warned that SGLang KV events and radix reuse "remain unsalted", while a newer one says salt routing works for SGLang 0.5.18 and 0.5.19 development builds. (Snippet.) — [Dynamo nvext docs](https://docs.nvidia.com/dynamo/v1.6.2/additional-resources/nvidia-request-extensions-nvext)
  - The Chutes issue states that "SGLang and vLLM both honor `cache_salt` in the request body". — [chutesai/chutes #78](https://github.com/chutesai/chutes/issues/78)
- **Gateway salt bugs** (issue titles): "cache_aware routing ignores cache_salt / extra_key, asserting prefix affinity the engine cannot serve" ([smg #2420](https://github.com/smg-project/smg/issues/2420)), and "gRPC path drops `cache_salt` and `extra_key`; engines and cache-aware routing never see them" ([smg #8561](https://github.com/smg-project/smg/issues/8561)).
- **Multimodal regression:** a per-request media `cache_salt` wiped the KV prefix cache on every multi-turn image append, later fixed. (Issue title.) — [sglang issue #54592](https://github.com/sgl-project/sglang/issues/54592)

### Inferences
- Engine-level hit counts on SGLang deployments can appear in coarse steps (for example 128 tokens), so a client measuring hit rate should expect up to one page of "unhit" tokens at the tail even on a perfect prefix.
- For coding agents with long, growing histories, whether a prefix survives an idle gap on SGLang depends mostly on whether the provider runs HiCache or a storage tier. GPU-only radix caches thrash at moderate concurrency.

### Gaps
- I did not find the current default values of the gateway's `cache_threshold`, `balance_abs_threshold`, `balance_rel_threshold`, `eviction_interval_secs` or `max_tree_size`. The docs point to `--help` and the README.
- I found no session-affinity or routing-key header documented for the SGLang gateway on the pages fetched.
- I found no official SGLang documentation page for `cache_salt`.

## 3. Prefix- and KV-aware routing in production systems (Dynamo, llm-d, Mooncake, AIBrix, Ray Serve), routing keys, session affinity, and published numbers

### Takeaway
Every major router now scores replicas by prefix overlap, from real KV events or an approximate model, against load, and most add an explicit session-affinity key. Published gains against random or round-robin routing range from about 14% lower TTFT (tuned versus default KV routing) to 3× lower TTFT (Dynamo) to over 20× (AKS on production traces), plus hit-rate jumps such as 20%→75% (SGLang) and 3–48%→80–93% (SageMaker). Routers that ignore `cache_salt` mis-route salted traffic.

### Cited Findings
- **NVIDIA Dynamo KV router mechanics** (configuration page):
  - **Cost and scoring:** cost = prefill load × `prefill_load_scale` + potential decode blocks + `decode_active_request_weight` × active requests. Prefix overlap reduces the prefill term through `overlap_score_credit` (default 1.0).
  - **Tier credits:** host (CPU) cache hits are credited at 0.75 (`--router-host-cache-hit-weight`) and disk hits at 0.25 (`--router-disk-cache-hit-weight`).
  - **KV events:** on by default. With `--no-router-kv-events`, the router predicts cache state from its own decisions with a TTL of 120 s (`--router-ttl-secs`).
  - **Session affinity:** off by default. It is enabled with `--router-session-affinity-ttl-secs` (1 to 31,536,000 s), clients send `X-Dynamo-Session-ID`, and the mode defaults to `hard`. `--router-session-affinity-max-entries` defaults to 65,536, and requests over the limit fail with HTTP 529.
  - **Sticky policy:** a `dynamo-sticky-min-load` policy defaults to `max_idle_secs` 14,400.
  - **Temperature:** `router_temperature` 0 picks the lowest-cost worker deterministically.
  - — [Dynamo router: configuration and tuning](https://docs.nvidia.com/dynamo/zh-CN/knowledge-base/modular-components/router/configuration-and-tuning)
- **Dynamo published results:**
  - KV-aware routing gave a 3× improvement in TTFT and a 2× reduction in average request latency over 100,000 real R1 user queries (R1-Distill-Llama-70B FP8, 2 nodes of H100, average 4K input and 800 output tokens), against random routing. — [Dynamo architecture docs v0.8.0](https://docs.nvidia.com/dynamo/v-0-8-0/design-docs/overall-architecture)
  - On AKS with Qwen3-32B on 8 H100s and production traces, the KV router gave about 20.4× faster TTFT and 4.3× faster end-to-end latency than round-robin. (Snippet.) — [AKS blog, 2026-03-16](https://blog.aks.azure.com/2026/03/16/dynamo-on-aks-part-3)
  - A tuned configuration (MiniMax-M2.5, B200, Mooncake trace, concurrency 32) beat the default KV router by 14% on TTFT (122 ms vs 142 ms) and 27% on TPOT. The sweep is labelled experimental and not reproducible. — [Dynamo router end-to-end latency sweep](https://docs.nvidia.com/dynamo/knowledge-base/concepts/simulation/ai-simulate/sweeper/router-end-to-end-latency-sweep)
- **DeepInfra runs Dynamo:** "uses NVIDIA Dynamo for KV-aware routing", sending requests to the node holding the existing KV. — [DeepInfra blog, 2026-11-11](https://deepinfra.com/blog/prompt-cache-hit-rate-ai-agents)
- **llm-d precise prefix-cache routing:**
  - vLLM pods publish `BlockStored` and `BlockRemoved` events over ZMQ, and an index scores pods by consecutive matching blocks with hashing that "match[es] vLLM exactly".
  - In a Tekton test with session affinity on, 99.92% of 4,776 queries went to one pod, the hit rate was 87.4%, and warm TTFT was 340 ms against 2,850 ms without KV routing (88% faster).
  - — [Red Hat Developer, Nuland & Ayoub, 2025-10-07](https://developers.redhat.com/articles/2025/10/07/master-kv-cache-aware-routing-llm-d-efficient-ai-inference)
- **llm-d EPP and vendor claims:**
  - The EPP scores pods on prefix-cache and queue-depth signals and breaks affinity when a warm pod's predicted latency is much worse than a less-loaded pod's.
  - Red Hat claims more than 99% lower TTFT and more than 2× throughput on shared-prefix workloads. This is a vendor claim with no configuration published. (Snippet.)
  - — [Red Hat: intelligent inference scheduling with llm-d, 2026-06](https://developers.redhat.com/articles/2026/06/04/intelligent-inference-scheduling-llm-d-red-hat-ai)
- **Tier-aware routing:** an IBM talk ("Where the blocks live: tier-aware KV cache routing for vLLM at scale", Maroon Ayoub and Nili Guy) describes a scorer weighting GPU, CPU and storage hits. No numbers were found. — [IBM Research](https://research.ibm.com/publications/where-the-blocks-live-tier-aware-kv-cache-routing-for-vllm-at-scale)
- **Mooncake:** "Mooncake: A KVCache-centric Disaggregated Architecture for LLM Serving", Ruoyu Qin, Zheming Li, Weiran He, Mingxing Zhang, Yongwei Wu, Weimin Zheng, Xinran Xu, arXiv 2407.00079 (v1 24 Jun 2024; v5 8 Oct 2026).
  - It separates prefill and decode clusters and pools CPU, DRAM and SSD into a disaggregated KV cache.
  - A KVCache-centric scheduler is paired with prediction-based early rejection.
  - Results: up to +525% throughput in simulated scenarios under SLOs, and Kimi handled 75% more requests under real workloads.
  - — [arXiv 2407.00079](https://arxiv.org/abs/2407.00079)
- **AIBrix:** arXiv 2504.03648 credits its distributed KV cache with +50% throughput and −70% inference latency. The paper also gives a routing number: "By selecting a fitting routing strategy, AIBrix is able to reduce mean latency by 19.2% and P99 latency by 79%" (p. 5), with no workload or policy named; prefix-cache-aware routing is one of six policies. The prefix strategy's standard-deviation load threshold and the KV-sync mode with a real-time index come from AIBrix's router design docs, not the paper. — [AIBrix paper](https://arxiv.org/html/2504.03648v1); [AIBrix router design](https://aibrix.readthedocs.io/latest/designs/aibrix-router.html); [factury notes](file:///Users/brien/urnetwork/factury/research/papers/aibrix-2504.03648.md)
- **Ray Serve `PrefixCacheAffinityRouter`:**
  - It uses a distributed prefix tree (a Ray detached actor) of the text each replica has processed.
  - It routes to the highest-match replica if the match rate is at least `match_rate_threshold` = 0.1, otherwise to the replica with the lowest prefix-cache use. It falls back to power of two choices when there is no data or when the queue imbalance exceeds `imbalanced_threshold` (default ∞).
  - Eviction is off by default (`do_eviction` False). When on, the tree is trimmed from 400,000 to 360,000 characters every 10 s.
  - The page publishes no performance numbers.
  - — [Ray Serve docs](https://docs.ray.io/en/latest/serve/llm/prefix-aware-request-router.html)
- **Ray salt bug:** "KVAwareRouter ignores cache_salt, so salted requests route as if unsalted". — [ray issue #68676](https://github.com/ray-project/ray/issues/68676)
- **Amazon SageMaker:**
  - Prefix-aware routing on Llama 3.1 70B cut P50 TTFT by up to 77% and raised throughput by up to 16%.
  - SageMaker's KV-aware routing raised cache hit rates from 3–48% to 80–93%.
  - (Snippets.) — [AWS ML blog: prefix-aware routing](https://aws.amazon.com/blogs/machine-learning/reduce-llm-latency-with-prefix-aware-routing-on-amazon-sagemaker-inference/); [AWS ML blog: KV-cache-aware routing](https://aws.amazon.com/ru/blogs/machine-learning/amazon-sagemaker-ai-real-time-endpoints-now-support-kv-cache-aware-routing/)
- **Tinfoil (TEE) router:**
  - It computes `routing_key = hash(cache_salt || tinfoil_routing_secret || message_prefix)` and uses rendezvous hashing over healthy replicas, with an expanded warm set for hot keys and the least-loaded replica chosen within it.
  - The secret "prevents replica targeting".
  - — [Tinfoil blog, Verma & Servan-Schreiber, 2026-07-14](https://tinfoil.sh/blog/2026-07-14-secure-prompt-caching)
- **Header conventions elsewhere:**
  - Cloudflare Workers AI asks clients to send `x-session-affinity`, since prefix caching works only on the instance holding the tensors.
  - Vercel AI Gateway forwards `x-session-id` and `x-session-affinity` to the provider it selects.
  - — [Cloudflare Workers AI prompt caching](https://developers.cloudflare.com/workers-ai/features/prompt-caching); [Vercel AI Gateway session affinity](https://vercel.com/docs/ai-gateway/models-and-providers/session-affinity)

### Inferences
- Session-affinity keys, such as `X-Dynamo-Session-ID`, `x-session-affinity`, `prompt_cache_key`, `session_id` or a hashed `user`, are how a client turns a probabilistic prefix match into a deterministic replica choice. KV-event scoring helps the first request of a session, and affinity helps every later one.
- Routers that approximate cache state with TTLs (Dynamo approximate mode at 120 s, Ray's character-based tree) can lose a session after a few minutes of idle time even when the engine still holds the blocks. Explicit affinity keys avoid that.
- Load-aware affinity breaking (llm-d EPP, SGLang balanced mode, Dynamo cost) means a session can lose its cache under bursts even with a key. That cost lands on the client as an occasional cold turn.

### Gaps
- Mooncake's FAST '25 version (title and venue) could not be confirmed from the arXiv page, which lists no venue.
- AIBrix's one routing number (−19.2% mean, −79% P99 latency) names no workload or policy, so it doesn't isolate prefix-aware routing. I found no Ray Serve prefix-routing benchmark on the docs page.
- Trace-level hit-rate distributions for production routers are not public, except the Copilot study in section 6.

## 4. Inference marketplaces and TEE sellers: cached-input billing, session-affinity headers and cache keys, per-instance vs shared caches, and cross-tenant issues

### Takeaway
Most resellers discount cached input, but the size varies widely: Fireworks 50% by default, Chutes 50% per its own post but about 90% implied in one TEE measurement, Together and DeepInfra per model up to about 90–97%, and Phala whatever the model's `input_cache_read` rate is. Explicit affinity or cache keys exist at Fireworks (`x-session-affinity`, `prompt_cache_key`, `user`), Together and DeepInfra (`prompt_cache_key`) and OpenRouter (`session_id` / `x-session-id`, at provider level). Chutes documents neither caching nor affinity. Its TEE fleet was shown in November 2026 to share one cache across all accounts, ignore `cache_salt`, and lose affinity across instances in its E2EE proxy. NEAR AI and the Dstack/RedPill gateway derive per-organization or per-user salts server-side.

### Cited Findings

**Chutes (Bittensor SN64)**
- **Billing:** "Input caching is on by default across the Chutes catalog. When the same prompt prefix repeats, you pay 50% of base input on those tokens. No flag, no setup". (Chutes' official X account, about May 2026.) — [Chutes on X](https://x.com/chutes_ai/status/2050316949490409529)
- **Conflicting third-party figure:** cached input at $0.02–0.04/M, marked "Not confirmed". — [Activepieces Chutes pricing guide](https://www.activepieces.com/blog/chutes-ai-pricing-plans-limits-and-costs-2026)
- **Documentation:** Chutes' own `llms.txt` and `llms-full.txt` (about 1.2 MB, downloaded 2026-12-15) contain no mention of prompt caching, cached tokens, `cache_salt`, session affinity or sticky routing. Routing is documented only as model pools (for example a `:latency` suffix). — [chutes.ai/llms.txt](https://chutes.ai/llms.txt); [chutes.ai/llms-full.txt](https://chutes.ai/llms-full.txt)
- **Cross-account leakage, issue #78** (filed 2026-11-19 by `bl4ck5un`, open, 0 comments): "Cross-account prompt-cache leakage on public llm.chutes.ai API". — [chutesai/chutes #78](https://github.com/chutesai/chutes/issues/78)
  - Every response returns exact `usage.prompt_tokens_details.cached_tokens`, quantized to 128 tokens on SGLang chutes.
  - Account A sent a ~35k-token document twice, and the second reply showed `cached_tokens = 35328`. Account B's first send of the same document also showed `cached_tokens = 35328`.
  - All 11 `confidential_compute: true` models were tested. On all 8 that warmed, the cross-account hit was confirmed, including the vLLM chute `moonshotai/Kimi-K2.6-TEE`.
  - "Caller-supplied `cache_salt` is ignored by the public API". A first request under a new salt still hit the unsalted entry.
  - The issue cites the NDSS 2025 paper and says this "particularly undermines the confidentiality promise of the `-TEE` (confidential compute) models".
  - Proposed fixes: inject an HMAC per-account salt upstream of the engine, or honor client salts, and consider coarsening `cached_tokens`.
- **E2EE proxy loses affinity, issue #8** (filed 2026-09-12 by `Mr47hsy`, open): "`take_nonce` always picks the first instance, destroying prefix-cache affinity across discovery refreshes". — [chutesai/e2ee-proxy #8](https://github.com/chutesai/e2ee-proxy/issues/8)
  - The proxy caches instances and nonces for `nonce_expires_in` ≈ 55 s in batches of about 10 nonces, and `GET /e2e/instances/{chute_id}` returns "up to 5 eligible instances". After a refresh, the list order can change, so the next request lands on a different GPU instance with a cold cache.
  - Measurements on `moonshotai/Kimi-K3-TEE` with a 20,190-token prefix:
    - At 90 s gaps, the warm-round hit rate was 43% with 5 cold writes, for an effective input price of $1.999/M.
    - With instance affinity, the hit rate was 100%, at $0.330/M, which is the "theoretical optimum" and 88% savings against no cache.
    - At 3 s gaps, the hit rate was 90%, with misses at deterministic rounds caused by the 55 s TTL and nonce-batch drain.
  - Affinity "fixes cost but not latency": TTFT was still 3.45–5.11 s, against 1.31 s inside a live nonce batch, because of the `/e2e/instances` round trip.
  - "Observed KV lifetime is longer than the ~15 min sometimes quoted: a prefix was still resident after 23.6 minutes of idle. Eviction looks capacity-driven rather than timer-driven".
  - A third party patched it (comment by `arlishansenn`): with a 42,052-token prefix at 70 s gaps, the hit rate was 7/7 warm rounds with 41,984 cached tokens each and zero instance changes, against 3/4 on the stock proxy. The patch stays put when the sticky instance only runs out of nonces and releases affinity on 429 or 5xx. Trade-off: no load balancing while pinned, with one 22 s round observed.
- **Low TEE hit rates, issue #6** (filed 2026-09-07 by `arlishansenn`): "Low prompt cache hit rate on TEE models — request session-affinity routing". — [chutesai/e2ee-proxy #6](https://github.com/chutesai/e2ee-proxy/issues/6)
  - Measured hit rates were 77% on `kimi-k3-tee` and 40% on `glm-5.2-tee`, against 84–91% for the same client on another provider.
  - The reporter suspects multi-replica serving without affinity and asks for affinity keyed on `user`, a header or the connection.
  - It also notes that the pricing page "does not mention cached-token pricing at all".

**Fireworks** — [Fireworks prompt caching guide](https://docs.fireworks.ai/guides/prompt-caching)
- Caching is automatic and uses the longest exact prefix.
- Session affinity: "Put it in the `x-session-affinity` header or in the `prompt_cache_key` or `user` request field". It is optional; without it routing is best effort.
- Isolation:
  - Serverless keeps "separate caches for each Fireworks account to prevent data leakage and timing attacks".
  - Dedicated deployments share one cache by default, with `x-prompt-cache-isolation-key` / `prompt_cache_isolation_key` to partition it and `reset_prompt_cache` (`all`, `none` or `new_session`).
- Lifetime: "at least several minutes", "up to several hours", with the oldest prompts evicted first.
- Price: on serverless, "default discount is 50%, but the exact discount varies by model"; on dedicated, "close to free".
- Cached counts come back in the `fireworks-cached-prompt-tokens` header (dedicated deployments).
- The pricing page claims session affinity keeps agents on the server that holds their context, "with cache hit rates up to 99.6% on long runs". (Snippet.) — [Fireworks pricing](https://www.fireworks.ai/pricing)

**Together** — [Together prompt caching](https://docs.together.ai/docs/inference/chat/prompt-caching)
- Caching is automatic, with "no cache ID or expiry setting to manage".
- Entries "typically last about an hour", best effort. "For serverless models, the cache is shared across the fleet, so under heavy load, entries may be evicted sooner".
- `prompt_cache_key` routes requests "as a group". On dedicated endpoints, "requests with the same key always route to the same deployment".
- Cache writes are free, and cached tokens bill at the model's "Cached input" column. Models with no cached price bill all input at the standard rate.
- Dedicated endpoints bill GPU time, so there is no cached-token discount.
- Cache hits still count toward rate limits. The minimum prefix length varies by model and is undocumented.
- Example rates (third party, snippet): Kimi K3 at $3.00 input and $0.30 cached (90% off); GLM-5.3 at $1.40 and $0.26 (about 81% off). — [morphllm Together pricing](https://www.morphllm.com/together-ai-pricing)

**DeepInfra** — [DeepInfra prompt caching](https://docs.deepinfra.com/chat/prompt-caching); [DeepInfra blog, 2026-11-11](https://deepinfra.com/blog/prompt-cache-hit-rate-ai-agents)
- Caching is automatic, and "Caches are per-model and per-account".
- `prompt_cache_key` can be set (suggested format `userid-chatsessionid`). Requests with the same key share a cache "even if their prompt prefixes aren't byte-for-byte identical".
- Entries expire after inactivity, with no default duration published.
- Explicit retention through `prompt_cache_options`: 5 min at a 1.25× write premium, or 1 h at 2×. It is available only on Nemotron-3-Ultra-550B and Kimi-K2.7-Code, in 8,192-token blocks on Nemotron.
- Example prices:
  - DeepSeek-V4.1-Flash: $0.20/M input and $0.006/M cached (97% off).
  - DeepSeek V4 Pro: $1.30/M and $0.10/M cached (92% off).
- Cited third-party hit-rate figures:
  - 84.6% on GLM-5.2 for developer agents (OpenRouter data).
  - A dev.to test found 38.4% of a prompt still cached after a 15–20 min break on DeepInfra, against 0% on Fireworks, Baseten and Modal.
  - These are second-hand.

**OpenRouter** — [OpenRouter prompt caching](https://openrouter.ai/docs/features/prompt-caching)
- Sticky routing is at the provider level: "Subsequent requests for the same model are routed to the same provider", and it expires after "60 minutes of inactivity".
- It applies only when the provider's cache-read price is below its prompt price, and it is skipped with a manual `provider.order`.
- The default sticky key hashes the first system/developer message and the first non-system message.
- `session_id` (body, or the `x-session-id` header, at most 256 characters) or `prompt_cache_key` becomes the sticky key. With `session_id`, stickiness starts on any success; without it, only after a cache hit.
- Usage reports `prompt_tokens_details.cached_tokens`, `cache_write_tokens` and `cache_discount`. A "cancelled stream usually does not get the cache discount".
- Listed read multipliers: DeepSeek 0.1×, Moonshot 0.25×, Groq 0.5× (Kimi K2), Z.AI about 0.2×, Grok 0.25×.

**Phala / RedPill (dstack TEE)**
- "Cached input tokens are charged at `pricing.input_cache_read` when a model exposes that rate, otherwise at its normal prompt rate". The page does not cover isolation, salt or affinity. — [Phala Confidential AI API](https://docs.phala.com/phala-cloud/confidential-ai/confidential-model/confidential-ai-api)
- The Dstack-TEE `private-ai-gateway` added "TEE-local, per-user prompt cache partitioning" in commit `04d4e49d` (2026-11-12, "inject a per-user cache salt (#565)").
  - The salt is an HMAC-SHA256 under a dstack KMS key over `user_id` plus an optional caller salt, then domain-separated per provider. Test vectors include a `"chutes"` provider tag.
  - Code comment: "A caller salt can subdivide a user's partition, never select another user's partition".
  - — [Dstack-TEE/private-ai-gateway src/middleware/cache_salt.rs](https://github.com/Dstack-TEE/private-ai-gateway/blob/main/src/middleware/cache_salt.rs)
- Chutes issue #78 reports that RedPill's gateway deployed this, and that cross-account `cached_tokens` then read 0 while same-account caching still worked. — [chutesai/chutes #78](https://github.com/chutesai/chutes/issues/78)

**NEAR AI Cloud**
- `nearai/cloud-api` defines `cache_salt.rs` as an "Organization-scoped prompt-cache namespace". It derives `hex(SHA-256(domain ‖ org_id ‖ tag ‖ [len ‖ client_salt]))`, and the code comment says: "A client-chosen salt is not a tenant boundary: two organizations can send the same value, and a request without one shares the engine's default namespace with every other unsalted request". — [nearai/cloud-api cache_salt.rs](https://github.com/nearai/cloud-api/blob/main/crates/services/src/completions/cache_salt.rs)
- `nearai/inference-proxy` handles salts by caller type:
  - **`sk-` API keys:** the proxy always sets `cache_salt` from SHA-256 over the organization, the workspace and any client salt.
  - **Trusted gateways:** they pass `X-NearAI-Cache-Salt`.
  - **E2EE v4 requests** with neither that header nor an inner `cache_salt`: the proxy derives "a per-request TEE-secret namespace" (from an ephemeral seed or 32 random bytes). That means no reuse across requests.
  - Recent commits on this file landed 2026-11-13 through 2026-12-02.
  - — [nearai/inference-proxy src/cache_salt.rs](https://github.com/nearai/inference-proxy/blob/main/src/cache_salt.rs)
- No NEAR AI documentation of cached-token pricing was found. — [NEAR AI Cloud](https://near.ai/cloud)

**Tinfoil (TEE, vLLM)**
- `cache_salt = hash(tenant_id || user_cache_secret)`, where the secret is client-generated and "encrypted directly to the secure enclave". Without it, the salt is tenant-wide and derived from the API key.
- The cache stays in GPU VRAM and is "not exported or persisted to disk". "We do not set an explicit expiration time for the cache", so entries last until evicted, and an enclave restart clears it.
- — [Tinfoil blog, 2026-07-14](https://tinfoil.sh/blog/2026-07-14-secure-prompt-caching)
- The sources conflict on whether Tinfoil exposes caching to customers: a search snippet of Tinfoil's docs says it does not expose cache-hit reporting or cached-token discounts, while the blog links to cached-input pricing. — [Tinfoil docs: caching](https://docs.tinfoil.sh/resources/caching)

**Targon (Bittensor SN4)**
- No public documentation on caching, cached-input billing or affinity was found (see Gaps).

**Research on cross-tenant cache leakage**
- "I Know What You Asked: Prompt Leakage via KV-Cache Sharing in Multi-Tenant LLM Serving", Guanlong Wu, Zheng Zhang, Yao Zhang, Weili Wang, Jianyu Niu, Ye Wu, Yinqian Zhang (SUSTech and ByteDance), NDSS 2025. The PromptPeek attack was run on SGLang only (vLLM is described, not attacked), and its channel is SGLang's longest-prefix-match scheduling order, not timing (pp. 3–6, 9; [factury notes](file:///Users/brien/urnetwork/factury/research/papers/i-know-what-you-asked-2025.md)). — [NDSS listing](https://www.ndss-symposium.org/ndss-paper/i-know-what-you-asked-prompt-leakage-via-kv-cache-sharing-in-multi-tenant-llm-serving/)
- "Auditing Prompt Caching in Language Model APIs", Chenchen Gu, Xiang Lisa Li, Rohith Kuditipudi, Percy Liang, Tatsunori Hashimoto, ICML 2025, arXiv 2502.07776. Timing audits found global cross-user cache sharing in 7 API providers; at OpenAI only on the text-embedding-3-small endpoint, since patched ([factury notes](file:///Users/brien/urnetwork/factury/research/papers/auditing-prompt-caching-2502.07776.md)). — [arXiv 2502.07776](https://arxiv.org/abs/2502.07776)
- Follow-ups:
  - SafeKV (arXiv 2508.08438), "Selective KV-Cache Sharing to Mitigate Timing Side-Channels in LLM Inference". — [arXiv 2508.08438](https://arxiv.org/html/2508.08438v2)
  - OptiLeak (arXiv 2602.20595), which reports 12.48× better efficiency than PromptPeek. (Snippet.) — [arXiv 2602.20595](https://arxiv.org/html/2602.20595)

### Inferences
- **Chutes discount conflict:**
  - The #8 numbers imply that cached input on `Kimi-K3-TEE` costs about 11% of base input. Fully cached is 88% cheaper than uncached, with 19,968 of 20,190 tokens cached. That is roughly a 90% discount, not the 50% in Chutes' X post.
  - The discount is probably per model or has changed since May 2026. A client should compute it from billing rather than assume a figure.
- **What a TEE harness on Chutes can do today:**
  - Run its own E2EE proxy with instance pinning (the #8 patch pattern).
  - Keep requests inside the ~55 s nonce window, or prefetch nonces.
  - Expect that its prefixes may hit, or be probed by, other accounts until #78 is fixed. Client `cache_salt` is ignored there, so it is not a defense today.
- **NEAR AI E2EE v4:** a client must send a stable inner `cache_salt` (or go through a gateway that sets `X-NearAI-Cache-Salt`) to get any reuse, because by design the fallback salt is per request.
- **Two different kinds of affinity:**
  - OpenRouter's affinity holds a session on one upstream provider. It does not make that provider route to the same replica.
  - Replica-level affinity needs a provider-level key that the upstream honors, such as Fireworks' `x-session-affinity` or Together's `prompt_cache_key`.
- **Per-account caches lower cross-tenant hits by design:**
  - Serverless Fireworks, DeepInfra, NEAR AI and RedPill-gateway traffic are partitioned per account or organization.
  - Within one account, every session of a harness can still share the common system prompt and tool block if the salt or key is stable at account scope.
  - Session-scoped keys trade that sharing for better replica affinity.

### Gaps
- Targon: no public documentation found on prompt caching, cached-input pricing, isolation or affinity. A search of the `manifold-inc` GitHub org found no `cache_salt` code.
- NEAR AI: cached-token pricing and the engine in use were not documented in sources found.
- Phala: per-user isolation on its own (non-RedPill) confidential AI API is undocumented. No `cache_salt` code was found in the Phala-Network GitHub org.
- Chutes: no official statement on TTL, scope or cached pricing for TEE models, and no maintainer reply on #6, #8 or #78 as of 2026-12-15.
- Exact current per-model cached prices on Together, Fireworks and DeepInfra come partly from snippets and third-party pages. Verify them on live pricing pages before quoting.

## 5. How long a prefix stays cached under load, and what a client can do about it (batching, time windows, identical prefixes, chunked prefill)

### Takeaway
Open-weight engines have no fixed TTL. vLLM's LRU, SGLang's radix LRU and Tinfoil's no-expiry VRAM cache keep a prefix until capacity pressure evicts it. Observed lifetimes range from under a minute under thrashing to more than 23 minutes on a Chutes TEE instance. Providers' best-effort figures run from "several minutes to several hours" (Fireworks) to "about an hour" (Together), with paid 5 min or 1 h retention at DeepInfra. Coding-agent idle gaps (median 7.36 min) straddle these windows. The client's main levers are byte-identical append-only prefixes, a stable affinity key, keeping replicas warm (keep-alive refresh before the window closes), and pinning instances where the provider exposes them.

### Cited Findings
- **No timer in vLLM:** blocks leave only through LRU eviction of freed blocks. — [vLLM design doc](https://docs.vllm.ai/en/latest/design/prefix_caching.html)
- **No timer at Tinfoil:** "We do not set an explicit expiration time for the cache"; eviction happens under resource pressure. — [Tinfoil blog](https://tinfoil.sh/blog/2026-07-14-secure-prompt-caching)
- **Chutes TEE observation:** "a prefix was still resident after 23.6 minutes of idle. Eviction looks capacity-driven rather than timer-driven". — [chutesai/e2ee-proxy #8](https://github.com/chutesai/e2ee-proxy/issues/8)
- **Provider windows:**
  - Fireworks: "at least several minutes", "up to several hours". — [Fireworks](https://docs.fireworks.ai/guides/prompt-caching)
  - Together: "about an hour", shorter under heavy load. — [Together](https://docs.together.ai/docs/inference/chat/prompt-caching)
  - DeepInfra: expires after inactivity, with paid retention of 5 min (1.25× write) or 1 h (2× write). — [DeepInfra](https://docs.deepinfra.com/chat/prompt-caching); [DeepInfra blog](https://deepinfra.com/blog/prompt-cache-hit-rate-ai-agents)
- **Router-side windows that can drop a session before the engine does:**
  - Dynamo approximate mode: 120 s. — [Dynamo config](https://docs.nvidia.com/dynamo/zh-CN/knowledge-base/modular-components/router/configuration-and-tuning)
  - OpenRouter provider stickiness: 60 min. — [OpenRouter](https://openrouter.ai/docs/features/prompt-caching)
  - Chutes E2EE nonce batch: about 55 s. — [chutesai/e2ee-proxy #8](https://github.com/chutesai/e2ee-proxy/issues/8)
- **Thrashing under concurrency** (Qwen3.6-27B on 2× H100 NVL, TP=2):
  - The prefix-cache hit rate falls from about 98% to 16–26% once concurrency passes a threshold. Terminal-Bench 2.0 went 98.85% at 15 → 16.78% at 20; DABStep went 98.53% at 5 → 25.17% at 10.
  - Generation throughput dropped by up to 66%.
  - — [Agentic AI Workload Characteristics, arXiv 2605.26297](https://arxiv.org/html/2605.26297v2)
- **Coding-agent idle gaps:**
  - "The median user idle time is 7.36 minutes" is the median per session of its total idle time between turns (Fig. 31b), not a single gap. 75% of user-idle gaps exceed 1 minute.
  - A single cross-turn KV gap: median 160 s, P95 about 74 min (Table 8, p. 13).
  - — [Agentic Coding in the Wild, arXiv 2608.00101v2](https://arxiv.org/html/2608.00101v2)
- **Harness-side keep-alive** (same paper, evaluated against a 300 s TTL):
  - At a turn boundary, if the predicted idle gap exceeds the TTL and the session is unlikely to end, the harness sends a dummy refresh "every 290s", up to 9 refreshes, gated on expected savings.
  - Trace-driven, counting input only, with cached tokens at 0.10× uncached and no write premium, input cost at turn boundaries fell 14.9% (normalized per-turn token cost 0.350 to 0.298); an oracle reaches −26.9% (pp. 15, 22).
  - The keep-alive hit rate for 5–10 min gaps was about 55%.
  - — [arXiv 2608.00101v2](https://arxiv.org/html/2608.00101v2)
- **Serving-side residency:** a predicted-idle-time DRAM policy (LRI) cut return TTFT by 20% (colocated) and 19% (disaggregated) against LRU on replayed traces. In a simulated week-long replay, mean TTFT fell 18–24%, LRI beat LRU by 3–33% on each day (a per-day range), and DRAM evictions fell 46–48% (pp. 16–17). — [arXiv 2608.00101v2](https://arxiv.org/html/2608.00101v2)
- **Pinning versus timing on Chutes TEE:** pinning an instance turned a 43% warm hit rate at 90 s gaps into 100%. Staying inside the 55 s nonce window gave 90% even without pinning. — [chutesai/e2ee-proxy #8](https://github.com/chutesai/e2ee-proxy/issues/8)
- **Identical prefixes (provider guidance):**
  - Put static content first and variable content last.
  - No timestamps at the start, since "Even a one-second difference in the timestamp will invalidate the entire cache".
  - Route traffic migrations by a hash of user or session ID.
  - — [Fireworks](https://docs.fireworks.ai/guides/prompt-caching)
  - Order content: tool definitions (fixed order) → system prompt → stable reference context → append-only history → latest message. Use stable JSON key order. Don't insert summaries between the system prompt and history. Send a stable key per session. Alert if a tool-calling agent drops below about 70%. — [DeepInfra blog](https://deepinfra.com/blog/prompt-cache-hit-rate-ai-agents)
- **Manus practices:**
  - KV-cache hit rate is "the single most important metric for a production-stage AI agent", with an input:output ratio of "around 100:1".
  - Keep the prefix stable, keep context append-only and serialization deterministic.
  - Mask tool logits instead of removing tools.
  - On self-hosted vLLM, use session IDs to route requests consistently.
  - — [Manus, Yichao "Peak" Ji, 2025-07-18](https://manus.im/blog/Context-Engineering-for-AI-Agents-Lessons-from-Building-Manus)
- **Cancelled streams:** on OpenRouter, a cancelled stream "usually does not get the cache discount". — [OpenRouter](https://openrouter.ai/docs/features/prompt-caching)
- **Measuring hit rate:** read `usage.prompt_tokens_details.cached_tokens`, or a top-level `cached_tokens` on some Together models. Hit rate = cached / prompt tokens. — [Together](https://docs.together.ai/docs/inference/chat/prompt-caching); [DeepInfra blog](https://deepinfra.com/blog/prompt-cache-hit-rate-ai-agents)

### Inferences
- **Client playbook, from the cited sources:**
  - Keep the prefix byte-identical and append-only: tools, then system prompt, then history. No timestamps or IDs in the prefix, and deterministic JSON.
  - Send one stable affinity key per session in every field the provider reads: `x-session-affinity`, `prompt_cache_key`, `user`, `session_id` or `X-Dynamo-Session-ID`.
  - Keep a stable `cache_salt` per trust domain where honored. Never send one per request.
  - Where the client controls instance selection (Chutes E2EE), pin the instance and release it only on 429 or 5xx.
  - Send a cheap keep-alive refresh just inside the provider's window when the next turn is predicted to come after it, if the refresh cost is below the expected re-prefill cost.
  - Avoid cancelling streams.
  - Avoid model switches and compaction mid-session, or schedule them at natural cold points.
- **Batching fan-out:** for parallel calls (subagents), send the first call alone, then fan out once its prefix is resident. Concurrent cold requests for the same prefix can land on different replicas, or all prefill before any block is stored. This is inferred from the full-block and event-driven mechanics above; no source measured it.
- **Chunked prefill:** it is a server-side scheduling feature that changes TTFT under mixed load, not cache reuse. No source fetched showed a client-controllable effect on hit rate. A client cannot turn it on or off on hosted APIs.

### Gaps
- No provider publishes a hard TTL for open-weight serverless caches (only DeepInfra's paid retention). Lifetimes under load are anecdotal.
- No measured study of request batching or fan-out ordering on hit rates was found.
- No source quantified chunked prefill's interaction with prefix-cache hits for clients.

## 6. Measured agentic-workload studies: KV reuse per turn, prefill vs decode share, effect of prefix caching on cost and latency (coding agents)

### Takeaway
Coding agents are extremely input-heavy (median prompt 61K tokens against a 179-token completion, over 341:1 in Copilot traces; 53.9× to 559.8× in benchmark agents). With working caches, 84.6–99.5% of input tokens hit, and decode, not prefill, dominates LLM time (91.0–98.6%). The cache is fragile: hit rates fall to about 52% across turn boundaries, to about 6% after model switches, and to 16–26% under capacity thrashing. That makes affinity, retention and keep-alive the main cost levers.

### Cited Findings
- **"Agentic Coding in the Wild: Characterizing GitHub Copilot Traces at Production Scale"** — Banruo Liu (University of Illinois Urbana-Champaign; work done while interning at Microsoft Azure Research), Haoran Qiu, Íñigo Goiri, Rodrigo Fonseca, Esha Choukse (Microsoft Azure Research) and Ricardo Bianchini (Microsoft Azure). arXiv 2608.00101; v1 2026-07-30, v2 2026-11-20; preprint with no venue listed. — [arXiv abs](https://arxiv.org/abs/2608.00101); [HTML v2](https://arxiv.org/html/2608.00101v2); [Microsoft PDF](https://www.microsoft.com/en-us/research/wp-content/uploads/2026/08/ghcp_traces-6.pdf)
  - Data: 7.4M users, 819M conversations, 5.7B LLM calls and 946T tokens (June–July 2026).
  - Within-turn KV hit rate averages about 90% (median 97.9%). Per call it is about 43% on the first call of a turn, about 86% on the second, and 93–98% after that.
  - It drops to 52% across turn boundaries and to 6% after model switches.
  - Median prompt is 61K tokens (49.5K cached), median completion 179 tokens; the prompt:completion ratio "exceeds 341:1".
  - In multi-turn sessions, the median shares of total session time are 74.7% user idle, 17.5% LLM execution and 2.2% tool execution (p. 8). LLM calls and tool calls are nearly 1:1, and parallel calls are rare outside subagents.
  - Gated keep-alive cuts input cost at turn boundaries by 14.9% (trace-driven, cached at 0.1×, no write premium), and LRI residency beats LRU by 3–33% per day in a simulated replay (see section 5).
  - The 52% across turn boundaries is put down to "time-based serving-system eviction during inter-turn idle periods" (Takeaway 7, p. 8); the harness "does not modify the prompt prefix except during context compaction, which is rare" (p. 23).
  - The "exceeds 341:1" ratio is median prompt over median completion per call (p. 7). By token volume the traces run about 230:1: 942.2T prompt to 4.1T output tokens (Table 3, p. 2). [factury notes](file:///Users/brien/urnetwork/factury/research/papers/agentic-coding-in-the-wild-2608.00101.md)
  - The paper's text is not explicit on context compaction. A search summary of v1 states that compaction "invalidates the previously cached prefix, forcing a costly cache-cold prefill", but I did not verify this in the fetched v2 text.
- **"Agentic AI Workload Characteristics"** — Yichao Yuan, Ankita Nayak, Souvik Kundu, Nishil Talati. arXiv 2605.26297 (v1 2026-05-25, v2 2026-09-21), IISWC 2026. Setup: ReAct-style agents with Gemma and Qwen (reasoning and non-reasoning) on 5 benchmarks, including SWE-bench Pro, Terminal-Bench 2.0, DABStep, GAIA and ADE. — [arXiv abs](https://arxiv.org/abs/2605.26297); [HTML v2](https://arxiv.org/html/2605.26297v2)
  - Prefix-cache hit ratio: "84.6–99.5%" empirical, against 87.9–99.3% theoretical.
  - "decode accounts for 91.0–98.6% of LLM time, while prefill contributes only 1.4–9.0%".
  - The mean input:output ratio is 53.9×–559.8×, but the mean append:output ratio is only 1.5×–7.3×.
  - Tasks average 12–62 turns per task, up to 786 turns for Gemma Instant on ADE.
  - SWE-bench Pro mean context is 68.7K–80.1K tokens, with maxima of 146K–166K.
  - Under thrashing, the hit rate falls from about 98% to 16–26%, prefill time rises severalfold (still under 10% of request time), and throughput drops by up to 66%.
- **"TraceLab: Characterizing Coding Agent Workloads for LLM Serving"** — Kan Zhu, Mathew Jacob, Chenxi Ma, Yi Pan, Stephanie Wang, Arvind Krishnamurthy, Baris Kasikci. arXiv 2606.30560 (2026-06-29/30); preprint. — [arXiv abs](https://arxiv.org/abs/2606.30560); [PDF](https://arxiv.org/pdf/2606.30560)
  - Data: about 4,300 Claude Code and Codex sessions, about 350K LLM steps and about 430K tool calls.
  - The abstract describes "long contexts with short outputs", "high but imperfect prefix cache hit rates" and "human-paced gaps".
  - The deployed cache "amplifies prefill by 5.3× overall (8.1× for Claude, 3.9× for Codex)" (p. 13; the introduction says 3.8×, p. 2). The global prefix-cache hit rate is 95.7%, with most misses at human pauses (p. 2). [factury notes](file:///Users/brien/urnetwork/factury/research/papers/tracelab-2606.30560.md)
  - The authors frame eviction time as a trade-off between storage cost and prefill cost.
- **Capacity sensitivity on TraceLab traces:** AutoCache (arXiv 2612.03651) found the hit rate falls near zero by turn 5 with 200 GB of host memory, and stays above 90% with 360 GB. (Snippet.) — [arXiv 2612.03651](https://arxiv.org/pdf/2612.03651)
- **TripleKV** (arXiv 2611.25112, "Predict, Prefetch, Protect - KV Cache Management for AI Agents") cites 84.6–99.5% input-token hit rates when capacity is sufficient, matching 2605.26297. (Snippet.) — [arXiv 2611.25112](https://arxiv.org/pdf/2611.25112)
- **Other 2026 agent-serving papers seen** (titles only, not read, except SwiftCache):
  - "Observation, Not Prediction: Conversation-Level Disaggregated Scheduling for Agentic Serving" (arXiv 2606.01839). — [arXiv 2606.01839](https://arxiv.org/pdf/2606.01839)
  - "PackServe: SLO-Aware Request Scheduling for Agentic LLM Serving at Scale" (arXiv 2609.33224). — [arXiv 2609.33224](https://arxiv.org/pdf/2609.33224)
  - "HiState: Hierarchical Prefix Cache Management for Hybrid LLM Serving in Agentic Workloads" (arXiv 2610.41508). — [arXiv 2610.41508](https://arxiv.org/pdf/2610.41508)
  - "SwiftCache" (arXiv 2606.16135) reports about 54–58% lower P99 TTFT than vLLM with LMCache on ShareGPT and L-Eval (p. 10; [factury notes](file:///Users/brien/urnetwork/factury/research/papers/swiftcache-2606.16135.md)). — [arXiv 2606.16135](https://arxiv.org/pdf/2606.16135)
- **Cost effect on a TEE reseller:** on Chutes `Kimi-K3-TEE` with a 20K-token prefix, effective input cost was 6.1× higher ($1.999/M vs $0.330/M) when affinity was lost. — [chutesai/e2ee-proxy #8](https://github.com/chutesai/e2ee-proxy/issues/8)
- **Practitioner reports:**
  - Manus reports an input:output ratio of about 100:1 and a 10× price gap between cached and uncached tokens on Claude Sonnet ($0.30 vs $3/MTok). — [Manus](https://manus.im/blog/Context-Engineering-for-AI-Agents-Lessons-from-Building-Manus)
  - DeepInfra cites a 30-turn agent saving about 60% of input spend through caching alone, and one team going from near 0% to 84% hit rate, cutting LLM cost by 59%, by moving dynamic content out of the system prompt. (Second-hand.) — [DeepInfra blog](https://deepinfra.com/blog/prompt-cache-hit-rate-ai-agents)

### Inferences
- **Hit rate drives cost:** with input:output ratios of 50–560× and prefill only 1.4–9% of LLM time when caching works, the cache hit rate is the dominant cost driver for coding agents on per-token-billed resellers.
  - Losing the cache turns a decode-bound workload back into a prefill-bound one.
  - At a 90% cached discount, moving from a 43% to a 100% warm hit rate changes the effective input price several-fold (Chutes measured 6.1×).
- **Each turn boundary needs active management:**
  - The Copilot numbers show most loss happens at turn boundaries, where gaps are long, and at model switches.
  - A harness that keeps one model per session and pins replicas, and refreshes or retains the cache across predictable human gaps, targets exactly the 90%→52% drop.

### Gaps
- No study found reports per-turn KV reuse measured specifically on TEE or confidential-compute providers, beyond the GitHub issues' small-sample measurements.
- The TraceLab figures quoted above were checked against the PDF (factury notes); its idle-gap distributions and eviction recommendations are summarized there, not here.
- The prefill/decode split from the Copilot paper is not given as a time share, only as token ratios.
