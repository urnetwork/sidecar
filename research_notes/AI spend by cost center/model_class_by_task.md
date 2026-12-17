# Which model classes organizations use for each task category (late 2026)

Scope note: research run 2026-12-16. "Evidence" means survey, telemetry, production A/B, or measured benchmark data. "Guidance/opinion" means provider docs, vendor blogs, and analyst commentary. Many 2026 figures reached me only through secondary coverage; where I could not open the primary source, I say so. Model names (Claude Opus/Sonnet/Haiku 5.5, Fable 5.2, GPT-6 Luna / 6.2 Sol / 6.3 Astra, Gemini 3.8 Flash, DeepSeek V4.1 Flash, GLM-5.3 Flash, Kimi K3) are as the sources give them in late 2026.

Population warning that runs through every section: OpenRouter data skews to individual developers, startups and agent/roleplay apps; Menlo, a16z and ETR survey US or Global-2000 enterprises. The two populations give very different answers on open vs closed and small vs frontier (see Q3).

## Q1. Which task categories go to small/cheap models, and which need frontier models?

### Takeaway
By spend, enterprises moved toward frontier models in 2026: frontier models took 63% of enterprise AI spend and 42% of tokens by Q3 2026, and small closed models' token share fell from 29% to 13% (Menlo). Provider guidance and the measured data still agree on a split. Bounded, checkable, high-volume work goes to small tiers: field extraction, triage and classification, routing, real-time replies, and subagent bulk work. Long-horizon coding agents, multi-step analysis and hard research stay on frontier tiers. Translation is now LLM-dominated but runs mostly through cheap tiers or specialized small models. The surveys found no per-category model-class shares for IT ops, marketing, sales/CRM or RAG; those rows rest on guidance and inference.

### Cited Findings

**Market-level shift (evidence)**
- Frontier share of enterprise AI spend rose from 35% (Q3 2025) to 63% (Q3 2026), and its token share from 18% to 42%. Small closed models' token share fell from 29% to 13%, even though labs cut small-model prices by 80% or more. Survey: ~400 US enterprise decision-makers, Morning Consult, fielded Sept 8–26, 2026. — [Menlo Ventures, 2026: The State of Enterprise AI](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/)
- Menlo says "buyers continue to prioritize capability over cost in model selection" and that "model capability—not price—is proving to be the decisive competitive advantage." (opinion drawn from survey) — [Menlo Ventures 2026](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/)
- On OpenRouter, the opposite holds for volume. "On both sides, most volume goes to cheap, fast models rather than the highest-scoring ones." The most-used open-weight models (4 weeks to ~Oct 2026) were DeepSeek V4.1 Flash and GLM-5.3 Flash. The most-used closed ones were GPT-5.6 Luna, Gemini 3.8 Flash and GPT-6 Luna. — [OpenRouter blog, Open-weight vs closed-weight models](https://openrouter.ai/blog/insights/open-weight-vs-closed-weight-models/)
- OpenRouter's weekly top-10 by tokens, fetched 2026-12-16: DeepSeek V4.1 Flash 1017 (84.6T), Muse Ember 1.1 free (22.6T), GLM 5.3 Flash (13.5T), two more DeepSeek V4.1 Flash variants (12.4T each), Claude Opus 5.5 (10.9T, the only frontier-tier model in the top 6), GPT-6 Luna (8.6T), Kimi K3.1 Pro (7.5T), Hy4 flash (6.9T), MiniMax M3.1 Flash (4T). Seven of the ten are "Flash"-class or free. — [OpenRouter rankings](https://openrouter.ai/rankings)

**Per-category evidence and guidance**

- **Coding agents (frontier-heavy; evidence).** Coding is a $34.0B enterprise market in 2026, up 7.7x. Claude Code and Codex alone hold $24.0B (70%). — [Menlo 2026](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/)
  - Anthropic leads software development and data analysis among Global-2000 CIOs, survey published Jan 30, 2026 (100 VPs/C-level). Token-heavy coding drove much of Anthropic's wallet-share gain. — [a16z, Leaders, gainers and unexpected winners](https://a16z.com/leaders-gainers-and-unexpected-winners-in-the-enterprise-ai-arms-race/)
  - On OpenRouter, programming grew from ~11% of tokens in early 2025 to >50% by late 2025. Claude held more than 60% of programming-related spend for most of the period (p. 18); the paper's one-line takeaway for Claude Sonnet 4 is "Enterprise workloads appear price-inelastic for trusted frontier models" (p. 31). Data: Nov 2024–Nov 2025, with task categories from May 2025 (p. 5). — [OpenRouter/a16z, State of AI: 100T token study, arXiv 2601.10088](https://arxiv.org/html/2601.10088v1)
  - Guidance splits by difficulty. Anthropic: Opus 5.5 for "multihour autonomous coding agents, large-scale refactoring"; Sonnet 5.5 for "bug fixes, targeted code generation"; Haiku 5.5 for "subagent tasks." — [Anthropic, Choosing the right model](https://platform.claude.com/docs/en/about-claude/models/choosing-a-model)
  - OpenAI: GPT-6 Luna for well-scoped bug fixes and editing files; GPT-6.2 Sol for features and debugging; GPT-6.3 Astra for "tracing a bug across services." — [OpenAI, Model selection guide](https://developers.openai.com/api/docs/guides/model-selection)
- **Customer support (mixed; evidence thin on model class).** OpenAI leads "early, horizontal use cases like general purpose chatbots, enterprise knowledge management and customer support." — [a16z, Jan 2026](https://a16z.com/leaders-gainers-and-unexpected-winners-in-the-enterprise-ai-arms-race/)
  - Customer success spend was $2.7B in 2026, up 4.3x. — [Menlo 2026](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/)
  - Production evidence: Nubank (100M+ users, KDD '26) reports +37 pp AI transactional NPS and +29 pp self-service rate in A/B tests, measured against its first AI variant (p. 8). The abstract says AI satisfaction was "within a few percentage points of expert human agents" on most use cases, but Table 3 has human agents ahead by 1.1 to 23.6 points across five use cases (p. 9). The abstract names no model; the body names GPT-4.1 and GPT-5 (p. 8). — [Gupta et al., arXiv 2606.08867](https://arxiv.org/abs/2606.08867)
  - Small-model claim (vendor benchmark, April 2026): a fine-tuned 0.8B Qwen reached 88.8% accuracy at ~$0.01 per 1,000 queries and 80 ms median latency, vs GPT-5.4 at 82.5%. — [Oumi blog, Sub-1B Model Beats GPT-5.4 for Support](https://oumi.ai/blog/building-customer-support-with-a)
  - Fine-tuned models cut latency mainly by emitting fewer output tokens; one online test showed a fine-tuned Mistral-7B cutting the AMPT metric by 13%. — [arXiv 2510.10331](https://arxiv.org/html/2510.10331)
  - I found no disclosures of the model mix inside Intercom Fin, Sierra or Decagon.
- **Data processing and extraction (small-tier by guidance; quality gap on hard documents).** OpenAI lists Luna for "extracting fields" "when the expected result is clear." — [OpenAI model selection](https://developers.openai.com/api/docs/guides/model-selection)
  - Anthropic says Haiku 5.5 "suits high-volume and latency-sensitive work with checkable outputs." — [Anthropic, Optimizing for cost and intelligence](https://platform.claude.com/docs/en/about-claude/models/optimizing-for-cost-and-intelligence)
  - Measured gap (vendor-run leaderboard): Nanonets OCR-3 85.9 and GPT-5.4 83.5 vs Mistral Small 4 at 71.5 and Claude Haiku 4.5 at 71.2. Handwriting OCR tops out at 75.5% (Gemini 3.1 Pro), while printed digital OCR is >98% for frontier models. — [Nanonets IDP Leaderboard](https://benchmarking.nanonets.com/); [Nanonets IDP leaderboard 1.5 blog](https://nanonets.com/blog/idp-leaderboard-1-5/) (vendor; snippet-level)
  - Specialized small OCR models are claimed to beat frontier models on narrow parsing: MinerU2.5-Pro (1.2B) at 95.69 on OmniDocBench v1.6 vs Gemini 3 Pro at 92.85. These are model-author figures, and a May 2026 paper (PureDocBench) generates fresh documents to "reduce the risk of overlap with model training data" (p. 2) and shows annotation errors in OmniDocBench v1.5 (p. 34); it does not call OmniDocBench contaminated. — [FourWeekMBA on TeleOCR/OmniDocBench](https://fourweekmba.com/ai-teleocr-1b-document-parsing-benchmark/); [PureDocBench, arXiv 2605.07492](https://arxiv.org/html/2605.07492)
  - Production cascade: a calibrated small→large cascade cut cost 31% vs large-only on a 75,000-query production NER workload at micro-F1 0.91 (May 2026; search snippet, paper not opened). — [UCCI, arXiv 2605.18796](https://arxiv.org/html/2605.18796)
- **IT operations (no model-class data).** IT AI spend was $1.6B in 2026 (up 2.3x), with incumbents holding 91%. — [Menlo 2026](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/)
  - The relevant public evals are Terminal-Bench 4.1 (terminal tasks, pass only if all tests pass) and AutomationBench-AA (multi-app SaaS workflow automation via REST APIs; a guardrail violation scores zero). — [Artificial Analysis methodology, v5.0.2](https://artificialanalysis.ai/methodology/intelligence-benchmarking)
- **Content and marketing (mid-tier by guidance).** Marketing AI spend was $1.2B in 2026, up 1.8x. — [Menlo 2026](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/)
  - Anthropic lists "content creation" under Sonnet 5.5, its mid tier. — [Anthropic choosing a model](https://platform.claude.com/docs/en/about-claude/models/choosing-a-model)
  - OpenAI lists "drafting documents" under GPT-6.2 Sol, its default tier. — [OpenAI model selection](https://developers.openai.com/api/docs/guides/model-selection)
  - On OpenRouter (May–Nov 2025), marketing sat in the "specialized experts" quadrant: high cost, lower volume, alongside finance, academia and health. — [arXiv 2601.10088](https://arxiv.org/html/2601.10088v1)
- **RAG and search / knowledge management.** OpenAI leads enterprise knowledge management. — [a16z Jan 2026](https://a16z.com/leaders-gainers-and-unexpected-winners-in-the-enterprise-ai-arms-race/)
  - Enterprise chatbots were $25.0B in 2026 (up 3.0x), with labs' own chat and productivity products holding 62%. — [Menlo 2026](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/)
  - I found no model-class split for the retrieval-answer step.
- **Analytics (frontier/mid; evidence).** Anthropic leads data analysis among CIOs. — [a16z Jan 2026](https://a16z.com/leaders-gainers-and-unexpected-winners-in-the-enterprise-ai-arms-race/)
  - Anthropic routes "data analysis" to Sonnet 5.5 and "analysis carried through to a finished document, spreadsheet, or deck" to Fable 5.2, its top tier. — [Anthropic choosing a model](https://platform.claude.com/docs/en/about-claude/models/choosing-a-model)
  - OpenAI routes "higher-quality analysis" and comparing conflicting studies to Astra. — [OpenAI model selection](https://developers.openai.com/api/docs/guides/model-selection)
  - Data science spend: incumbents hold 88%. — [Menlo 2026](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/)
  - Spider 2.0 (632 enterprise text-to-SQL workflows): an o1-preview agent solved 17.0% in the first version and 21.3% in the ICLR 2025 version (p. 1). A third-party April 2026 leaderboard says frontier models still solve under one-third. — [Spider 2.0, arXiv 2411.07763](https://arxiv.org/abs/2411.07763); [Spider 2.0 site](https://spider2-sql.github.io/); [awesomeagents text-to-SQL leaderboard](https://awesomeagents.ai/leaderboards/text-to-sql-leaderboard/) (secondary, unverified)
- **Sales and CRM (no model-class data).** Sales AI spend was $1.4B in 2026, up 3.6x. — [Menlo 2026](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/)
- **Translation (cheap tiers or small specialized models; mixed evidence).** On OpenRouter (May–Nov 2025), translation was a "niche utility": low cost, and the highest-volume category in that low-volume group. — [arXiv 2601.10088](https://arxiv.org/html/2601.10088v1)
  - Intento's 2026 report (secondhand via a Chinese-language summary) says LLMs make up ~99% of top-performing MT solutions, up from 89% in 2025 and 55% in 2024. The only non-LLM top performers are two DeepL solutions. NMT runs ~2 s per 1,000 words vs ~66 s for LLMs, so NMT still fits real-time use. A translate→QA→fix workflow costs ~$590 per million characters, >100x one translation pass. — [woshipm summary of Intento 2026](https://www.woshipm.com/ai/6481394.html); [Intento 2025 report](https://inten.to/the-state-of-translation-automation-2025/)
  - WMT25 preliminary automatic ranking: Shy-hunyuan-MT, a 7B model, ranked first in all but one language pair. Human evaluation supersedes this ranking, and the WMT25 findings overturned it (next line). — [Preliminary Ranking of WMT25, arXiv 2508.14909](https://arxiv.org/html/2508.14909v2)
  - In the WMT25 findings' human evaluation, Gemini 2.5 Pro was best, in the top cluster for 14 of 16 language pairs; Shy-hunyuan-MT was the best constrained system, winning that category in 11 pairs (p. 20). No WMT25 paper says specialized MT models "are still typically required". — [Findings of the WMT25 General Machine Translation Shared Task, ACL Anthology 2025.wmt-1.22](https://aclanthology.org/2025.wmt-1.22.pdf)
- **Classification and routing (small tier; evidence and guidance).** OpenAI lists Luna for "triaging routine requests," and its "Organize information and prioritize work" row favors Terra or Luna at lower cost. — [OpenAI model selection](https://developers.openai.com/api/docs/guides/model-selection)
  - Anthropic recommends Haiku 5.5 for "Real-time applications, high-volume intelligent processing." — [Anthropic choosing a model](https://platform.claude.com/docs/en/about-claude/models/choosing-a-model)
  - A search summary attributes to a16z the line that "for simpler or internal tasks, model choice often comes down purely to cost." I could not find it on the Jan 2026 page and it may come from a16z's 2025 survey. — [a16z 2025 CIO survey](https://a16z.com/ai-enterprise-2025/) (unverified attribution)

### Inferences
- The volume (OpenRouter) and spend (Menlo) pictures fit together. Small and flash tiers carry most tokens in pipelines that run classification, extraction, translation and subagents. Frontier tiers carry most dollars because coding agents dominate enterprise spend ($34B) and run on frontier models. Small closed models losing token share at Menlo while flash models lead OpenRouter suggests enterprises push their small-tier volume through coding tools and lab products, not raw small-model APIs.
- Practical class map, inferred from the guidance plus the evidence above:
  - Small tier: classification/routing, field extraction from clean documents, translation for real-time or bulk use, subagent fan-out.
  - Mid tier: support replies, content/marketing drafting, RAG answers, scoped coding and data analysis.
  - Frontier: autonomous multi-hour coding, IT-ops/terminal agents, end-to-end analytics deliverables, hard documents (handwriting, complex tables).
- Translation is the category where a small open-weight model comes closest to the top: Shy-hunyuan-MT (7B, open weights; WMT25 findings pp. 9, 45) led the automatic ranking and the constrained track, but human evaluation put a general frontier model, Gemini 2.5 Pro, first overall (p. 20).

### Gaps
- No public source gives model-class shares by task (small vs mid vs frontier) for IT ops, marketing, sales/CRM or RAG. Menlo gives only spend by department.
- No disclosure of the model mix at major support-agent vendors (Fin, Sierra, Decagon).
- No neutral 2026 IDP leaderboard; document-extraction figures are vendor- or author-run.
- I could not open the a16z 2026 PDF for per-use-case percentages.

## Q2. What do routing and cascade practices show (small model first, escalate when needed)?

### Takeaway
Multi-model use is the norm: 81% of Global-2000 CIOs use three or more model families (Jan 2026), and enterprises "trended away from fine tuning" toward prompt engineering and routing. Measured cascade savings are real but much smaller in production and first-party tests (roughly 30%) than in benchmark papers (50–98%). Three conditions decide them: a reliable failure signal, a low escalation rate, and in 2026 increasingly effort tuning within one model rather than switching models.

### Cited Findings
- 81% of CIOs use three or more model families in testing or production, up from 68% less than a year earlier. Enterprises "trended away from fine tuning models" toward prompt engineering and routing across models. — [a16z, Jan 30 2026](https://a16z.com/leaders-gainers-and-unexpected-winners-in-the-enterprise-ai-arms-race/)
- Anthropic's 2026 guidance offers two starting strategies:
  - "Efficiency-first": start on Haiku 5.5, "upgrade only if necessary," for prototyping, tight latency, cost-sensitive and "high-volume, straightforward tasks."
  - "Capability-first": start on Opus 5.5, then lower effort or downgrade.
  - It also says "Most workloads start with Claude Opus 5.5" and that "Tuning effort is often a better lever than switching models."
  - Source: [Anthropic choosing a model](https://platform.claude.com/docs/en/about-claude/models/choosing-a-model)
- Anthropic's measured pairing results (first-party, internal and public benchmarks, late 2026):
  - **Re-run on failure, SWE-bench Pro (Opus 5.5).** Low effort with failures re-run at high solves ~97% at ~$0.17/task, vs 95.3% at $0.29/task with everything at high. At low effort, 13% of tasks failed. "A checker that passes bad work lets those failures through." "Use this policy for the saving, not the lift."
  - **Haiku 5.5 coding subagents under Opus 5.5.** Cost per attempt fell 32% and pass rate fell ~4 pp (95% CI 1.3–7.1). That is "about what a mix of `low` and `medium` without subagents would give," so cheap subagents were an alternative to lowering effort, not a gain.
  - **Opus orchestrator with Sonnet 5.5 subagents on defect search (work larger than one context window).** About one-third cheaper than a single Opus session, scoring about the same.
  - **Single dependent chains.** For dependent chains, or work that fits in one context, "the orchestrator's model alone at lower effort won in every measured case."
  - **Advisor pattern (cheap executor escalates to frontier).** On agentic coding: +1.7 pts at ~2.1x cost, "at the edge of run-to-run noise." On Chartography: 7 pts worse, because the advisor was consulted on 1 of 300 tasks. "An advisor can help only when the executor consults it."
  - **Rule:** "Build a pairing only if it beats the single model's whole curve of score against spend."
  - Source: [Anthropic, Optimizing for cost and intelligence](https://platform.claude.com/docs/en/about-claude/models/optimizing-for-cost-and-intelligence)
- OpenAI 2026 guidance: "For most API workflows, start with GPT-6.2 Sol at medium reasoning effort," and keep "the lightest setting that meets your quality bar." — [OpenAI model selection](https://developers.openai.com/api/docs/guides/model-selection)
- Production NER cascade: 31% cost cut vs large-only at micro-F1 0.91 on 75,000 production queries. The authors say most deployed routers use uncalibrated confidence scores that need per-workload threshold tuning (May 2026). — [UCCI, arXiv 2605.18796](https://arxiv.org/html/2605.18796) (search snippet)
- Benchmark-era claims run much higher: FrugalGPT's cascades saved 50% to 98% on short labeled tasks (Table 3, p. 8; [arXiv 2305.05176](https://arxiv.org/abs/2305.05176)), and RouteLLM needed up to 3.66× fewer GPT-4 calls than a random router at 95% of GPT-4's quality on MT Bench (p. 9; [arXiv 2406.18665](https://arxiv.org/abs/2406.18665)). The ~85% saving that secondary summaries attribute to RouteLLM is not in its paper, whose abstract claims "over 2 times". Published results span 35–98% and depend heavily on task. — [Digital Applied, LLM Model Routing in 2026](https://www.digitalapplied.com/blog/llm-model-routing-2026-cost-quality-optimization-engineering-guide); [NeuralTrust, LLM model routing](https://neuraltrust.ai/blog/llm-model-routing) (secondary summaries)
- Break-even (practitioner model, opinion): a Haiku-first cascade cuts Sonnet spend by 32–72% depending on escalation rate. If the small model must escalate more than about half the requests, savings shrink and latency grows. — [DEV Community, Model routing economics](https://dev.to/ericthompson21/model-routing-economics-when-a-small-model-should-handle-the-first-pass-5bm9)
- A Nov 2026 analytical paper claims a calibrated router can cut blended cost by "roughly an order of magnitude" vs frontier-only. Its only empirical test is GSM8K and it reports no production data. — [Smart Model Routing, arXiv 2611.15911](https://arxiv.org/abs/2611.15911)
- A coding-assistant routing framework (Aug 2026) argues for optimizing "cost per completed task" with failure escalation priced in. It derives a minimum pass rate a cheaper model must reach per task-and-difficulty cell. The abstract reports no empirical savings. — [T2MO, arXiv 2608.08528](https://arxiv.org/abs/2608.08528)

### Inferences
- Cascades pay most where outputs are checkable: extraction against a schema, classification with confidence, code with tests. They pay least for open-ended generation, where no cheap failure signal exists. That matches the category split in Q1.
- In 2026, "route within one model by effort level" competes with "route across model tiers." The first-party numbers show the two give similar cost-quality points on coding.

### Gaps
- No public production telemetry on what share of real enterprise requests a small-first router keeps on the small model, by category.
- Did not open the full UCCI paper to confirm its numbers beyond the snippet.

## Q3. What share of usage is open-weight, by task, and how did it change in 2026?

### Takeaway
It depends heavily on the population. On OpenRouter, open-weight rose from ~27–31% of tokens (late 2025) to 72–78% (Sept–Nov 2026), but only ~29% of spend. Among US enterprises (Menlo, Sept 2026), open-source is 19% of tokens (up from 11%) and only 4% of spend (down from 6%). A separate ETR survey of 200 enterprises puts it at 34% of tokens (up from 23%). Chinese models dominate open-weight usage. By task, open-weight is strongest in roleplay and cost-driven high-volume work, and weakest in enterprise coding and regulated work.

### Cited Findings
- **OpenRouter, top-50 models, weekly open-weight token share:**

  | Week of | Open-weight share |
  |---|---|
  | Oct 6, 2025 | 26.8% (1.3T open / 3.4T closed) |
  | Jan 26, 2026 | 35.1% |
  | Apr 20, 2026 | 47.7% |
  | Jul 20, 2026 | 77.5% (peak) |
  | Sep 28, 2026 | 71.7% (83.5T open / 33.0T closed) |

  Closed volume grew ~10x over that period, open volume >60x. — [OpenRouter blog](https://openrouter.ai/blog/insights/open-weight-vs-closed-weight-models/)
- OpenRouter's "State of AI 2026" puts open-weight at ~78% of tokens in the week of Nov 23, 2026 (up from ~31% in early Dec 2025), but ~29% of spend. Chinese-developed models were 83% of open-weight traffic across 2026. — [Crypto Briefing](https://cryptobriefing.com/openrouter-open-weight-models-token-share-2026/); [FourWeekMBA](https://fourweekmba.com/ai-open-models-ran-78-of-openrouter-tokens-about-1-4-of-spend/) (secondary; the primary report and The Register's coverage were not fetchable)
- **Menlo, enterprise:** open-source rose from 11% (Sept 2025) to 19% (Sept 2026) of tokens, while its spend share fell from 6% to 4%.
  - Open-source token volume rose 22.5x to ~2.9 quadrillion tokens/month, vs 12.1x for closed.
  - The average open-source price fell 3.3x to $0.13/M tokens; the blended closed price fell 24% to $0.70/M.
  - Chinese models were 89% of open-source spend: Kimi 61%, DeepSeek 15%, GLM 11%, Qwen 3%. Llama was 7%.
  - Menlo's token-trend data comes from OpenRouter (Sept 1 2025–Sept 28 2026), "a gateway whose users skew toward individual developers and startups."
  - Source: [Menlo 2026](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/)
- Conflict: Menlo's Dec 2025 report said open-source enterprise share fell "from 19% last year to 11% today." That measure differs from the 2026 token-share series and should not be chained to it. — [Menlo 2025 report PDF](https://menlovc.com/wp-content/uploads/2025/12/menlo_ventures_enterprise_ai_report-2025-123125.pdf)
- **ETR (Sept 2026, 200 enterprises), via Constellation Research:**
  - Open-weight was 34% of enterprise AI token usage, up from 23% a year earlier.
  - 69% of production users cited cost savings.
  - Production deployments ran on self-managed cloud (46%) or on-prem (42%).
  - Security/compliance was the top pilot obstacle (62%); self-hosting cost concern rose from 40% to 50%.
  - Source: [Constellation Research](https://www.constellationr.com/research/blog/evidence-shows-enterprises-use-open-weight-models-mainstream) (secondary; ETR methodology not seen)
- a16z (Jan 2026): "over a third" of enterprises prefer closed-source models. Startups frequently deploy fine-tuned open-source models, while enterprises are moving away from fine-tuning. CIOs say TCO between open and closed "is converging." — [a16z Jan 2026](https://a16z.com/leaders-gainers-and-unexpected-winners-in-the-enterprise-ai-arms-race/)
- **By task, OpenRouter, May–Nov 2025 (latest per-category open/closed split I found):**
  - Roleplay was >50% of open-source tokens. In that category, open models (rest-of-world OSS ~43%) roughly matched proprietary (~42%) by late 2025, up from proprietary ~70% in May 2025.
  - Programming was ~15–20% of OSS tokens, and proprietary still served most coding.
  - No numeric open/closed split exists for translation, legal, finance, health or marketing.
  - Small (<15B) models' share of OSS usage fell. The authors note self-hosting of small models is invisible to OpenRouter.
  - Source: [arXiv 2601.10088](https://arxiv.org/html/2601.10088v1)
- **Price (OpenRouter, token-weighted, 4 weeks to ~Oct 2026):** open-weight $0.28 in / $1.62 out per M tokens, vs closed $1.27 / $6.36, about 4x. Popular open models had 20–31 providers each, vs 2–5 for closed models. — [OpenRouter blog](https://openrouter.ai/blog/insights/open-weight-vs-closed-weight-models/)

### Inferences
- The 19% (Menlo), 34% (ETR) and 72–78% (OpenRouter) figures are not in conflict once population is considered. Open-weight dominates cost-sensitive developer and app traffic, much of it flash-class Chinese models, but stays a minority of enterprise tokens and a sliver (~4%) of enterprise spend.
- By task, open-weight likely concentrates in the high-volume, small-tier categories (bulk extraction, classification, translation, roleplay/consumer chat, subagent work). Frontier coding agents keep enterprise coding spend closed. This is inferred from the price data and the 2025 category split, not measured directly for 2026.

### Gaps
- No 2026 per-category open-vs-closed split from OpenRouter or any survey. The 2025 study is the latest with category numbers.
- The primary OpenRouter "State of AI 2026" report was not retrieved; the 78% figure is via secondary coverage.

## Q4. Why: quality thresholds, cost, latency, and where open-weight wins or loses

### Takeaway
Quality is the gate for frontier categories: enterprises pay for capability, and the measured open-weight gap on Artificial Analysis's v5 index is ~11–12 points at the top. Cost and latency decide bounded tasks, where cheap flash models and fine-tuned small models win. Open-weight wins on price, provider competition, fine-tuning and data control. It loses on top-end agentic and coding quality, on endpoint-quality variance across hosts, and on operational and compliance friction in enterprises.

### Cited Findings
- **Quality gap (Artificial Analysis index, highest reasoning effort, cited by OpenRouter late 2026):** best closed is Claude Opus 5.5 at 57.6 and Sonnet 5.5 at 56.0. Best open is MiMo-V2.6-Pro at 46.3, then GLM-5.3 44.8 and Kimi K3 43.6. The gap is ~11 points, up from ~5 in a June roundup on an earlier index version. — [OpenRouter blog](https://openrouter.ai/blog/insights/open-weight-vs-closed-weight-models/)
- Index v5 (Oct 27, 2026) is ~60% private datasets. It widened the open gap from ~3 points (v4.3) to ~12. Part of that comes from the harder new science and terminal tests, so the change partly reflects test selection. — [aidaily.si](https://aidaily.si/stories/artificial-analysis-index-v5-widens-the-open-weights-gap-to-12-points.html) (secondary)
- 9 of the 13 models on Artificial Analysis's intelligence-vs-price Pareto frontier were reportedly open weights. — [claude-codex.fr summary](https://claude-codex.fr/en/content/open-weights-vs-closed-models/) (secondary; not verified at AA)
- **Endpoint variance (where open loses):** gpt-oss-120b scored 22% on the BFCL-500 tool-calling eval on some serverless endpoints vs 37% on the reference deployment of the same weights (Aug 2026 report). — [ecorpit](https://ecorpit.com/open-model-production-gap-tooling-decision-2026/) (secondary)
- The same source says open models reach production 12 points less often than closed ones, attributed to tooling and trust rather than capability. — [ecorpit](https://ecorpit.com/open-model-production-gap-tooling-decision-2026/) (secondary)
- OpenRouter's own view: open weights are cheaper "mainly because many providers compete." Closed models lead on quality, and the effect "depends on the task," so test. Open weights allow self-hosting and fine-tuning "when data can't leave your infrastructure." — [OpenRouter blog](https://openrouter.ai/blog/insights/open-weight-vs-closed-weight-models/)
- The 2025 OpenRouter study's explanations (interpretive):
  - Open models win roleplay through customization, fewer content filters and cost.
  - Proprietary keeps the top tier "for reliability and regulated or enterprise work."
  - Cheap but unproven models "often fail to achieve workload-model fit."
  - Market price elasticity is near flat: a 10% price cut brings ~0.5–0.7% more usage.
  - Source: [arXiv 2601.10088](https://arxiv.org/html/2601.10088v1)
- **Latency:** NMT ~2 s vs LLM ~66 s per 1,000 words, which keeps NMT in real-time translation. — [woshipm summary of Intento 2026](https://www.woshipm.com/ai/6481394.html) (secondhand)
  - A fine-tuned 0.8B support model ran at 80 ms median (vendor). — [Oumi](https://oumi.ai/blog/building-customer-support-with-a)
  - Anthropic offers "fast mode," up to 2.5x output speed at premium pricing, as a non-downgrade latency lever. — [Anthropic choosing a model](https://platform.claude.com/docs/en/about-claude/models/choosing-a-model)
- **Self-hosting economics (opinion, conflicting):** one analysis says a managed API is cheaper fully loaded below ~5M tokens/day. Another says self-hosting frontier open weights is "a privacy, behavioral-stability, and fine-tuning play rather than a cost-cutting move." — [heynatively](https://heynatively.com/blog/when-to-self-host-open-models); [digyai](https://digyai.com/insights/self-hosting-llms/)

### Inferences
- Quality thresholds create a step function. For pass/fail agentic work (coding, terminal/IT ops), an ~11-point index gap means more failed tasks and human rework, which outweighs a 4x token-price gap. For bounded tasks that clear a fixed accuracy bar (classification, clean extraction, translation), the cheapest model above the bar wins, and that is often a flash or open model.
- For open-weight deployments, the choice of host or provider is itself a quality variable (the BFCL endpoint spread). Benchmark scores of the weights do not transfer automatically.

### Gaps
- No neutral, per-category measurement of the open-vs-closed quality gap (e.g., extraction F1 or support resolution rate) in 2026.
- Latency comparisons by model class are mostly vendor-sourced.

## Q5. Which public benchmarks best predict fitness for each category?

### Takeaway
No published study shows a validated correlation between any public benchmark and production outcomes by task. The best practice is to treat category-matched benchmarks as screens, prefer pass^k (consistency) over pass@1, and confirm with in-house evals, which every provider guide says. Benchmarks also churn: Artificial Analysis moved Terminal-Bench Hard, τ²-Bench Telecom and AA-LCR to "legacy" in its v5 index (late 2026), and τ²-bench is near saturation.

### Cited Findings
- **Artificial Analysis Intelligence Index v5.0.2 (Nov 2026 grading update):** four equal 25% categories.
  - Knowledge Work: AA-Briefcase v1.1, multi-week projects over many files (15%); AutomationBench-AA, multi-app SaaS automation via REST APIs where a guardrail violation scores zero (5%); GDP.pdf, Q&A over long professional PDFs (5%).
  - Coding: FrontierCode-AA 2.0, repo changes checked by tests and rubric (15%); Terminal-Bench 4.1 (10%).
  - Science: Terminal-Bench-Science 0.1 (15%); CritPt v2 (10%).
  - General: AA-Omniscience v1.1, knowledge and hallucination (15%); HLE-Diamond (10%).
  - GDPval-AA is now standalone, IFBench is an "additional" eval, and Terminal-Bench Hard, τ²-Bench Telecom, AA-LCR and SciCode are legacy.
  - AA warns the index is "primarily text-based, English-language" and "may not apply directly to every use case." Multilingual is measured separately.
  - Source: [Artificial Analysis methodology](https://artificialanalysis.ai/methodology/intelligence-benchmarking)
- **Tool-calling benchmark validity:** a 2026 trace-level audit of 496 executions across BFCL v4, τ²-Bench, LiveMCPBench and MCP-Atlas found 92 evaluator-human disagreements (~18.5%). — [Benchmarking the Benchmarks, HF papers 2607.02577](https://huggingface.co/papers/2607.02577.md)
- τ²-bench is near saturation (leaders >85%), and τ³-bench (March 2026) is where the headroom moved. Pass^k consistency is argued to predict production better than single-attempt success (claim, not a validated correlation). — [Splunk, Evaluating AI agents on tool calling and planning](https://www.splunk.com/en_us/blog/artificial-intelligence/agent-evaluation-tool-calling-planning.html)
  - Pass^k runs 8–20 points below pass@1 for the same models (blog). — [Digital Applied, Tool-calling benchmarks explained](https://www.digitalapplied.com/blog/tool-calling-benchmarks-explained-bfcl-tau-mcp)
  - τ-bench audited and fixed >50 airline/retail tasks in Feb 2026, so score series may not be comparable across versions. — [Digital Applied](https://www.digitalapplied.com/blog/tool-calling-benchmarks-explained-bfcl-tau-mcp)
- **Analytics:** Spider 2.0 (632 real enterprise text-to-SQL workflows) is far harder than Spider 1.0 or BIRD: an o1-preview agent solved 21.3% (17.0% in the first version), where GPT-4-based methods reach 91.2% on Spider 1.0 and 73.0% on BIRD (p. 1). — [Spider 2.0, arXiv 2411.07763](https://arxiv.org/abs/2411.07763); [Spider 2.0 site](https://spider2-sql.github.io/)
- **Extraction:** the Nanonets IDP Leaderboard covers OCR, tables, key-information extraction and VQA (vendor-run). PureDocBench (May 2026) found annotation errors in OmniDocBench v1.5 and generates fresh documents to limit training-data overlap (pp. 2, 34). RealDocBench (June 2026) covers regulated real-world documents with per-page cost and latency. — [Nanonets IDP Leaderboard](https://benchmarking.nanonets.com/); [PureDocBench, arXiv 2605.07492](https://arxiv.org/html/2605.07492); [RealDocBench, arXiv 2606.07401](https://arxiv.org/html/2606.07401v1)
- **Translation:** WMT25 argued it is "Time to Stop Evaluating on Easy Test Sets" and moved to harder, document-level test sets. Speech-domain text was hardest and literary text easiest. Human evaluation supersedes automatic rankings. — [WMT25 findings, ACL Anthology 2025.wmt-1.22](https://aclanthology.org/2025.wmt-1.22.pdf); [arXiv 2508.14909](https://arxiv.org/html/2508.14909v2)
  - Intento's 2026 report uses a panel of three frontier-model judges plus an aggregator. — [woshipm summary](https://www.woshipm.com/ai/6481394.html) (secondhand)
- **Support (production evidence):** Nubank reports "a strong correlation between offline simulation metrics and online outcomes" (p. 1), shown as a plot of eleven variants with no coefficient (p. 8), and argues that "evaluation-pipeline quality directly determines iteration velocity" (p. 1). My inference, not the paper's: this favors in-house simulated evals; the paper doesn't compare with public leaderboards. — [arXiv 2606.08867](https://arxiv.org/abs/2606.08867)
- Every provider guide says to build task-specific evals:
  - Anthropic: "Having a good evaluation set is the most important step." — [Anthropic choosing a model](https://platform.claude.com/docs/en/about-claude/models/choosing-a-model)
  - OpenAI: compare models on the same inputs and revisit at each release. — [OpenAI model selection](https://developers.openai.com/api/docs/guides/model-selection)

### Inferences (suggested category→benchmark map; opinion built from the above)
- Coding agents: FrontierCode-AA 2.0, SWE-bench Pro, Terminal-Bench 4.x.
- IT ops: Terminal-Bench 4.x, AutomationBench-AA.
- Customer support: τ²/τ³-bench measured as pass^k, plus in-house simulation (Nubank).
- Tool use: BFCL v4 for schema-level calls only (narrow scope, ~18% evaluator disagreement).
- Extraction: IDP Core / OmniDocBench (watch annotation errors and training-data overlap), GDP.pdf for long PDFs.
- RAG/search: AA-Omniscience (hallucination), GDP.pdf, legacy AA-LCR.
- Analytics: Spider 2.0, AA-Briefcase.
- Sales/CRM: AutomationBench-AA.
- Content/marketing: no good public proxy; IFBench for instruction adherence.
- Translation: WMT25 human-eval results, Intento.
- Classification: none; use in-house labeled sets.
- MMLU-style knowledge benchmarks no longer separate frontier models (AA replaced them with HLE-Diamond and Omniscience). They matter mainly as a floor for small models.

### Gaps
- No published correlation coefficient between any public benchmark (τ²-bench, BFCL, SWE-bench) and production KPIs.
- No sales/CRM- or marketing-specific public benchmark found.

## Q6. Does privacy or confidential computing (TEE inference) change model choice?

### Takeaway
Yes, in one direction. Practical attested TEE inference in 2026 is offered mainly for open-weight models. A buyer who requires that no operator can see plaintext (legal, health, finance documents, support PII) is therefore pushed toward open-weight models, which trail frontier models by ~11 points on top-end evals. Most enterprises instead handle privacy through contracts with the frontier labs: about 80% are now comfortable hosting with the labs directly, and data security is cited as a reason to prefer closed models. Evidence that TEE availability shifts model choice by category is thin and mostly vendor-sourced.

### Cited Findings
- About 80% of enterprises are comfortable hosting models directly with the labs, up from ~40% in March 2024. Closed-model preference is driven partly by "(surprisingly) data security." Trust in OpenAI and Anthropic has "risen materially." — [a16z Jan 2026](https://a16z.com/leaders-gainers-and-unexpected-winners-in-the-enterprise-ai-arms-race/)
- Among open-weight enterprise users (ETR, Sept 2026), production runs on self-managed cloud (46%) or on-prem (42%), and security/compliance is the top pilot obstacle (62%). — [Constellation Research](https://www.constellationr.com/research/blog/evidence-shows-enterprises-use-open-weight-models-mainstream) (secondary)
- Privacy and data residency are called the strongest reason to self-host, and raw cost the most overrated (opinion). — [heynatively](https://heynatively.com/blog/when-to-self-host-open-models)
- A 2026 IACR paper concludes TEEs are currently the only practical route to end-to-end confidential inference for very large models at production latency. — [IACR ePrint 2026/105](https://eprint.iacr.org/2026/105.pdf) (search snippet)
- A June 2026 benchmark on NVIDIA Blackwell B200 with Intel TDX reports ~1–3% throughput overhead when configured correctly, vs 30–40% for stock stacks. The authors are from a confidential-AI vendor. — [arXiv 2608.26575](https://arxiv.org/pdf/2608.26575)
- Hosted confidential inference examples serve open-weight models (e.g., NEAR AI Cloud on Intel TDX + NVIDIA CC with hardware-signed attestation). Frontier closed models reached through a TEE gateway still expose the request to the model maker. — [NEAR AI](https://near.ai/); [SayGM, What is private AI inference](https://saygm.com/blog/what-is-private-inference) (vendor/blog)
- AWS Nitro Enclaves are CPU-only, which limits them to preprocessing and small-model inference (vendor guide). — [SecureTom CISO guide](https://securetom.com/blog/confidential-computing-ai-inference-enterprise-ciso-guide) (unverified)
- A 2026 result found a key-reuse vulnerability in a common optimization for partially shielded inference, a reminder that TEE-LLM shortcuts can regress security. — [arXiv 2605.03213 survey](https://arxiv.org/pdf/2605.03213) (search snippet)
- Healthcare AI spend was $3.7B in 2026 (up 2.5x) and legal $1.8B (up 2.8x). Menlo's 2026 page does not discuss privacy, on-prem or confidential computing as selection factors. — [Menlo 2026](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/)

### Inferences
- Where a buyer requires attested no-plaintext processing, model choice shifts by category:
  - Small open-weight models handle classification, routing, extraction and translation well inside TEEs with little quality loss, since those categories already run on small tiers.
  - Support with PII and RAG over confidential documents can use mid-size open models in TEEs with some quality cost.
  - Hard coding agents and deep analysis lose the most, because the best TEE-available models trail frontier by ~11 index points.
- TEE-based privacy is therefore least costly for the categories that already route to small/cheap models, and most costly for frontier-dependent categories.

### Gaps
- No primary first-party docs found confirming whether OpenAI, Anthropic or Google offer attested TEE inference for their frontier models to enterprises in late 2026. Azure confidential GPU offerings for OpenAI models were not confirmed.
- Widely repeated adoption numbers (an "IDC: 65% of regulated-industry AI deployments will use confidential computing by 2027" claim; finance 47%, healthcare 32%) appear only in vendor blogs and could not be verified.
- No survey measures model-class choice by category for regulated industries specifically.
