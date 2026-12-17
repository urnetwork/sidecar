# Task fitness of Qwen4 35B A3B and DeepSeek V4.1 Flash 1214 (December 2026)

All pages were read on 2026-12-16 unless noted. "AA" means Artificial Analysis. AA's effort variant is given for each model because scores change a lot with effort. AA's current eval suite (December 2026) is not the suite named in the brief. It uses Terminal-Bench 4.1, FrontierCode-AA 2.0, AutomationBench-AA, AA-Briefcase v1.1, GDP.pdf, HLE-Diamond, CritPt v2, AA-Omniscience v1.1, MLCR-AA, MMMU-Pro, Terminal-Bench-Science 0.1 and AA-PersonalityBench. AA publishes no SWE-bench Verified, LiveCodeBench, τ²-bench, BFCL, MMLU-Pro, IFBench, RULER or LongBench scores for either open model. For most comparison models AA also lists "other evaluations" (AA-LCR v1.1, ITBench-AA, τ³-Banking, SciCode, GPQA and others). For the two open models it lists none: Qwen4 came out on 2026-12-04 and DeepSeek 1214 on 2026-12-14.

## Benchmark scores by task area: Qwen4 35B A3B vs Claude Haiku 5.5, GPT-6 Luna, Gemini 3.8 Flash

### Takeaway
Qwen4 35B A3B (Xhigh, Intelligence Index 25) sits between GPT-6 Luna and Haiku 5.5 on agentic terminal and automation work. It beats Luna and Gemini 3.8 Flash on Terminal-Bench 4.1 and has the lowest hallucination rate of the four. It is clearly weakest on hard reasoning (HLE-Diamond, CritPt), knowledge recall (Omniscience accuracy), PDF and document work (GDP.pdf) and long-context retrieval (MLCR-AA 5.6% against 10.6 to 35.0%).

### Cited Findings

Scores from AA model pages, read 2026-12-16. Sources: [Qwen4 35B A3B](https://artificialanalysis.ai/models/qwen4-35b-a3b), [Claude Haiku 5.5](https://artificialanalysis.ai/models/claude-haiku-5-5), [GPT-6 Luna](https://artificialanalysis.ai/models/gpt-6-luna), [Gemini 3.8 Flash](https://artificialanalysis.ai/models/gemini-3-8-flash).

| Task area | Benchmark (AA) | Qwen4 35B A3B (Xhigh) | Haiku 5.5 (Max) | GPT-6 Luna (Max) | Gemini 3.8 Flash (High) |
|---|---|---|---|---|---|
| Overall | Intelligence Index | 25 | 37 | 28 | 31 |
| Agentic coding / terminal | Terminal-Bench 4.1 | 21.2% | 33.3% | 12.6% | 18.2% |
| Coding (hard generation) | FrontierCode-AA 2.0 | 16.1% | 34.9% | 25.2% | 18.7% |
| Workflow automation (agentic tool use) | AutomationBench-AA | 57.9% | 35.4% | 53.2% | 59.9% |
| Knowledge work (Elo) | AA-Briefcase v1.1 | 1488 | 1567 | 1335 | 1205 |
| Document / PDF tasks | GDP.pdf | 15.6% | 20.8% | 22.8% | 21.0% |
| Reasoning (hard) | HLE-Diamond | 11.1% | 29.6% | 22.2% | 33.1% |
| Reasoning (physics research) | CritPt v2 (Hard Subset) | 13.5% | 43.5% | 42.5% | 46.5% |
| Knowledge recall | AA-Omniscience v1.1 accuracy | 18.93% | 34.67% | 39.63% | 50.53% |
| Hallucination avoidance | AA-Omniscience v1.1 non-hallucination rate | 79.56% | 65.77% | 20.65% | 44.88% |
| Long-context retrieval | MLCR-AA | 5.6% | 35.0% | 26.1% | 10.6% |
| Long-context retrieval | AA-LCR v1.1 | not listed | 82.7% | 83.3% | 81.3% |
| Vision | MMMU-Pro | 76% | not listed | 80% | 86% |
| Science terminal tasks | Terminal-Bench-Science 0.1 | 5.2% | 20.0% | 8.6% | 10.0% |

- Qwen4 Intelligence Index by effort: Xhigh 25, High 23 (the default effort), Low 23, Non-reasoning 14. — [AA Qwen4 35B A3B](https://artificialanalysis.ai/models/qwen4-35b-a3b)
- AA shows Qwen4 at "#1 of 21" on intelligence, #14/14 on performance, #8/14 on cost and #19/20 on verbosity. The page does not name the comparison class; it is likely open-weights models of 4B to 40B, whose Intelligence Index median is 14. — [AA Qwen4 35B A3B](https://artificialanalysis.ai/models/qwen4-35b-a3b)
- Qwen4 AA-PersonalityBench (Xhigh): Conviction 93, Expressiveness 95, Imagination 95, Informativeness 77, Organization 8, Slop 36 (lower is better), Transparency 94, Warmth 81. Haiku 5.5: Organization 52, Slop 23. Luna: Slop 17. Gemini 3.8 Flash: Slop 83. — [AA Qwen4](https://artificialanalysis.ai/models/qwen4-35b-a3b); [AA Haiku 5.5](https://artificialanalysis.ai/models/claude-haiku-5-5); [AA Luna](https://artificialanalysis.ai/models/gpt-6-luna); [AA Gemini 3.8 Flash](https://artificialanalysis.ai/models/gemini-3-8-flash)
- Further Qwen4 AA scores: AA-Briefcase v1.1 1488, FrontierPhysics 2.0%. — [AA Qwen4](https://artificialanalysis.ai/models/qwen4-35b-a3b)
- Comparison models' "other evaluations" with no Qwen4 counterpart (for reference):
  - Haiku 5.5: Humanity's Last Exam 44.4%, SciCode 55.0%, AA-AnalystAgent 53.8%, HealthBench 58.5%, GDPval-AA v2.1 1629. — [AA Haiku 5.5](https://artificialanalysis.ai/models/claude-haiku-5-5)
  - GPT-6 Luna: Humanity's Last Exam 38.5%, SciCode 54.6%, AA-AnalystAgent 43.8%. — [AA Luna](https://artificialanalysis.ai/models/gpt-6-luna)
  - Gemini 3.8 Flash: GPQA Diamond 95.3%, Humanity's Last Exam 47.8%, ITBench-AA 52.5%, τ³-Banking 44.9%, AA-AnalystAgent 46.3%, SciCode 56.6%. — [AA Gemini 3.8 Flash](https://artificialanalysis.ai/models/gemini-3-8-flash)
- The "already known" figures match AA as of 2026-12-16: Qwen4 Terminal-Bench 4.1 21.2% / Index 25; Haiku 5.5 33.3% / 37; GPT-6 Luna 12.6% / 28 (Max variant). — [AA leaderboard](https://artificialanalysis.ai/leaderboards/models)
- AA marks Gemini 3.8 Flash as deprecated and suggests Gemini 4 Hydrogen instead (released 2026-09-02). It is missing from AA's main leaderboard table. — [AA Gemini 3.8 Flash](https://artificialanalysis.ai/models/gemini-3-8-flash); [AA leaderboard](https://artificialanalysis.ai/leaderboards/models)
- Self-reported and community scores for Qwen4, from the Hugging Face card's evaluation metadata (community-run): GPQA Diamond 86.9, DeepSWE (datacurve/deep-swe) 61.8, Terminal-Bench 4.1 21.2, Physical Engineering Last Exam 24.8 (Codex harness) and 27.7 (Harbor terminus-2). The card's main results table is an image and could not be read. — [HF Qwen/Qwen4-35B-A3B](https://huggingface.co/Qwen/Qwen4-35B-A3B)
- Model-card table as reproduced in a blog post (2026-12-05, updated 2026-12-07). The columns are Qwen4-35B-A3B, then Qwen3.8-Flash-Next, Qwen3.8-27B and Inkling 2 Mini:
  - DeepSWE v1.1: 61.8, 58.7, 42.2, 48.2
  - NL2Repo: 51.7, 48.1, 42.3, 41.8
  - APEX-Agents v1.1: 59.0, 61.0, 47.5, 50.9
  - AutomationBench-AA: 57.9, 55.9, 48.2, 41.8
  - AA-Briefcase: 1486 (AA's page shows 1488)
  - GPQA: 86.9, 91.7, 89.2, 86.9
  - Chartography: 27.8
  - VideoIndex: 52.9

  — [flaviocopes.com deep dive](https://flaviocopes.com/qwen4-35b-a3b.md)
- One author's own tagging test (200 posts): local Qwen4 76.0%, OpenRouter-hosted Qwen4 74.5%, GPT-6 Luna 77.5%, gemma4:26b 71.5%. This is a single-author test, not a standard benchmark. — [flaviocopes.com](https://flaviocopes.com/qwen4-35b-a3b.md)
- Lower-confidence aggregator figures (search snippets only, not opened): LiveBench reasoning 75.8, below the open-model median of 79.8 ([llmrun.dev](https://llmrun.dev/model/qwen-qwen4-35b-a3b/benchmarks)); HealthBench Professional 47.4% ([aireleasetracker](https://aireleasetracker.com/md/model/qwen/qwen4-35b-a3b)).

### Inferences
- In this tier Qwen4's profile is "careful but under-informed": it has the best non-hallucination rate (79.56%) but the lowest knowledge accuracy (18.93%). That suits grounded or RAG answering better than open-ended Q&A.
- Its long-context weakness (MLCR-AA 5.6%) is the sharpest gap against Haiku 5.5 (35.0%) and Luna (26.1%), despite the 1M-token window.
- On agentic automation (AutomationBench-AA 57.9%) it is on par with Gemini 3.8 Flash and Luna and well above Haiku 5.5 (35.4%). Haiku is well ahead on Terminal-Bench 4.1 and FrontierCode.

### Gaps
- AA publishes no LiveCodeBench, SWE-bench Verified, τ²-bench, BFCL, MMLU-Pro, IFBench, RULER, LongBench, AA-LCR, math (AIME) or multilingual scores for Qwen4. The card's benchmark table is an image, so it could not be read.
- Which eval in AA's new suite maps to which skill (for example what GDP.pdf or AA-Briefcase measures) is inferred from their names. AA's methodology pages were not fetched.
- LMArena standings were not checked.

## Benchmark scores by task area: DeepSeek V4.1 Flash 1214 vs GPT-6.1 Terra, Gemini 4 Hydrogen, Claude Opus 5.5, Claude Haiku 5.5

### Takeaway
DeepSeek V4.1 Flash 1214 (Max, Index 41) is near GPT-6.1 Terra and Gemini 4 Hydrogen on agentic terminal and automation work: Terminal-Bench 4.1 53.0% against 55.1 to 56.6%, and AutomationBench-AA 73.4%, above Terra and Opus 5.5. It is well ahead of Haiku 5.5 there. It trails all three frontier models on hard code generation, hard reasoning and knowledge. Its hallucination behavior is the worst in this tier: non-hallucination 35.82%, against 49.66 to 91.52%.

### Cited Findings

Scores from AA model pages, read 2026-12-16. Sources: [DeepSeek V4.1 Flash 1214](https://artificialanalysis.ai/models/deepseek-v4-1-flash), [GPT-6.1 Terra](https://artificialanalysis.ai/models/gpt-6-1-terra), [Gemini 4 Hydrogen](https://artificialanalysis.ai/models/gemini-4-hydrogen), [Claude Opus 5.5](https://artificialanalysis.ai/models/claude-opus-5-5), [Claude Haiku 5.5](https://artificialanalysis.ai/models/claude-haiku-5-5).

| Task area | Benchmark (AA) | DeepSeek V4.1 Flash 1214 (Max) | GPT-6.1 Terra (Max) | Gemini 4 Hydrogen (Xhigh) | Claude Opus 5.5 (Max) | Haiku 5.5 (Max) |
|---|---|---|---|---|---|---|
| Overall | Intelligence Index | 41 | 51 | 54 | 59 | 37 |
| Agentic coding / terminal | Terminal-Bench 4.1 | 53.0% | 56.6% | 55.1% | 59.1% | 33.3% |
| Coding (hard generation) | FrontierCode-AA 2.0 | 28.4% | 42.1% | 39.0% | 46.9% | 34.9% |
| Workflow automation | AutomationBench-AA | 73.4% | 60.2% | 76.1% | 69.5% | 35.4% |
| Knowledge work (Elo) | AA-Briefcase v1.1 | 1636 | 1396 | 1563 | 1790 | 1567 |
| Document / PDF tasks | GDP.pdf | 22.8% | 28.6% | 27.6% | 26.2% | 20.8% |
| Reasoning (hard) | HLE-Diamond | 33.1% | 47.3% | 58.8% | 67.9% | 29.6% |
| Reasoning (physics research) | CritPt v2 (Hard Subset) | 42.0% | 68.0% | 66.0% | 68.0% | 43.5% |
| Knowledge recall | AA-Omniscience v1.1 accuracy | 38.77% | 47.63% | 50.47% | 65.50% | 34.67% |
| Hallucination avoidance | AA-Omniscience v1.1 non-hallucination | 35.82% | 65.50% | 91.52% | 49.66% | 65.77% |
| Science terminal tasks | Terminal-Bench-Science 0.1 | 30.5% | 57.6% | 49.5% | 59.0% | 20.0% |
| Long-context retrieval | MLCR-AA | not listed | 30.6% | 21.1% | 27.8% | 35.0% |
| Long-context retrieval | AA-LCR v1.1 | not listed | 82.7% | not listed | 84.7% | 82.7% |
| Vision | MMMU-Pro | not listed | 85% | not listed | 88% | not listed |

- DeepSeek AA-PersonalityBench: Conviction 95, Expressiveness 43, Imagination 23, Informativeness 74, Organization 94, Slop 38, Transparency 81, Warmth 22. Opus 5.5: Expressiveness 87, Imagination 94, Warmth 83, Slop 31. — [AA DeepSeek](https://artificialanalysis.ai/models/deepseek-v4-1-flash); [AA Opus 5.5](https://artificialanalysis.ai/models/claude-opus-5-5)
- AA lists only one DeepSeek variant, "DeepSeek V4.1 Flash 1214 (Max)", although it says the default effort is high. There is no non-reasoning variant and no 1017 row. It shows the model at "#2 of 38" on intelligence; the comparison class is not named. — [AA DeepSeek](https://artificialanalysis.ai/models/deepseek-v4-1-flash)
- Other comparison-model scores with no DeepSeek counterpart on AA:
  - Opus 5.5: Humanity's Last Exam 61.4%, SciCode 66.9%, ITBench-AA 38.2%, AA-AnalystAgent 56.3%, AA-CalendarBench 84.6%. — [AA Opus 5.5](https://artificialanalysis.ai/models/claude-opus-5-5)
  - Terra: Humanity's Last Exam 46.2%, SciCode 55.1%, AA-CalendarBench 46.2%. — [AA Terra](https://artificialanalysis.ai/models/gpt-6-1-terra)
  - Hydrogen: AA-CalendarBench 76.9%, ATLAS-Finance-AA 16.7%. — [AA Hydrogen](https://artificialanalysis.ai/models/gemini-4-hydrogen)
- DeepSeek's self-reported table on the Hugging Face card. Coding-agent scores use the Claude Code harness; OSWorld scores marked * use the official offline subset of 82 tasks. Columns are 1214 / 1017 / MiniMax M4 / Kimi K3.1 Pro / GPT 6.2 Sol / Claude Opus 5.5:
  - Terminal-Bench 4.1: 61.1 / 39.2 / 56.6 / 68.2 / 61.5 / 66.4
  - Terminal-Bench Science 0.1: 46.5 / 11.3 / 42.9 / 38.1 / 67.1 / 63.3
  - SWE-sweep: 13.1 / 4.9 / 3.9 / 2.9 / 11.6 / 10.1
  - OSWorld V2.1: 83.3* / 74.9* / 80.0 / 79.6 / 75.5* / 87.2*
  - THU-ResearchMath (private, 65 problems): 65.7 / 42.7 / 44.3 / 53.9 / 86.2 / 81.3

  — [HF deepseek-ai/DeepSeek-V4.1-Flash-1214](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1214). The same table appears in [OfficeChai, 2026-12-15](https://officechai.com/ai/deepseek-releases-deepseek-v4-1-flash-1214-beats-gpt-6-2-sol-on-some-benchmarks/), but with 38.9 for 1017 on Terminal-Bench 4.1 (the HF card says 39.2).
- Self-reported vs independent conflict: DeepSeek reports Terminal-Bench 4.1 = 61.1 for 1214 using the Claude Code harness. AA measures 53.0%. Opus 5.5 is 66.4 in DeepSeek's table but 59.1% on AA. — [HF card](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1214); [AA DeepSeek](https://artificialanalysis.ai/models/deepseek-v4-1-flash); [AA Opus 5.5](https://artificialanalysis.ai/models/claude-opus-5-5)
- DeepSeek's release post also names DeepSWE v1.1, Internal-RSI-Infra-Bench and Internal-Ascend-Kernel-Bench, but their scores are only in images. — [DeepSeek news 2026-12-14](https://api-docs.deepseek.com/news/news261214/)

### Inferences
- For product labels, prefer AA's independent 53.0% on Terminal-Bench 4.1 over the self-reported 61.1. Harness choice (Claude Code vs AA's harness) moves scores by about 7 to 8 points for both DeepSeek and Opus.
- DeepSeek is "Terra-class" on agentic execution (Terminal-Bench, AutomationBench, Briefcase). It is "Haiku-class" on reasoning and knowledge (HLE-Diamond 33.1 vs Haiku 29.6; CritPt 42.0 vs 43.5).
- Its low non-hallucination rate (35.82%) means it answers confidently when it doesn't know. That matters for customer-facing and knowledge Q&A uses.

### Gaps
- AA has no long-context score (MLCR-AA, AA-LCR), no MMMU-Pro, and no "other evaluations" for 1214.
- The broad academic table (MMLU-Pro, GPQA, LiveCodeBench, SWE-bench, τ², BFCL, AIME, multilingual) for V4.1 Flash is only an image in DeepSeek's posts ([2026-09-10 post](https://api-docs.deepseek.com/news/news260910.md), [2026-12-14 post](https://api-docs.deepseek.com/news/news261214/)), so it could not be read.
- No instruction-following, structured-output, translation or multilingual scores were found for 1214.

## Official model cards: intended uses, context, languages, license, release date, known weaknesses

### Takeaway
Qwen4 35B A3B: Apache 2.0, released 2026-12-04, 1,048,576-token native context, text/image/video in and text out, built for long-horizon agentic and knowledge work and visual or creative coding. DeepSeek V4.1 Flash 1214: MIT, released 2026-12-14, 1M-token recommended context, aimed at long-horizon computer use and coding agents. Neither card lists supported languages, and both admit a gap to leading proprietary models.

### Cited Findings
- **Qwen4 35B A3B**
  - License: Apache 2.0. — [HF card](https://huggingface.co/Qwen/Qwen4-35B-A3B); [AA](https://artificialanalysis.ai/models/qwen4-35b-a3b)
  - Release date: December 4, 2026. — [AA FAQ](https://artificialanalysis.ai/models/qwen4-35b-a3b); [flaviocopes.com](https://flaviocopes.com/qwen4-35b-a3b.md)
  - The card has a 2026-12-07 update to the MTP module. — [HF card](https://huggingface.co/Qwen/Qwen4-35B-A3B)
  - Parameters: 35B total and 3B active (MoE, 256 experts, 8 routed + 1 shared), plus a 20B n-gram embedding and a 2B MTP module. The safetensors metadata lists 57B. — [HF card](https://huggingface.co/Qwen/Qwen4-35B-A3B)
  - Architecture: 40 layers, hybrid Gated DeltaNet + Qwen Sparse Attention. — [HF card](https://huggingface.co/Qwen/Qwen4-35B-A3B)
  - Context: 1,048,576 tokens native. Recommended output limits are 262,144 tokens for reasoning and 131,072 for the final response. AA lists 984k. — [HF card](https://huggingface.co/Qwen/Qwen4-35B-A3B); [AA](https://artificialanalysis.ai/models/qwen4-35b-a3b)
  - Intended uses: long-horizon agentic work and knowledge work; coding for visual and creative deliverables ("frontend development, 3D modeling, and game development"); local self-hosting and API use via Qwen Cloud, vLLM, SGLang and TokenSpeed. — [HF card](https://huggingface.co/Qwen/Qwen4-35B-A3B)
  - Modes: thinking is on by default (`reasoning_effort="high"`), with levels xhigh, high, low and off. The model may answer some tasks directly even when thinking is on. — [HF card](https://huggingface.co/Qwen/Qwen4-35B-A3B)
  - Weaknesses stated on the card:
    - Raising presence_penalty to stop endless repetition "may occasionally result in language mixing and a slight decrease in model performance".
    - Lower reasoning effort "does not always reduce overall task completion time" in multi-turn agentic tasks.

    — [HF card](https://huggingface.co/Qwen/Qwen4-35B-A3B)
  - Naming inconsistency: the card's citation block says "Qwen3.8-Next". — [HF card](https://huggingface.co/Qwen/Qwen4-35B-A3B)
  - Languages: not stated on the card or in the blog post read. — [HF card](https://huggingface.co/Qwen/Qwen4-35B-A3B); [flaviocopes.com](https://flaviocopes.com/qwen4-35b-a3b.md)
- **DeepSeek V4.1 Flash 1214**
  - Release: 2026-12-14, replacing DeepSeek-V4.1-Flash-1017 behind the same API model name with unchanged API calls. — [DeepSeek news 2026-12-14](https://api-docs.deepseek.com/news/news261214/); [AA FAQ](https://artificialanalysis.ai/models/deepseek-v4-1-flash)
  - License: MIT, covering the repository and the weights. — [HF card](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1214); [AA](https://artificialanalysis.ai/models/deepseek-v4-1-flash)
  - Context: 1M tokens recommended, with max_tokens of at least 256K. — [HF card](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1214); [AA](https://artificialanalysis.ai/models/deepseek-v4-1-flash)
  - Parameters, which sources disagree on:
    - The HF card shows 763B total. — [HF card](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1214)
    - AA shows 552B total and 16B active. — [AA](https://artificialanalysis.ai/models/deepseek-v4-1-flash)
    - The September V4.1 Flash post says 552B MoE, with 8B active for input and 16B for output. — [DeepSeek news 2026-09-10](https://api-docs.deepseek.com/news/news260910.md)
  - Modalities: text and image in, text out. Reasoning model. — [AA](https://artificialanalysis.ai/models/deepseek-v4-1-flash)
  - Intended uses:
    - Long-horizon computer use: the model inspects screens and operates apps in the background, given an agent framework and permissions.
    - "Vibe coding", such as recreating 3D scenes from video.
    - Kernel and framework development.

    Task time is cut through parallel tool calls. — [DeepSeek news 2026-12-14](https://api-docs.deepseek.com/news/news261214/)
  - Weaknesses: "a gap remains with leading proprietary models" ([DeepSeek news](https://api-docs.deepseek.com/news/news261214/)); "still trails leading proprietary models" ([HF card](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1214)). In its own table it trails GPT 6.2 Sol and Opus 5.5 on Terminal-Bench Science and THU-ResearchMath, and Opus on OSWorld. — [OfficeChai](https://officechai.com/ai/deepseek-releases-deepseek-v4-1-flash-1214-beats-gpt-6-2-sol-on-some-benchmarks/)
  - Languages: not stated. — [HF card](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1214)

### Inferences
- The 763B vs 552B conflict likely comes from the HF count including large embedding or n-gram tables, as Qwen's 57B count does against 35B. This is not confirmed; cite "552B total / 16B active (AA)" and note the conflict.

### Gaps
- No supported-language list was found for either model. A search for Qwen4 multilingual and translation coverage returned only older Qwen material (for example Qwen-MT covering 92 languages, [Qwen blog](https://qwenlm.github.io/blog/qwen-mt)), which does not apply to Qwen4.
- No arXiv technical report was read for either model.

## Original model vs quantized serving builds

### Takeaway
AA's numbers come from first-party APIs: Alibaba Cloud for Qwen4 and DeepSeek's own API (one of 9 providers) for 1214. AA does not state the precision. DeepSeek's official checkpoint is already mixed low-precision: FP4 routed experts and FP8 elsewhere. Qwen's official weights are BF16, and community 4-bit builds lose little on simple benchmarks. No source was found on Chutes' builds.

### Cited Findings
- Qwen4 on AA: one API provider (Alibaba Cloud). No quantization information is listed. — [AA Qwen4](https://artificialanalysis.ai/models/qwen4-35b-a3b)
- Qwen has no official FP8, FP4, GGUF or AWQ release. The Hub shows 1,728 derived quantized models. — [HF Qwen card](https://huggingface.co/Qwen/Qwen4-35B-A3B)
- Qwen4 build sizes and quality:
  - The BF16 checkpoint is 114 GB.
  - Ollama's default `qwen4` build is NVFP4: 35 GB on disk, about 24 GB in memory.
  - Unsloth `UD-IQ4_XS` averaged 95.2% across GSM8K, MATH-500, CRUXEval-O and MMLU-Pro, against 95.3% for BF16 (a combined average).
  - 1-bit and small 2-bit quants can loop unless presence_penalty is set to 1.5.

  — [flaviocopes.com](https://flaviocopes.com/qwen4-35b-a3b.md)
- DeepSeek 1214 HF tensor types: BF16, F32, F8_E4M3 and I8. FP4 is not named explicitly. — [HF DeepSeek card](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1214)
- V4.1 Flash official checkpoint (from search summaries; pages not opened):
  - Routed experts are in MXFP4 and the rest is MXFP8 block-quantized. The 1017 FP8 build is the recommended default. — [vLLM recipe](https://recipes.vllm.ai/deepseek-ai/DeepSeek-V4.1-Flash)
  - Fireworks describes native FP8 with FP4 expert weights. — [Fireworks](https://fireworks.ai/models/deepseek-ai/deepseek-v4p1-flash)
  - NVIDIA's NVFP4 build of 1017 shrinks the checkpoint from about 475 GiB to 400 GiB with "almost no quality loss". — [AlphaSignal](https://alphasignal.ai/news/huihui-ai-brings-deepseek-v4-1-flash-s-763b-parameters-to-local-machines)
- DeepSeek 1214 AA providers: Bitdeer AI, Crusoe, DeepInfra, DeepSeek, Fireworks, LithosAI, Makora and others (9 in total). No per-provider precision is shown. — [AA DeepSeek](https://artificialanalysis.ai/models/deepseek-v4-1-flash)
- Chutes: no source found that describes Chutes' builds of either model. — search, 2026-12-16

### Inferences
- An FP8 build of DeepSeek V4.1 Flash is probably the official native checkpoint, with FP4 experts and FP8 elsewhere, so it should behave like the benchmarked original. An "FP4" build (NVFP4 or MXFP4 everywhere) is a further quantization and should be labelled as one.
- For Qwen4, any FP8 or FP4 build is a third-party quantization of the BF16 original. The published 4-bit evidence covers only simple math, code and knowledge tasks, not long-horizon agentic or long-context work. Label quantized builds as "not the benchmarked original".

### Gaps
- No quantized-vs-original comparison was found for agentic benchmarks (Terminal-Bench, AutomationBench) for either model.
- It was not confirmed which precision DeepSeek's own API or Alibaba Cloud serve.

## Speed, latency and price (AA, first-party APIs, read 2026-12-16)

### Takeaway
DeepSeek 1214 is fast in output (230 tok/s) and the quickest to first answer in its tier at max effort (27 s). Qwen4 is slow per task (30.8 min at Xhigh, last of 14 on AA performance) because it emits about 205k output tokens per task. Both are far cheaper per token than their proprietary peers.

### Cited Findings

| Model (variant) | Output tok/s | Time to first answer token | Time per Intelligence Index task | Output tokens per task | Price in/out per 1M | Cost per Intelligence Index task |
|---|---|---|---|---|---|---|
| Qwen4 35B A3B (Xhigh) | 111 | 50.42 s | 30.8 min | 205k | $0.06 / $0.36 | $0.55 |
| Qwen4 35B A3B (High, default) | 112 | 44.17 s | 22.8 min | 153k | same | n/a |
| Qwen4 35B A3B (Non-reasoning) | 95 | 2.59 s | 13.3 min | 75.7k | same | n/a |
| DeepSeek V4.1 Flash 1214 (Max) | 230 | 27.39 s | 15.1 min | 208k | $0.30 / $1.20 | $0.86 |
| Claude Haiku 5.5 (Max) | 253 | 193.51 s | 14.9 min | 226k | $0.10 / $0.50* | $1.87 |
| GPT-6 Luna (Max) | 151 | 64.36 s | 8.3 min | 75.3k | $0.10 / $0.50 | $0.20 |
| Gemini 3.8 Flash (High) | 129 | 22.94 s | 12.8 min | 98.9k | $0.75 / $3.75 | $3.02 |
| GPT-6.1 Terra (Max) | 62 | 218.45 s | 16.1 min | 59.9k | $1.00 / $5.00 | $0.96 |
| Gemini 4 Hydrogen (Xhigh) | 199 | 41.33 s | 12.9 min | 154k | $1.50 / $7.50 | $3.16 |
| Claude Opus 5.5 (Max) | 113 | 394.07 s | 25.6 min | 173k | $4.00 / $20.00 | $10.04 |

Sources: [AA Qwen4](https://artificialanalysis.ai/models/qwen4-35b-a3b), [AA DeepSeek](https://artificialanalysis.ai/models/deepseek-v4-1-flash), [AA Haiku 5.5](https://artificialanalysis.ai/models/claude-haiku-5-5), [AA Luna](https://artificialanalysis.ai/models/gpt-6-luna), [AA Gemini 3.8 Flash](https://artificialanalysis.ai/models/gemini-3-8-flash), [AA Terra](https://artificialanalysis.ai/models/gpt-6-1-terra), [AA Hydrogen](https://artificialanalysis.ai/models/gemini-4-hydrogen), [AA Opus 5.5](https://artificialanalysis.ai/models/claude-opus-5-5), [AA leaderboard](https://artificialanalysis.ai/leaderboards/models).

\*The Haiku 5.5 price as extracted from AA is identical to GPT-6 Luna's ($0.10 / $0.50, blended $0.077). Re-check it before publishing.

- Lower-effort latency for comparison models (time to first answer token):
  - Haiku 5.5: 8.10 s at Low, 23.00 s at High.
  - Luna: 2.08 s at Low, 1.73 s non-reasoning.
  - Terra: 3.06 s at Low, 2.02 s non-reasoning.

  — [AA Haiku 5.5](https://artificialanalysis.ai/models/claude-haiku-5-5); [AA Luna](https://artificialanalysis.ai/models/gpt-6-luna); [AA Terra](https://artificialanalysis.ai/models/gpt-6-1-terra)
- Local Qwen4 speed: 63 to 77 tok/s on an M4 Pro with 48 GB (Ollama MLX, NVFP4); 91 to 118 tok/s on an M5 Max (Unsloth). — [flaviocopes.com](https://flaviocopes.com/qwen4-35b-a3b.md)

### Inferences
- In interactive use (live chat, routing), Qwen4's useful mode is non-reasoning: 2.59 s to first token, but Intelligence Index 14. DeepSeek 1214 has no low-latency variant on AA; 27 s to first answer token at Max is too slow for live chat.

### Gaps
- No per-provider (Chutes, DeepInfra, Fireworks) speed for either model, and no low-effort DeepSeek latency.

## Task-category fitness (inference from the evidence above)

### Takeaway
Qwen4 35B A3B: good for classification and routing, CRM and ops workflow automation, grounded short-context support, and bulk tagging. Not good for long-context RAG, analytics or hard reasoning, or as a primary coding agent. DeepSeek V4.1 Flash 1214: good for coding agents, IT operations, workflow automation and data processing. Use it with caution for customer-facing answers (high hallucination) and creative marketing (flat personality). Translation can't be labelled for either model.

### Cited Findings
- All scores cited are in the tables above: [AA Qwen4](https://artificialanalysis.ai/models/qwen4-35b-a3b), [AA DeepSeek](https://artificialanalysis.ai/models/deepseek-v4-1-flash) and the comparison pages.

### Inferences

The "Good enough?" verdicts are judged against the proprietary peers named in the brief.

| Category | Qwen4 35B A3B (vs Haiku 5.5 / Luna / Gemini 3.8 Flash) | DeepSeek V4.1 Flash 1214 (vs Terra / Hydrogen / Opus 5.5 / Haiku 5.5) |
|---|---|---|
| Coding agents | **Partial.** Terminal-Bench 4.1 21.2% beats Luna (12.6%) and Gemini 3.8 Flash (18.2%) but trails Haiku (33.3%). FrontierCode-AA 2.0 16.1% is lowest in its tier. DeepSWE 61.8 is self-reported. Suits light edits and front-end or creative coding, which the card targets; 30.8 min per task makes it slow. | **Yes.** Terminal-Bench 4.1 53.0% (AA), close to Terra 56.6, Hydrogen 55.1 and Opus 59.1, and far above Haiku 33.3. Trails on FrontierCode-AA 2.0 (28.4% vs 34.9 to 46.9%). Self-reported SWE-sweep 13.1 is top of DeepSeek's table. |
| IT operations | **Partial/yes for scripted automation.** AutomationBench-AA 57.9% is on par with Gemini 3.8 Flash (59.9%), above Luna (53.2%) and Haiku (35.4%). | **Yes.** AutomationBench-AA 73.4% beats Terra (60.2) and Opus (69.5) and is near Hydrogen (76.1). Self-reported OSWorld V2.1 83.3 is for computer use. ITBench-AA is not published. |
| Customer support | **With grounding only.** Best non-hallucination rate in its tier (79.56%) and high warmth (81), but lowest knowledge accuracy (18.93%). Live chat needs non-reasoning mode (2.59 s to first token, Index 14). No τ-bench score. | **Caution.** Lowest non-hallucination rate in its tier (35.82%), warmth 22, 27 s to first answer token. Better for back-office ticket work than live, customer-facing answers. |
| Data processing and extraction | **Partial.** Good for bulk tagging: 76.0% vs Luna 77.5% in one author's test, at the lowest price. Weakest on GDP.pdf (15.6% vs 20.8 to 22.8%). | **Yes.** AA-Briefcase 1636 is above Terra, Hydrogen and Haiku. GDP.pdf 22.8% is above Haiku and below the frontier trio. |
| Content and marketing | **Drafts, with editing.** Expressiveness 95 and imagination 95, but organization 8 and slop 36. | **Weak fit for creative copy.** Expressiveness 43, imagination 23, warmth 22. Organization 94 suits structured docs. |
| RAG and search | **Short-context RAG only.** MLCR-AA 5.6%, against Haiku 35.0%, Luna 26.1% and Gemini 3.8 Flash 10.6%. Its low hallucination rate helps grounded answers. | **Unproven.** AA publishes no long-context score. Knowledge accuracy 38.77% is above Haiku's and below the frontier trio's. |
| Analytics | **No.** HLE-Diamond 11.1% and CritPt v2 13.5% are lowest in its tier. No AnalystAgent score. | **Mid-tier.** HLE-Diamond 33.1% and CritPt 42.0% are on par with Haiku and well below Terra, Hydrogen and Opus. Self-reported THU-ResearchMath 65.7 vs Opus 81.3. |
| Sales and CRM | **Partial/yes** for workflow steps, using AutomationBench-AA as a proxy. There is no direct benchmark. | **Yes** for workflow steps (AutomationBench-AA proxy). Watch hallucination in customer-facing text. |
| Translation | **No evidence.** No language list and no translation scores. | **No evidence.** |
| Classification and routing | **Yes.** Cheapest at $0.06 / $0.36 per 1M tokens, fast in non-reasoning mode, and close to Luna on one tagging test. | **Over-spec.** Capable, but $0.30 / $1.20 per 1M tokens and no low-latency variant on AA. Qwen4 or Luna fit better. |

- These labels rest mostly on AA's new suite. The mapping from benchmark to task (for example GDP.pdf to document extraction, AutomationBench-AA to CRM and ops workflows, AA-Briefcase to knowledge work) is inferred from benchmark names, not from AA's methodology pages.

### Gaps
- No direct evidence for:
  - translation or multilingual quality;
  - instruction following (IFBench);
  - structured output (JSON adherence);
  - τ-bench-style customer-service tool use;
  - analytics agents (AA-AnalystAgent);
  - long-context retrieval for DeepSeek 1214.
- LMArena standings, BFCL and the LiveCodeBench leaderboard were not checked within the tool budget.
- All AA scores are for first-party serving. Expect quantized builds (Chutes FP4/FP8 and others) to differ, especially on long-horizon agentic tasks; this was not measured.
