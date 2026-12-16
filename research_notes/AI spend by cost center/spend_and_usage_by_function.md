# AI model usage and spend by business function and task category (as of December 2026)

Conventions used in these notes:
- **[MEASURED]** = usage or spend telemetry (tokens, requests, card/bill-pay transactions, classified transcripts).
- **[SURVEY]** = self-reported opinion or survey-based estimate (including survey + bottom-up market models).
- **[OLDER]** = figure published or measured before 2026.
- Every figure carries its publication date and, where known, the data window.
- Model and vendor names (e.g., "Claude Opus 5.5", "DeepSeek V4.1 Flash 1017", "SpaceXAI") are reported exactly as the sources name them.

---

## Ranking: the 10 largest AI cost centers, with share of tokens and spend

### Takeaway
Programming and coding agents are the largest AI cost center by a wide margin in both tokens (about half of developer-API tokens) and dollars (44% of enterprise AI application spend, 72% of team-attributed spend on Ramp). Second, well behind, are general-purpose enterprise chat assistants (writing, research, summarizing). Then come customer support, then high-volume data processing and classification (large in tokens, small in dollars). Every function after the top four is small: each is roughly 1 to 4% of enterprise application spend.

### Cited Findings
- [SURVEY + bottom-up model] Menlo Ventures' 2026 report (published 3 Nov 2026; run-rate as of Sept 2026) sizes enterprise AI application spend at $77.3B. Its categories: coding $34.0B (up 7.7x), enterprise chatbots $25.0B (3.0x), customer success $2.7B (4.3x), IT $1.6B (2.3x), sales $1.4B (3.6x), marketing $1.2B (1.8x), HR $0.9B (2.5x). Verticals: healthcare $3.7B (2.5x), legal $1.8B (2.8x). Coding and chatbots together make up 76% of app spend — [Menlo Ventures, "2026: The State of Enterprise AI"](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/); [PDF](https://menlovc.com/wp-content/uploads/2026/11/menlo_ventures_enterprise_ai_report-2026-110326.pdf)
- [SURVEY + model] Menlo 2026: horizontal apps other than coding and chatbots total $8.8B (3.0x); vertical apps $10.1B (2.9x, from $3.5B). Menlo gives no dollar figure for finance or data science, saying only that incumbents hold 88% of data-science spend — [Menlo Ventures 2026](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/)
- [MEASURED] Ramp AI Index (published 11 Nov 2026, October 2026 data) gives the first department split of "classified" AI spend. Engineering is 72% of all classified spend, down from early-summer highs. Customer success and support operations are 13.3%, up from 0.8% in June 2026; Ramp ties the rise to customer-service chatbot deployments. Everything else, leadership included, is 14.7%. Ramp names no other departments and does not define "classified spend" further — [Ramp AI Index, Nov 2026](https://ramp.com/data/ai-index-nov-2026); remainder figure from [AI Bacon summary](https://aibacon.net/posts/ramp-ai-index-nov-2026-first-department-data-support-0-8-to-13-3-percent-of-classified-spend-engineering-72-percent-oct-growth-1-65-percent-token-price-21-percent-lower-nov-11.html)
- [MEASURED] OpenRouter State of AI 2026 (published Dec 2026; data Dec 2025 to 30 Nov 2026; 3.13 quadrillion tokens, 209B requests; 39-task taxonomy):
  - Software implementation is the largest task, at 18% of classified tokens and $0.15/M on average.
  - Classification and tagging is second, at 16% of classified tokens and $0.10/M.
  - Debugging averages $0.12/M.
  - Media (image, video, speech) is barely 1% of tokens but 12% of classified spend.
  - Most high-volume text work costs $0.07 to $0.28/M.

  [OpenRouter, State of AI 2026](https://openrouter.ai/state-of-ai/2026)
- [MEASURED, secondary and unverified] A dev.to write-up of the same OpenRouter report gives these classifier figures for 1 Oct to 30 Nov 2026: the software group is 48% of classified tokens and 46.5% of spend; interactive roleplay is 3.4% of tokens and 4.9% of spend. I could not match these group roll-ups to OpenRouter's page text; the page gives no platform-wide group shares in text, only in its chart data — [dev.to (alanwest)](https://dev.to/alanwest/openrouter-state-of-ai-2026-a-002-deepseek-model-took-29-of-tokens-2ol7)
- [MEASURED] Anthropic Economic Index, Jan 2026 report (data through Nov 2025, so the data is OLDER): computer and mathematical tasks are about a third of Claude.ai conversations and nearly half of first-party API traffic. The API share rose from 44% (Aug 2025) to 46% (Nov 2025). The single most common API task, fixing software errors, is 6% of traffic — [Anthropic, Economic Index Jan 2026 "Economic primitives"](https://www.anthropic.com/research/anthropic-economic-index-january-2026-report)
- [SURVEY] a16z CIO survey (published 30 Jan 2026; 100 Global 2000 CIOs; fielded late 2025): OpenAI leads in general chat, knowledge management and customer support, and Anthropic leads in software development and data analysis. a16z is an OpenAI investor — [a16z](https://a16z.com/leaders-gainers-and-unexpected-winners-in-the-enterprise-ai-arms-race/); summary via [eWEEK](https://www.eweek.com/news/enterprise-ai-arms-race/)
- [SURVEY] McKinsey State of AI 2026 (survey 4 May to 8 June 2026; 1,719 participants): the shares of all respondents scaling agents in a function are IT 12%, knowledge management 11% and software engineering 10% — [McKinsey, "The state of AI in 2026: On the road to ROI"](https://www.mckinsey.com/capabilities/quantumblack/our-insights/the-state-of-ai)

### Inferences
Ranked list (my synthesis of the cited sources above and in later sections). "Spend share" is mainly Menlo's application-spend denominator ($77.3B) unless noted. Shares are my arithmetic on Menlo's dollar figures.

| Rank | Cost center | Token share (best evidence) | Spend share (best evidence) | Confidence in rank |
|---|---|---|---|---|
| 1 | **Programming / coding agents** (implementation, debugging, refactoring, review) | About 48% of OpenRouter classified tokens (unverified secondary). Software implementation alone is 18%. About 46% of Anthropic first-party API traffic (Nov 2025, older) | 44% of Menlo app spend ($34.0B); 72% of Ramp classified spend (engineering, Oct 2026); about 46.5% of OpenRouter spend (unverified) | **High**: every measured and survey source agrees |
| 2 | **General enterprise assistants / chat** (writing, editing, Q&A, summarizing, research inside ChatGPT, Claude, Gemini and Copilot seats) | Large share of human-driven traffic, but agentic tokens now dwarf it (see Agents). Consumer ChatGPT: writing, practical guidance and information seeking are about 80% of messages (2025, older) | 32% of Menlo app spend ($25.0B), of which $15.5B is enterprise Claude, ChatGPT and Gemini | **High** for spend; **low** for token share (no clean measure) |
| 3 | **Customer support / customer success** | No platform token share published | 13.3% of Ramp classified spend (Oct 2026, from 0.8% in June); 3.5% of Menlo app spend ($2.7B, the fastest-growing horizontal at 4.3x) | **Medium-high**: two independent sources rank it first among non-engineering functions. Magnitudes differ about 4x by denominator |
| 4 | **Data processing / extraction / classification** (tagging, document and back-office automation, form checking) | 16% of OpenRouter classified tokens (classification and tagging, the second-largest task). "Data work" is 38% of OpenAI's and 31% of Google's tokens on OpenRouter. Anthropic says front-desk and clerical automation is growing in API traffic | Low per token ($0.10/M). Mostly bought as raw API spend, which Menlo counts in its unallocated $99.5B infrastructure layer, not as an app category | **Medium**: #2 in tokens is well supported; dollar rank is inferred |
| 5 | **Search / RAG / knowledge management / research** | No direct token share. Embedded in chat and agent traffic | No standalone dollar figure. McKinsey: 11% scaling KM agents. Mayfield: 58% use KM | **Low-medium** |
| 6 | **IT operations and security** | OpenRouter names a "security assessment" task, led by open-weight models; no share given | 2.1% of Menlo app spend ($1.6B); McKinsey: highest agent-scaling function (12%) | **Medium** |
| 7 | **Legal review** | Anthropic: 29% of legal workers' Claude work conversations are legal tasks | 2.3% of Menlo app spend ($1.8B, vertical) | **Medium** |
| 8 | **Content, marketing and media generation** | Media is about 1% of OpenRouter tokens but 12% of its classified spend. Arts and media tasks average 10% of work conversations across occupations (Anthropic, Dec 2026) | 1.6% of Menlo app spend (marketing $1.2B, slowest growth at 1.8x) | **Medium-low**: marketing apps are small, but media generation is expensive per token |
| 9 | **Sales** | Anthropic: sales workers' conversations are 34% computing tasks vs 6% sales tasks | 1.8% of Menlo app spend ($1.4B, 3.6x) | **Medium-low** |
| 10 | **Analytics, finance and data science** | No token share. OpenRouter "math and logic" costs $1.01/M | No dollar figure. Menlo says incumbents hold 88% of data-science spend. a16z: Anthropic leads data analysis | **Low** |
| next | Translation; HR ($0.9B, 1.2% of Menlo app spend) | No 2026 translation figure found | — | **Low** |

Notes on the ranking:
- **Healthcare is a vertical outlier.** Healthcare ($3.7B, 4.8% of Menlo app spend; mostly clinical documentation, in my inference) is larger than any horizontal function except coding and chatbots. It is a vertical, not a business function, so it is left out of the ranked 10. If verticals count, it would sit at #3 by Menlo dollars.
- **The coding dollar share is likely understated.** Menlo's $34B covers coding applications only. Much of the $99.5B infrastructure and model-API layer also serves coding, because Anthropic holds 55% of enterprise LLM API spend and about half of its API traffic is computer and mathematical tasks. Coding's true share of all enterprise model dollars is therefore probably above 44%. This is an inference; no source publishes it.
- **Menlo's categories do not sum exactly.** Coding $34.0B + chatbots $25.0B + horizontal $8.8B + vertical $10.1B = $77.9B, against the stated $77.3B total. The gap is likely rounding or overlap.

### Gaps
- No source publishes a single token-and-dollar split across all ten functions. The ranking combines incompatible denominators: Menlo's app spend, Ramp's "classified spend", OpenRouter's classified tokens and Anthropic's conversations.
- I could not verify OpenRouter's group-level roll-ups (software, data work, roleplay, writing, translation, customer support) against its own text; they are only in its chart data.
- Ramp's department dataset is a "first reading", with no breakdown beyond engineering, support and "everything else".
- No 2026 figure for translation as a share of tokens or spend was found.

---

## Public usage data: what it shows about token share by task

### Takeaway
Measured platform data shows software work at about half of developer-API tokens in late 2026, up from about 11% in early 2025. Classification and data work is the second-largest token category. Roleplay, which once dominated open-model tokens, has collapsed to a few percent. Anthropic's API traffic is about half computer and mathematical work. Consumer ChatGPT is overwhelmingly non-coding (2025 data). Google and Microsoft publish only volume totals, with no task splits.

### Cited Findings
**OpenRouter (developer API marketplace)**
- [MEASURED] State of AI 2026 (Dec 2026; Dec 2025 to 30 Nov 2026; 3.13 quadrillion tokens; 209B requests). Programming requests come from a topic classifier, and traffic is grouped into 39 tasks:
  - Software implementation is 18% and classification and tagging 16% of classified tokens.
  - Media is about 1% of tokens and 12% of classified spend.
  - Average price per million tokens: image generation $3.15, video $6.32, speech synthesis $9.53, transcription $10.87, math and logic $1.01, embeddings $0.05.

  [OpenRouter State of AI 2026](https://openrouter.ai/state-of-ai/2026)
- [MEASURED] OpenRouter 2026, per-lab task mixes as shares of each lab's classified tokens (Fig. III.8): Moonshot AI is 72% software. Google is 17% software and 31% data work. OpenAI is 38% data work and 36% software. Claude Sonnet 4.5 led interactive-roleplay spend at 17% — [OpenRouter State of AI 2026](https://openrouter.ai/state-of-ai/2026)
- [MEASURED, secondary and unverified] For 1 Oct to 30 Nov 2026, the software group is 48% of classified tokens and 46.5% of spend, and interactive roleplay is 3.4% of tokens and 4.9% of spend — [dev.to](https://dev.to/alanwest/openrouter-state-of-ai-2026-a-002-deepseek-model-took-29-of-tokens-2ol7)
- [MEASURED, OLDER: published Dec 2025, arXiv Jan 2026; data to late 2025] The a16z × OpenRouter "100 trillion token" study found:
  - Programming rose from about 11% of token volume in early 2025 to over 50% in the study's final weeks.
  - Roleplay (about 52%) and programming dominated the open-source model workload mix.
  - Programming and technology together exceed 80% of Claude's usage on OpenRouter.

  [arXiv 2601.10088](https://arxiv.org/pdf/2601.10088); [OpenRouter PDF](https://openrouter.ai/assets/State-of-AI.pdf)
- [MEASURED] Open-weight models went from 31% of OpenRouter tokens (week of 1 Dec 2025) to 78% (week of 23 Nov 2026), yet closed-weight models still take nearly three-quarters of spend. Claude Opus 5.5 led all models in spend in November 2026, at 14% — [OpenRouter State of AI 2026](https://openrouter.ai/state-of-ai/2026)

**Anthropic Economic Index**
- [MEASURED, OLDER data] The Jan 2026 report covers data to Nov 2025:
  - Computer and mathematical tasks are about one-third of Claude.ai conversations and nearly half of first-party API traffic (44% in Aug 2025, 46% in Nov 2025).
  - The top ten tasks make up 32% of API traffic, up from 28%.
  - Fixing software errors, the top task, is 6%.

  [Anthropic, Jan 2026 report](https://www.anthropic.com/research/anthropic-economic-index-january-2026-report)
- [MEASURED] The March 2026 report finds that since Aug 2025 the computer and mathematical share rose 14% (relative) in the API and fell 18% in Claude.ai. It also says automation in API data "decreased sharply", without an exact figure in the text I saw — [Anthropic, March 2026 report](https://www.anthropic.com/research/economic-index-march-2026-report)
- [MEASURED, OLDER] The Sept 2025 report found 77% of business API uses showed automation patterns, against about 50% for Claude.ai users — [Anthropic, Sept 2025 report](https://www.anthropic.com/research/anthropic-economic-index-september-2025-report)
- [MEASURED + SURVEY-linked] The Dec 2026 "Undercurrents" report (published 15 Dec 2026) links about 17,650 employed survey respondents on personal plans to their Claude chat, Cowork and Claude Code use (7 Oct to 13 Nov 2026):
  - 49% of computing workers' work conversations are computing tasks; for legal workers the own-occupation share is about 29%, and for education workers 28%.
  - Sales workers' conversations are 34% computing tasks and only 6% sales tasks.
  - Averaged across occupations, the next largest after computing are office and administrative 12%, arts and media 10%, and education 8%.
  - Work is classified by what Claude does, so a sales bot counts as coding.
  - First-party API transcripts increasingly automate front-desk and clerical work such as scheduling, recording information and checking forms; no percentage is given.

  [Anthropic, Dec 2026 report](https://www.anthropic.com/research/economic-index-december-2026-report)
- [MEASURED] The Dec 2026 data release covers data through Oct 2026 and adds monthly first-party API datasets from April 2026. According to search-result text (not fully verified on the page), the top 1% of tasks fell from 32% to 26% of conversations between Oct 2024 and Oct 2026 — [Anthropic, Dec 2026 data release](https://www.anthropic.com/research/economic-index-data-release-december-2026)

**OpenAI**
- [MEASURED, OLDER: NBER working paper Sept 2025; consumer data mid-2024 to mid-2025] "How People Use ChatGPT":
  - Only 4.2% of consumer ChatGPT messages relate to computer programming.
  - Practical Guidance, Seeking Information and Writing are nearly 80% of conversations.
  - Non-work messages grew from 53% to over 70%.
  - Writing is 40% of work-related messages.

  [NBER w34255](https://www.nber.org/papers/w34255); [OpenAI paper PDF](https://cdn.openai.com/pdf/a253471f-8260-40c6-a2cc-aa93fe9f142e/economic-research-chatgpt-usage-paper.pdf); [OpenAI post](https://openai.com/index/how-people-are-using-chatgpt/)
- [MEASURED, OLDER: Dec 2025] "The State of Enterprise AI 2025":
  - Coding-related messages rose across all functions; outside engineering, IT and research they grew 36% on average over six months.
  - Coding and developer tools and customer support were top API use cases for technology companies.

  [OpenAI, State of Enterprise AI 2025](https://openai.com/business/guides-and-resources/the-state-of-enterprise-ai-2025-report/)
- [MEASURED] "Enterprise Signals" (published 6 May 2026, updated 12 Aug 2026):
  - Frontier firms (95th percentile) use 3.5x the "intelligence per worker" of typical firms, against 2x in April 2025.
  - Codex shows the largest gap: 16x messages per worker.
  - Qualitatively, writing and communication is the broadest use. IT and security lean on procedural guidance, software development and data science on coding, and finance on analysis and calculation.
  - No function-level percentages.

  [OpenAI, Enterprise Signals](https://openai.com/index/introducing-b2b-signals/)
- [MEASURED, secondary] Coverage of OpenAI data (Aug 2026) says legal teams' use of Codex grew 108-fold since February, against fivefold growth in engineering. I did not check this against OpenAI directly — [It Does What Now?](https://itdoeswhatnow.com/m/2026-08-12-openai-reports-a-widening-ai-usage-gap-among-corporate-customers/)

**Google / Microsoft / AWS (volume only, no task splits)**
- [MEASURED, disclosed] Google processed over 3.2 quadrillion tokens a month across its AI surfaces, about 7x year over year (I/O, 20 May 2026) — [Shacknews](https://www.shacknews.com/article/149205/google-3-2-quadrillion-monthly-ai-tokens?amphtml=1); [Digit](https://www.digit.in/features/general/google-io-2026-sundar-pichai-gave-numbers-to-explain-rapid-ai-adoption.html)
- [MEASURED, disclosed] Google's model APIs were processing about 22B tokens a minute, up from 16B a quarter earlier (Q2 2026 earnings) — [Google blog, Q2 2026 CEO remarks](https://blog.google/company-news/inside-google/message-ceo/alphabet-earnings-q2-2026/). A secondary source puts Q3 2026 (28 Oct 2026) at about 32B tokens a minute; unverified — [FourWeekMBA](https://fourweekmba.com/ai-googles-api-nears-46-trillion-tokens-a-day-up-over-4x/)
- [MEASURED, undated] Microsoft processed over 100T tokens through Foundry APIs in a quarter (5x year over year), including 50T in one month. The quarter is not stated in the source — [Tomasz Tunguz](https://www.tomtunguz.com/trillion-token-race/index.md)

### Inferences
- On developer APIs, coding is about half of tokens and about half of spend. Classification and data work rivals it in volume, but at roughly a tenth of the per-token price of frontier coding.
- Media generation is the reverse: tiny in tokens, but 12% of OpenRouter spend. Token share badly understates its dollar weight.
- Anthropic's consumer-to-API split (about a third vs about half computer and mathematical, with the gap widening through early 2026) shows coding concentrating in programmatic and agentic channels.

### Gaps
- OpenRouter's 2026 group-level shares for writing, translation, research, customer support and roleplay are not in the page text.
- Anthropic's late-2026 first-party API category shares (e.g., the computer and mathematical share in Oct 2026) were not found as a number.
- OpenAI published no 2026 function-level token shares.
- Google, Microsoft and AWS give no task breakdowns. AWS (Bedrock) gave no token or task disclosure that I found.

---

## Enterprise surveys and spend data: where AI budgets go by function

### Takeaway
Surveys and spend data agree that engineering and coding take the largest budget share, general-purpose chat seats are second, and customer support is the fastest-rising non-engineering function. Infrastructure (models, APIs, compute) is still the largest single layer of spend. No survey splits it by function.

### Cited Findings
- [SURVEY + model] Menlo 2026 (survey of nearly 400 US enterprise decision-makers responsible for more than $4B of AI spend; Morning Consult, 8 to 26 Sept 2026; bottom-up run-rate):
  - Deployment spend is $176.8B (up 5.4x from $33B in 2025): infrastructure $99.5B and applications $77.3B (from $19B).
  - Development spend is $102.5B, of which training compute is $87.2B and data and services $15.3B.
  - Frontier labs take $122.7B, 69% of deployment dollars (from 50%).
  - Labs' first-party apps total $40.0B. Enterprise Claude, ChatGPT and Gemini total $15.5B, 62% of chatbot and productivity spend.

  [Menlo 2026](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/)
- [SURVEY + model] Menlo 2026 enterprise LLM API spend share: Anthropic 55% (40% in 2025), OpenAI 31% (27%), Google 9% (21%), others just under 5%. Open-source models are 4% of spend and 19% of usage — [Menlo 2026](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/)
- [SURVEY, OLDER: Dec 2025] Menlo's 2025 report put enterprise generative AI spend at about $37B and coding at $4.0B of departmental spend. Its 2026 report restates 2025 coding at about $4.4B ($34.0B ÷ 7.7 ≈ $4.4B) — [SemanticOS summary of Menlo 2025](https://semanticos.io/blog/menlo-state-of-genai-enterprise-spend/); [FourWeekMBA](https://fourweekmba.com/ai-menlo-claude-code-and-codex-now-take-70-of-34b-ai-coding/)
- [MEASURED] Ramp AI Index, Nov 2026 (October data), on card and bill-pay spend:
  - Engineering is 72% of classified AI spend and customer support/success 13.3% (0.8% in June).
  - The average price per million tokens fell 21% month over month, and token volume outpaces token spend.
  - Total AI spend rose 1.65% from September to October.
  - Frontier models (Opus, Fable, Sol, Astra) took 69.5% of spend.
  - Spend per employee per month: the top 1% of firms spend a median $10.2K, the top 10% $801, and the median firm $16.32.

  [Ramp AI Index Nov 2026](https://ramp.com/data/ai-index-nov-2026)
- [MEASURED] Ramp AI Index (token spend data, which covers only Ramp's AI/Token Spend Management customers and is not representative of all Ramp AI spend):
  - In the week ending 11 Dec 2026, Anthropic had 58.1% of token spend and 60.6% of token volume, and OpenAI 36.5% and 36.4%.
  - 57.8% of US businesses on Ramp paid for AI in Nov 2026.
  - AI was 5.68% of non-payroll business spend in November.

  [Ramp AI Index](https://ramp.com/data/ai-index); [growthengineer.ai](https://growthengineer.ai/news/anthropic-takes-60-7-percent-of-business-ai-token-spend-on-ramp)
- [SURVEY] The a16z third annual CIO survey (30 Jan 2026; 100 Global 2000 companies; fielded late 2025, so the data is OLDER):
  - Average LLM spend rose from about $4.5M to $7M over two years, and is expected to reach $11.6M in 2026 (+65%).
  - OpenAI has about 56% wallet share.
  - 81% of CIOs use three or more model families.
  - Spend is shifting toward third-party applications across most use cases.

  [a16z](https://a16z.com/leaders-gainers-and-unexpected-winners-in-the-enterprise-ai-arms-race/); [eWEEK](https://www.eweek.com/news/enterprise-ai-arms-race/)
- [SURVEY] Mayfield CXO survey (Jan 2026): top current use cases are developer productivity (70%), knowledge management (58%) and sales and marketing (54%); 91% plan to raise agentic AI budgets — [Mayfield](https://www.mayfield.com/the-agentic-enterprise-in-2026/)
- [SURVEY] McKinsey State of AI 2026 (4 May to 8 June 2026; 1,719 participants):
  - About 9 in 10 use AI regularly in at least one function.
  - The share scaling agents in one or more functions rose from 27% to 40%.
  - Agent scaling by function: IT 12%, knowledge management 11%, software engineering 10%.
  - Revenue gains are reported most often in marketing and sales and in product development.
  - Some firms now build software with AI coding tools instead of buying it.

  [McKinsey State of AI 2026](https://www.mckinsey.com/capabilities/quantumblack/our-insights/the-state-of-ai)
- [FORECAST] Gartner forecasts:
  - 12 Nov 2026: total AI spending reaches $4T in 2027 (+47.5%), of which infrastructure is $2.4T (59%). Generative AI model spending reaches $51B in 2027 (+82%), with foundation models at 81% of model spend.
  - 16 Sept 2026: 2026 total about $2.67T, and generative AI model spend about $28.3B in 2026.
  - The releases revise totals often, and the Nov table does not fully match its headline.
  - Gartner gives no breakdown by function.

  [Gartner, 12 Nov 2026](https://www.gartner.com/en/newsroom/press-releases/2026-11-12-gartner-forecasts-artificial-intelligence-infrastructure-spending-to-represent-59-percent-of-total-global-artificial-intelligence-spending-in-2027); [Gartner, 16 Sept 2026](https://gartner.com/en/newsroom/press-releases/2026-09-16-gartner-forecasts-worldwide-ai-spending-to-grow-49-point-5-percent-in-2026)

### Inferences
- The two best function-level dollar sources point the same way but differ in magnitude. Ramp shows engineering 72% and support 13.3%. Menlo's app spend shows coding 44% and customer success 3.5%. Ramp's "classified spend" likely includes token and API spend that teams attribute to a budget, so support chatbots built on APIs land there. Menlo counts only spend on application vendors.
- The Gartner model-spend numbers ($28.3B in 2026) are far below Menlo's infrastructure layer ($99.5B). Their definitions differ, so neither should be used to size functions.

### Gaps
- I found no 2026 IDC or BCG function-level breakdown of AI spend, and did not search for them.
- I did not search Brex or Mercury spend data for 2026.
- Ramp has not published a department split beyond engineering, support and "everything else".
- Gartner forecasts no AI spend by business function.

---

## Programming: how dominant is coding, in tokens and in dollars?

### Takeaway
Coding is dominant: about half of developer-API tokens and spend, 44% of enterprise AI application dollars ($34.0B, up 7.7x in a year), and 72% of team-attributed spend on Ramp. The coding dollar pool is concentrated in two first-party agents (Claude Code and Codex, 70%). Coding tokens are shifting fast to cheap open-weight models.

### Cited Findings
- [SURVEY + model] Menlo 2026:
  - The coding market is $34.0B (7.7x).
  - Claude Code and Codex together take $24.0B (70%); all other coding companies take $10.1B, led by Cursor, Cognition and Factory.
  - AI-native companies hold 96% of coding spend.

  [Menlo 2026](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/); [FourWeekMBA](https://fourweekmba.com/ai-menlo-claude-code-and-codex-now-take-70-of-34b-ai-coding/)
- [MEASURED] Ramp, Oct 2026: engineering teams drive 72% of classified AI spend; Ramp names the coding-agent use case as the driver — [Ramp AI Index Nov 2026](https://ramp.com/data/ai-index-nov-2026)
- [MEASURED] OpenRouter 2026, coding:
  - DeepSeek's share of coding tokens rose from 3% to 36% over the year, peaking at 38% in the week of 9 Nov. Fourteen different models led coding tokens in at least one week.
  - Anthropic held 39% of coding spend in the week of 9 Nov; Claude led coding spend in 44 of 52 weeks, with Opus 4.5 at 74% in mid-January.
  - Moonshot AI (13%), Z.ai (12%) and DeepSeek (9%) together held 34% of coding spend, up from 4% in the week of 1 Dec 2025.
  - In software implementation (1 Oct to 30 Nov), DeepSeek V4.1 Flash 1017 took 33% of tokens; Claude Opus 5.5 took 3.5% of tokens but 27% of spend.

  [OpenRouter State of AI 2026](https://openrouter.ai/state-of-ai/2026)
- [MEASURED, OLDER] On OpenRouter, programming rose from about 11% of tokens in early 2025 to over 50% by late 2025 — [arXiv 2601.10088](https://arxiv.org/pdf/2601.10088)
- [MEASURED] Anthropic's first-party API is about 46% computer and mathematical (Nov 2025, older), and that share rose a further 14% (relative) by the March 2026 report — [Anthropic Jan 2026](https://www.anthropic.com/research/anthropic-economic-index-january-2026-report); [Anthropic Mar 2026](https://www.anthropic.com/research/economic-index-march-2026-report)
- [MEASURED] In Anthropic's Dec 2026 report, computing tasks outnumber own-occupation tasks for most occupations; sales workers, for example, show 34% computing vs 6% sales. A "sales bot" is classified as coding — [Anthropic Dec 2026](https://www.anthropic.com/research/economic-index-december-2026-report)
- [MEASURED, OLDER] In 2025, consumer ChatGPT was only 4.2% programming — [NBER w34255](https://www.nber.org/papers/w34255)

### Inferences
- Coding's dollar share is probably above its app-layer figure, because coding also drives a large part of raw API spend. Anthropic leads API spend at 55% (Menlo) and about 58% on Ramp, and its API traffic is about half coding.
- The token and dollar views of coding are pulling apart. Open-weight models (DeepSeek, Moonshot, Z.ai) are taking coding token volume. Frontier closed models (Claude Opus 5.5) keep a large share of coding dollars at much higher price per token. Coding's token share may keep rising while its dollar growth slows.
- Coding is also spreading outside engineering. OpenAI's 2025 data shows coding messages up 36% outside technical functions. A secondary report says legal teams' Codex use rose 108x. Anthropic classifies a sales bot as coding. Much of the "other function" demand therefore shows up as coding tokens.

### Gaps
- No source gives coding's share of total enterprise model and API dollars (app plus infrastructure).
- Cursor's specific share of coding spend is not disclosed in Menlo's 2026 report.

---

## Agents: how is spend shifting toward agentic workloads in 2026?

### Takeaway
2026 is the year agents overtook humans in token consumption. On OpenRouter, agentic keys went from about 20% to 79% of tokens (and 54% of spend) between Dec 2025 and Nov 2026. At OpenAI, agent-capable products went from 3% to 76% of enterprise output tokens in a year. Agent tokens are far cheaper per unit, because of 91% cache rates and cheap open models, so the spend shift lags the token shift.

### Cited Findings
- [MEASURED] OpenRouter 2026 agentic classifier (seven signals per API key, including tool-call rate, gaps between requests, turns per request and input tools):
  - Agentic keys went from about 20% of tokens and spend (Dec 2025) to 79% of tokens and 54% of spend (Nov 2026), while making only 21% of generations.
  - Agent tokens first exceeded human tokens in the week of 2 Feb 2026, and reached 8.3x human tokens in the week of 23 Nov.

  [OpenRouter State of AI 2026](https://openrouter.ai/state-of-ai/2026)
- [MEASURED] OpenRouter 2026, agent request profile:
  - Agentic requests averaged 86,200 tokens against about 3,500 for human requests in October (24x, up from 11x in December).
  - Agents used a tool in 80% of requests (humans 1%) and averaged 112 turns per conversation (humans 6).
  - Reasoning was 59% of agentic output tokens.
  - Agentic price fell from $1.00/M (early Jan 2026) to $0.12/M (week of 9 Nov); human traffic went from $0.82/M to $0.41/M.
  - The agentic cache rate rose from 55% to 91%; the human rate went from 20% to 27%.

  [OpenRouter State of AI 2026](https://openrouter.ai/state-of-ai/2026)
- [MEASURED, cited by survey report] Menlo 2026 cites agents generating 80% of OpenRouter tokens (130.9T per week, about 7x human), and agent traffic up 37x since February against 5x for human-driven use. It also reports that 74% of AI builders use agents and 32% use several together — [Menlo 2026](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/)
- [MEASURED, secondary report of an OpenAI Dec 2026 report] Agent-capable products were 76% of OpenAI enterprise output tokens in November 2026:
  - That is double the share six months earlier, and up from 3% a year earlier, all of which was Codex.
  - By industry, the share ranges from 62% in finance and insurance to 82% in manufacturing.
  - The frontier-to-typical gap in output tokens per user rose from 4.9x (May) to 8.1x (Nov).
  - Cited OpenAI source: openai.com/index/enterprise-ai-in-2027/ (not opened).

  [Tech Wire Asia, 16 Dec 2026](https://techwireasia.com/2026/12/openai-enterprise-ai-usage-gap/)
- [SURVEY] McKinsey 2026: the share of respondents scaling agents in at least one function rose from 27% to 40%. IT (12%), knowledge management (11%) and software engineering (10%) lead — [McKinsey](https://www.mckinsey.com/capabilities/quantumblack/our-insights/the-state-of-ai)
- [SURVEY] Mayfield (Jan 2026): 91% of CXOs plan to raise agentic AI budgets — [Mayfield](https://www.mayfield.com/the-agentic-enterprise-in-2026/)
- [MEASURED] Anthropic, Dec 2026: an increasing share of first-party API transcripts automate front-desk and clerical work (qualitative) — [Anthropic Dec 2026](https://www.anthropic.com/research/economic-index-december-2026-report). This contrasts with the March 2026 report's finding that API automation "decreased sharply" — [Anthropic Mar 2026](https://www.anthropic.com/research/economic-index-march-2026-report)

### Inferences
- The agent shift started in coding: OpenAI's agent share a year earlier was 100% Codex, and OpenRouter's agentic keys are coding-heavy. It is now spreading to support and back-office work, as Ramp's support jump from 0.8% to 13.3% and Anthropic's clerical automation suggest.
- Agents' token share (79%) far exceeds their spend share (54%) because of heavy caching and cheaper models. For budgeting, agentic token growth of roughly 37x has translated into far smaller dollar growth, consistent with Ramp's note that volume outpaces spend.

### Gaps
- I did not open the OpenAI Dec 2026 report directly; its figures come via Tech Wire Asia.
- No source splits agentic spend by business function.
- The Anthropic API automation share for late 2026 is not given as a number.

---

## Consumer vs enterprise vs developer API: what differs

### Takeaway
Consumer chat is mostly non-work writing, advice and information seeking, with little coding (2025 data). Enterprise seat spend is broad knowledge work, while enterprise model and API dollars are dominated by coding. The open developer-API market (OpenRouter) is coding and data-processing heavy, agent-driven and increasingly open-weight. Enterprises still pay mostly for closed frontier models.

### Cited Findings
- [MEASURED, OLDER] Consumer ChatGPT (mid-2024 to mid-2025): more than 70% non-work, 4.2% programming. Practical Guidance, Seeking Information and Writing are about 80% of conversations, and writing is 40% of work messages — [NBER w34255](https://www.nber.org/papers/w34255)
- [MEASURED] Claude.ai: about one-third computer and mathematical (Nov 2025, older), down 18% (relative) since Aug 2025 per the March 2026 report. The first-party API is about half computer and mathematical and rising — [Anthropic Jan 2026](https://www.anthropic.com/research/anthropic-economic-index-january-2026-report); [Anthropic Mar 2026](https://www.anthropic.com/research/economic-index-march-2026-report)
- [MEASURED] Anthropic, Dec 2026: the share of sessions whose main output was a video, animation or game in October 2026 was about 2.7% in Claude Code, 2.1% in Claude.ai and 1.7% in the first-party API — [Anthropic Dec 2026](https://www.anthropic.com/research/economic-index-december-2026-report)
- [SURVEY + model] Enterprise: open-source models are 4% of LLM API spend and 19% of usage (Menlo 2026) — [Menlo 2026](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/). Developer marketplace: open-weight models are 78% of OpenRouter tokens (week of 23 Nov 2026), and closed-weight models still take nearly three-quarters of spend — [OpenRouter 2026](https://openrouter.ai/state-of-ai/2026)
- [SURVEY + model] Enterprise seats and chatbots: $25.0B, with $15.5B going to enterprise Claude, ChatGPT and Gemini (Menlo 2026) — [Menlo 2026](https://menlovc.com/perspective/2026-the-state-of-enterprise-ai/)
- [MEASURED] Ramp spend data (businesses): engineering is 72% of classified spend, and Anthropic is about 58 to 61% of token spend in early Dec 2026 — [Ramp AI Index](https://ramp.com/data/ai-index); [Ramp Nov 2026](https://ramp.com/data/ai-index-nov-2026)
- [MEASURED, OLDER → 2026] OpenRouter's roleplay share fell from about 52% of open-source model tokens (2025 study) to an unverified 3.4% of classified tokens (Oct to Nov 2026) — [arXiv 2601.10088](https://arxiv.org/pdf/2601.10088); [dev.to](https://dev.to/alanwest/openrouter-state-of-ai-2026-a-002-deepseek-model-took-29-of-tokens-2ol7)
- [SURVEY] Vendor leadership by use case (a16z, Jan 2026): OpenAI leads general chat, knowledge management and customer support; Anthropic leads software development and data analysis — [eWEEK on a16z](https://www.eweek.com/news/enterprise-ai-arms-race/)

### Inferences
- The three channels split along a "who pays per token" line. Consumers pay flat subscriptions for advice and writing. Enterprises pay seats for knowledge work and metered tokens mostly for coding. Developers on open marketplaces chase the cheapest token for high-volume coding and data work.
- For cost-center analysis, measured enterprise metered spend (Ramp, Anthropic API, OpenRouter paid) points to coding first and support second. Seat spend (Menlo chatbots) is the main place where writing, research and knowledge work show up as dollars.

### Gaps
- No 2026 update of OpenAI's consumer "How People Use ChatGPT" study was found; the consumer task mix is from 2025.
- No Google Gemini app or Microsoft Copilot task-mix disclosures were found.
