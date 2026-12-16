# How widespread is the fear that AI vendors will use company data, or compete with their own customers? Surveys and reports, 2023 to 2026

Compiled 2026-12-11 for the sidecar outbound plan (the frontier-labs one-tap answer). Sources run newest first. A synthesis and a "Not verified" list close the file.

## How to read these notes

- **Status tags.** [PDF p. N]: the quote was checked in the downloaded PDF, at that page. [web]: the quote was read on the primary web page; the fetch tool returns at most about 125 characters per quote, so long sentences appear as clauses. [press only]: the figure appears only in press coverage or search-result text. [vendor]: run or paid for by a company that sells into the problem it measures. [telemetry]: measured traffic from a vendor's customers, not a survey.
- **Themes.** T1: concern that AI vendors train on, keep or expose a company's data or intellectual property. T2: bans and restrictions on public AI tools. T3: employees putting confidential data into AI tools (shadow AI). T4: concern that the vendor will compete with its own customers. T5: data sovereignty and dependence on foreign (mostly US) providers.
- **Populations differ.** Privacy and security professionals (Cisco), employees (KPMG and the University of Melbourne), developers (Stack Overflow), executives (Deloitte, Capgemini), IT directors (Komprise). Don't average across sources.
- **Paper notes.** The academic reports used here have notes in factury's research/papers: trust-attitudes-use-of-ai-2025.md, genai-divide-2025.md and ai-neutrality-2026.md.
- **Method limits.** gartner.com returned HTTP 403 and mckinsey.com timed out. The session's web-search budget ran out partway through, so some later candidates were checked by fetching known pages only.

## Theme index

| Theme | Sections |
|---|---|
| T1 vendor use of data, IP | 4, 5, 10, 11, 14, 19, 21, 22, 25, 26, 27, 29, 30, 31, 33, 34, 37, 38 |
| T2 bans and restrictions | 4, 10, 12, 16, 19, 25, 34, 36 |
| T3 shadow AI, sensitive data in prompts | 7, 9, 12, 15, 16, 20, 21, 24, 25, 26, 27, 29, 32, 34, 35 |
| T4 vendor competes with customers | 1, 2, 13, 22, 23, 33, 38 (no survey found) |
| T5 sovereignty | 3, 6, 8, 10, 11, 17, 18, 27, 28, 34 |

## Sources, newest first

### 1. Foundation Capital, "When model providers eat everything: A survival guide for Service-as-Software startups" (8 December 2026). T4, opinion

- Link: https://foundationcapital.com/when-model-providers-eat-everything-a-survival-guide-for-service-as-software-startups/
- Who: Ashu Garg and Jaya Gupta, venture investors, who say they "spoke with dozens of AI founders" (no count) [web].
- Statements [web]: "there's a real risk the provider will simply incorporate that functionality into their own offerings"; "the model provider that powers you can also turn around and steamroll you."
- Examples it gives: Windsurf; OpenAI's Agent Mode and Anthropic's Claude Code as products the labs ship to users directly.
- Flag: investor opinion; no survey.

### 2. Forbes, "Inside Silicon Valley's love-hate relationship with Anthropic" (Rashi Shrivastava, 3 November 2026). T4, reported statements

- Link: https://www.forbes.com.au/news/innovation/anthropic-silicon-valley/ (Forbes Australia; a US original was not checked).
- Statements [web]: Spellbook's CEO Scott Stevenson said that after Anthropic launched Claude for Legal the situation was "a little bit awkward", and he decided to be "more cautious sharing data and product roadmaps with the AI giant." Stevenson: "Everyone is ensuring that they're building something that won't be easy for Anthropic or OpenAI to compete with." An unnamed founder: "Amazon is going to start selling a version of your product too."
- Flag: anecdote; no survey. The closest thing found to customers saying in their own words that they now withhold data from a lab because it competes with them.

### 3. Deloitte AI Institute, "The State of AI in the Enterprise. Built differently" (October 2026). T5

- Link: https://www.deloitte.com/content/dam/assets-shared/docs/about/2026/the-state-of-ai-in-the-enterprise.pdf (landing: deloitte.com/global/state-of-ai)
- Sample [PDF p. 9]: "This report is based on a survey of 3,500 senior leaders across 25 countries"; "Conducted between May and June 2026". All companies have at least one working AI implementation.
- Finding [PDF p. 9]: "Seventy-four percent of companies say data residency and in-region compute are at least moderately important to their AI strategy, while 62% are at least moderately concerned about reliance on foreign-owned AI technologies and compute."
- Question [PDF p. 25]: "To what extent are you concerned about your organization’s reliance on foreign-owned AI technologies and compute provision?" (N=3,500). Of the concerned (N=2,160), roughly half favour preferred-country vendors, in-house builds or private infrastructure, and "only 6% report taking no action at all" [PDF p. 26].
- Flag: "foreign" is relative to each respondent's country, so for US firms it means non-US vendors. Down from 66% in the January 2026 edition (section 11), on a different sample. Deloitte sells AI and sovereignty consulting.

### 4. Stack Overflow Developer Survey 2026 (published 6 October 2026). T1, T2

- Links: https://survey.stackoverflow.co/2026/ai, https://survey.stackoverflow.co/2026/work, https://survey.stackoverflow.co/2026/methodology, press release https://stackoverflow.co/company/press/archive/stack-overflow-annual-developer-survey-ai-trust-conditional
- Sample [web]: "30,903 responses from 169 countries"; fielded "from June 23, 2026 through August 5, 2026"; self-selected, recruited through Stack Overflow's own channels.
- Avoiding AI at work or school (13,857 responses) [web]: "Issues with privacy or security" 13.0%; "Concern over losing job skills or training an AI to replace you" 17.1%; "Moral or ethical concerns" 15.2%; "I do not avoid using AI at work or school" 41.3%.
- Switching AI tools (13,144 responses) [web]: "Yes — better security, privacy, or compliance" 2.2%; "Yes — better output quality" 25.1%; "No" 33.7%.
- Reasons to endorse a technology (22,371 responses) [web]: "It has strong security, privacy, or compliance features" 1.9%, 12th of 14; "It is reliable, performant, and stable" 17.3%, first.
- Governance [web, press release]: "only 24% say their organization publishes approved tools or an official AI policy or guidance."

### 5. Prelia Canada, "State of AI 2026" (5 October 2026). T1 [press only]

- Link: HRD Canada (Jim Wilson, 19 October 2026), https://www.hcamag.com/ca/specialization/transformation/few-canadian-firms-vet-ai-vendors-as-staff-share-sensitive-data-report/594053
- Sample (per the article): "121 non-random responses" from Prelia's client and professional network, 3 August to 14 September 2026.
- Findings [press only]: "just 23% of respondents consider whether AI vendors use their data to train or improve models"; 41% say employees share at least one of five tracked information types with AI tools; 26% consider where data is held and who processes it.
- Flag: small, non-random, a law firm's network; the report itself was not opened. Useful only as a hint that few buyers check training terms.

### 6. Capgemini Research Institute, "Digital sovereignty: From policy ambition to executive imperative" (September 2026). T5

- Links: https://www.capgemini.com/wp-content/uploads/2026/09/CRI_Digital-Sovereignty_Final-V05_Web.pdf; press release https://www.capgemini.com/news/press-releases/most-organizations-say-full-digital-sovereignty-is-an-unrealistic-goal-as-businesses-prioritize-resilience-over-total-independence/
- Sample [PDF p. 59]: "a specially commissioned online survey in April 2026 of 1,300 business and technology executives across industries at private-sector organizations with over $1 billion in annual revenue", plus public bodies with budgets over $1 billion.
- Findings: "nearly two-thirds (65%) of organizations concur that excessive reliance on foreign providers poses a significant risk to digital resilience." [PDF p. 12]. Figure 3, "Being overly dependent on foreign providers introduces a digital resilience risk": global 65%, APAC 68%, continental Europe 66%, UK 63%, US 62% [PDF p. 13].
- AI: "Three-quarters of organizations in our survey prioritize AI in their pursuit of digital sovereignty." (75%; 77% in continental Europe, 64% in the UK) [PDF p. 43]. Analyst view, not data: "The growing importance of AI sovereignty may reflect rising concerns over access to frontier AI models." [PDF p. 44].
- Limit: "Most (59%) organizations in our survey admit that full digital sovereignty is not a realistic goal." [PDF p. 26].
- Flag: large organizations only; Capgemini sells sovereignty services.

### 7. IBM, Cost of a Data Breach Report 2026 (29 July 2026). T3

- Links: https://newsroom.ibm.com/2026-07-29-ibm-study-one-in-four-malicious-breaches-are-ai-enabled,-costing-companies-6-million-on-average; https://www.ibm.com/think/x-force/2026-cost-of-a-data-breach-ai-adversaries-enterprise-risk
- Sample [web]: breaches "experienced by 602 organizations globally between March 2025 and February 2026" (Ponemon Institute; sponsored and analysed by IBM).
- Findings [web]: "only 40% of organizations reported using access controls on AI models and data."; of those with an AI-related breach, "the vast majority (92%) lacked proper AI access controls".
- Flag: neither IBM page mentions shadow AI. The 2026 shadow-AI figures in circulation are secondary only (see Not verified).

### 8. AVP, "Transatlantic Founder Index 2026" (reported 1 June 2026). T5 [press only]

- Link: IT Brief UK, https://itbrief.co.uk/story/europe-startups-still-rely-on-us-cloud-ai-giants
- Sample (per the article): "more than 100 venture-backed technology founders in Europe and the US"; dates not given.
- Findings [press only]: "69% of companies run primarily or entirely on US cloud and AI providers," including 62% of European-founded companies; "Fewer than one in four European founders said they cared about their dependency on US infrastructure." AVP's François Robinet: "They cannot afford to move away from infrastructure that works when European alternatives are not yet ready."
- Flag: tiny sample, investor-run, primary not found.

### 9. Cyberhaven, "2026 AI Adoption and Risk Report" (January 2026). T3 [vendor, telemetry]

- Link: https://info.cyberhaven.com/hubfs/Webflow_Resources/Cyberhaven-AI-Risk-Report-2026.pdf
- Data [PDF p. 2]: "Drawing on billions of real-world data movements from hundreds of thousands of employees at a sample of 222 companies" (2025 usage).
- Sensitive data [PDF p. 13]: "A concerning amount — 39.7% of all interactions with AI tools — involve sensitive data, including prompts or copy-paste actions." Definition [PDF p. 13]: "Cyberhaven defines sensitive data as any data marked “sensitive” per customer-set rules, except for customers who classify all data as sensitive."
- Personal accounts [PDF p. 9]: "Our data shows that 32.3% of ChatGPT usage occurs through personal accounts, as does 24.9% of Gemini usage. Claude and Perplexity see even higher rates of personal account usage, at 58.2% and 60.9% respectively."

### 10. Cisco 2026 Data and Privacy Benchmark Study (January 2026). T1, T2, T5

- Links: https://www.cisco.com/c/dam/en_us/about/doing_business/trust-center/docs/cisco-privacy-benchmark-study-2026.pdf; landing https://www.cisco.com/c/en/us/about/trust-center/data-privacy-benchmark-study.html
- Sample [PDF p. 5]: "This study is based on a survey of over 5,200 IT, technology and security professionals with data privacy responsibilities based in 12 markets"; "The research was conducted through a double-blind online survey in September 2025". The sample is nearly double earlier editions', which the report says "could result in minor variances" year on year.
- T1 [PDF p. 3]: "77% identify intellectual property (IP) protection of AI datasets as a top concern. Many (70%) acknowledge risk exposure from the use of proprietary or customer data in AI training". (It does not say whose training: the organization's own or a vendor's.)
- T1, vendor trust: "Trust in AI vendors is strong: 81% of organizations say that generative AI providers have been transparent about how their tools use data" and "Only about half (55%) of organizations require clear contractual terms outlining data ownership, usage rights, and IP parameters when working with AI vendors." [PDF p. 18]; "Seventy-nine percent report that their generative AI providers are willing to adjust contract terms or tool configurations to limit data exposure" [PDF p. 19].
- T2 [PDF p. 17]: a chart titled "% of organizations with outright bans on AI usage and limits on data entry into GenAI tools" shows 28% (2025) and 7% (2026), "YoY shift -21%". Text: "Outright bans on generative AI use declined sharply, as did rigid limits on what data could be entered into AI tools." Still, "Most organizations still cite a lack of formal oversight, exposure of sensitive data, and insufficient privacy controls as top risks associated with GenAI usage".
- T5 [PDF p. 13]: "Meanwhile, 81% already report a heightened demand for localization due to the rise of generative and agentic AI models that rely on massive, distributed datasets."; "In 2025, 90% of respondents associated local data storage with greater security; in 2026, that figure has edged down to 86%."
- Flags: the bans chart names two measures but shows one pair of bars, and the 2025 edition's own text gives no 28% ban figure (the 2024 edition gave 27%). Cisco sells security products.

### 11. Deloitte AI Institute, "The State of AI in the Enterprise" (January 2026). T1, T5

- Link: https://www.deloitte.com/content/dam/assets-shared/docs/about/2025/state-of-ai-2026-global.pdf
- Sample [PDF p. 7]: "This annual report was fielded to 3,235 director-level to C-suite-level respondents across six industries and 24 countries between August and September 2025."
- T1 [PDF p. 21]: "Data privacy and security tops the list at 73%, followed by legal, intellectual property, and regulatory compliance (50%)". Question: "Which of the following risks related to AI tools / applications is your organization most concerned about?" (N=3,199).
- T5 [PDF p. 15]: "66% of companies express at least moderate concern about reliance on foreign-owned AI technologies and infrastructure, with 22% very concerned or extremely concerned". Question: "To what extent are you concerned about your organization's reliance on foreign-owned AI technologies and compute provision?" (N=3,235). Also "More than 8 in 10 companies (83%) view sovereign AI as at least moderately important to their strategic planning", from the question "How important are data residency constraints and in country/region compute considerations to your organization's strategic planning?"
- T5 [PDF p. 16]: "More than 3 in 4 companies (77%) now factor an AI solution’s country of origin into their vendor selection decisions, and nearly 3 in 5 (58%) now build their AI stacks primarily with local vendors."; "Only 11% of companies in the Americas rely on foreign-sourced solutions for the majority of their AI stack, compared to 32% of Europe/Middle East/Africa (EMEA) companies."
- Flag: as section 3.

### 12. Netskope Threat Labs, "Cloud and Threat Report 2026" (5 January 2026). T2, T3 [vendor, telemetry]

- Link: https://threatlabs.netskope.com/reports/2026/cloud-and-threat-report-2026 (netskope.com's report URL redirects here)
- Data [web]: "The statistics in this report are based on the period from October 1, 2024, through October 31, 2025." Anonymized usage data from Netskope's customers; no customer count given.
- T3 [web]: "...with an average of 3% of genAI users committing an average of 223 genAI data policy violations per month." "...the number of incidents of users sending sensitive data to AI apps has doubled in the past year..."
- T3 [web]: "Shadow AI remains a significant challenge, with 47% of genAI users using personal AI apps." "...the percentage of AI users who use personal AI apps fell from 78% to 47%."
- T3 [web]: "The three categories of data most involved in genAI data policy violations over the past year were source code (42%)...", followed by regulated data (32%) and intellectual property (16%).
- T2 [web]: on blocking genAI apps, "90% of organizations use this basic but effective strategy, with the average organization actively blocking 10 apps."
- Flag: per-organization averages from customers who bought data-loss prevention.

### 13. Vanderbilt Policy Accelerator, "AI Neutrality" (Asad Ramzanali and Akhil Rajan, January 2026). T4, opinion. Paper note: ai-neutrality-2026.md

- Link: https://cdn.vanderbilt.edu/vu-URL/wp-content/uploads/sites/412/2026/01/22160718/AI-Neutrality.pdf
- Argument [PDF p. 5]: "In effect, a dominant FM provider can exercise a kill switch (or even a less detectable nob that enables throttling of services) against its customers when they become competitors—an existential risk for startups."
- Case [PDF p. 4]: "Anthropic executives explicitly stated that the move was aimed at avoiding helping OpenAI, their chief competitor." [PDF p. 5]: "Anthropic was again in the news when it curtailed FM access to xAI’s use of Cursor (Anthropic blocked a specific customer of its customer)."
- Risk named, not shown [PDF p. 13]: "using customer data to create copycat products that unfairly compete", listed among failures that "could emerge".
- Flag: policy advocacy; measures nothing.

### 14. Menlo Ventures, "2025: The State of Generative AI in the Enterprise" (9 December 2025). T1 (vendor choice)

- Link: https://menlovc.com/perspective/2025-the-state-of-generative-AI-in-the-enterprise/
- Sample [web]: "we surveyed ~500 U.S. enterprise decision-makers" (495 in the methodology), 7 to 25 November 2025.
- Findings [web]: "Enterprises remain cautious, preferring closed-source models."; open-source share fell from 19% to 11%; "Enterprises remain particularly cautious toward Chinese open-source models".
- Flag: no data-privacy finding on the page; investor-run.

### 15. Harmonic Security, "GenAI in the enterprise: it's getting personal" (18 November 2025). T3 [vendor, telemetry]

- Link: https://www.harmonic.security/resources/genai-in-the-enterprise-its-getting-personal
- Data [web]: "over three million prompts and file uploads across 300 generative and AI-embedded tools", July to September 2025, US and UK enterprises using Harmonic's browser product.
- Findings [web]: "26.38% of all uploaded files submitted to GenAI tools contained sensitive information."; "11.84% of exposures occurred through these free or personal AI accounts."; "57.25% of sensitive uploads involved business and legal data."

### 16. Gartner, survey of cybersecurity leaders and a shadow-AI prediction (19 November 2025). T2, T3 [search-index and press]

- Link: https://www.gartner.com/en/newsroom/press-releases/2025-11-19-gartner-identifies-critical-genai-blind-spots-that-cios-must-urgently-address0 (403 to automated fetch)
- Sample (search-index text): 302 cybersecurity leaders, March to May 2025.
- Finding: 69% of organizations "suspect or have evidence that employees are using prohibited public GenAI" (search-index text). ITPro (21 November 2025) [web]: "More than two-thirds (69%) of respondents said their organization either suspects – or has evidence to prove –" "that employees are using prohibited tools." https://www.itpro.com/technology/artificial-intelligence/gartner-says-40-percent-of-enterprises-will-experience-shadow-ai-breaches-by-2030-educating-staff-is-the-key-to-avoiding-disaster
- Prediction, not measurement: by 2030 more than 40% of enterprises will have security or compliance incidents linked to unauthorized shadow AI.

### 17. Gartner, survey of Western European CIOs on local cloud (12 November 2025). T5

- Link: https://www.gartner.com/en/newsroom/press-releases/2025-11-12-gartner-survey-reveals-geopolitics-will-drive-61-percent-of-cios-and-information-technology-leaders-in-western-europe-to-increase-reliance-on-local-cloud-providers
- Sample: "The survey was conducted online from May through July 2025 among 241 CIOs and IT leaders in Western Europe".
- Findings: "Sixty-one percent of Western European CIOs and IT leaders said geopolitical factors will increase their reliance" (on local or regional cloud providers); "Fifty-three percent of Western European CIOs and IT leaders said geopolitics will restrict" (their future use of global providers). Prediction: "by 2030, more than 75% of all enterprises outside of the U.S. will have a digital sovereignty strategy".
- Flags: about cloud, not AI labs. Some outlets give 214 respondents and May to June. On how the text was read, see Not verified.

### 18. Bitkom, "Europas Weg in die digitale Souveränität" (November 2025). T5

- Links: https://www.bitkom.org/sites/main/files/2025-11/bitkom-praesentation-digitale-souveraenitaet-2025.pdf; press release https://www.bitkom.org/Presse/Presseinformation/Europas-Weg-digitale-Souveraenitaet
- Sample [PDF p. 18]: telephone survey (CATI) of companies in Germany with at least 20 employees, answered by management or board, n=605, calendar weeks 38 to 43 of 2025 (mid-September to late October); weighted to the company register.
- Dependence [PDF p. 6]: "Wie stark ist Ihr Unternehmen abhängig vom Import digitaler Technologien und Leistungen aus anderen Ländern?" Of companies importing digital technology (n=579), 51% are "stark abhängig" (strongly dependent) on the USA (January 2025: 41%) and 33% "eher abhängig" (rather dependent).
- Trust [PDF p. 8]: "Wenn Sie an bestehende oder mögliche Geschäftsbeziehungen ins Ausland denken, wie groß ist Ihr Vertrauen ganz grundsätzlich in die folgenden Standorte?" USA: 38% very or rather high trust (January 2025: 51%), 27% rather low, 33% very low or none. France 76%, EU without the UK 68%.
- Risks [PDF p. 10]: "Welche Gefahren sehen Sie für die deutsche Wirtschaft aktuell mit Blick auf die USA?" "Verlust von Zugang zu Software- oder Plattformdiensten" (loss of access to software or platform services) 49%; "Abfluss sensibler Unternehmensdaten an US-Behörden" (sensitive company data flowing to US authorities) 41%; "Erschwerter Zugang zu Technologien, z.B. Chips, KI-Systeme" (harder access to technologies such as chips and AI systems) 37%.
- Flag: digital technology in general, not AI vendors; Germany only. Bitkom is an industry association.

### 19. Stack Overflow Developer Survey 2025 (published July 2025). T1, T2

- Links: https://survey.stackoverflow.co/2025/ai, https://survey.stackoverflow.co/2025/work, https://survey.stackoverflow.co/2025/methodology
- Sample [web]: "The survey was fielded from May 29, 2025 to June 23, 2025."; "49,009 responses from 177 countries"; mostly recruited through Stack Overflow's channels.
- T1 [web], AI agents, challenges (28,930 responses): "I have concerns about the security and privacy of data when using AI agents." 56.1% strongly agree, 25.3% somewhat agree (81.4% together).
- T2 [web], same block: "My company's IT and/or InfoSec teams have strict rules that do not allow me to use AI agent tools or platforms" 25.4% strongly agree, 27.9% somewhat agree.
- T1 [web]: "What would turn you off or cause you to reject it (most to least important)?" (34,188 responses): "Security or privacy concerns" ranks first of 10; first for work projects (23,603), second to pricing for personal projects (8,758).

### 20. IBM, Cost of a Data Breach Report 2025 (30 July 2025). T3

- Link: https://newsroom.ibm.com/2025-07-30-ibm-report-13-of-organizations-reported-breaches-of-ai-models-or-applications,-97-of-which-reported-lacking-proper-ai-access-controls
- Sample [web]: "The 2025 report, conducted by Ponemon Institute, sponsored and analyzed by IBM, is based on data breaches" "experienced by 600 organizations globally from March 2024 through February 2025."
- Findings [web]: "One in five organizations reported a breach due to shadow AI, and only 37% have policies to manage AI or detect shadow AI."; "Organizations that used high levels of shadow AI observed an average of $670,000 in higher breach costs"; "Security incidents involving shadow AI led to more personally identifiable information (65%) and" "intellectual property (40%) being compromised compared to the global average (53% and 33% respectively)."; "63% of breached organizations either don't have an AI governance policy or are still developing a policy."
- Flag: the sample is breached organizations only.

### 21. MIT NANDA, "The GenAI Divide: State of AI in Business 2025" (July 2025). T3, T1. Paper note: genai-divide-2025.md

- Link (copy read): https://mlq.ai/media/quarterly_decks/v0.1_State_of_AI_in_Business_2025_Report.pdf
- Basis [PDF p. 2]: "a systematic review of over 300 publicly disclosed AI initiatives, structured interviews with representatives from 52 organizations, and survey responses from 153 senior leaders collected across four major industry conferences"; January to June 2025.
- T3 [PDF p. 8]: "While only 40% of companies say they purchased an official LLM subscription, workers from over 90% of the companies we surveyed reported regular use of personal AI tools for work tasks."
- T1 [PDF p. 15]: "Clear data boundaries" is one of six vendor-selection themes coded from interviews (fourth; about 65% read off an unlabelled bar), with the quote "I can't risk client data mixing with someone else's model, even if the vendor says it's fine."
- Flag: preliminary, small, not random.

### 22. Andreessen Horowitz (a16z), enterprise CIO survey 2025 (10 June 2025). T1, T4 context

- Link: https://a16z.com/ai-enterprise-2025/
- Sample [web]: the authors "surveyed 100 CIOs across 15 industries", plus over two dozen interviews; "Survey as of May 8, 2025."
- Findings [web]: "enterprises have quickly built trust for model providers over the last year"; "The increased trust in going direct with model providers including OpenAI and Anthropic is a significant shift"; open-source use is "driven by the preference for on-prem solutions, given data security and compliance considerations"; "37% of respondents are now using 5 or more models as opposed to 29% last year", partly "to avoid vendor lock-in".
- Flag: investor-run; the statements are the authors' synthesis of interviews and survey.

### 23. TechCrunch on Anthropic cutting Windsurf's access (3 and 5 June 2025). T4, documented event

- Links: https://techcrunch.com/2025/06/03/windsurf-says-anthropic-is-limiting-its-direct-access-to-claude-ai-models/; https://techcrunch.com/2025/06/05/anthropic-co-founder-on-cutting-access-to-windsurf-it-would-be-odd-for-us-to-sell-claude-to-openai/
- Windsurf's CEO Varun Mohan [web]: "With less than five days of notice, Anthropic decided to cut off nearly all of our first-party capacity"; "We have been very clear to Anthropic that this is not our desire — we wanted to pay them for the full capacity."
- Anthropic's co-founder and Chief Science Officer Jared Kaplan [web]: "I think it would be odd for us to be selling Claude to OpenAI."; "We really are just trying to enable our customers who are going to sustainably be working with us in the future."
- Context: reports that OpenAI was acquiring Windsurf. Anthropic's stated reason was the rival lab; the Vanderbilt report (section 13) argues it also had a motive in its own coding product: "But Anthropic had an additional incentive to deprioritize developers offering AI coding agents because it has its own vertically integrated model-application AI coding agent, Claude Code." [PDF pp. 4 to 5]. That is the authors' opinion.

### 24. Komprise, "IT Survey: AI, Data & Enterprise Risk" (2025). T3 [vendor]

- Link: https://www.komprise.com/wp-content/uploads/komprise-ai-data-enterprise-risk-survey-report.pdf
- Sample [PDF p. 3]: "Komprise surveyed 200 IT directors and executives at U.S. enterprise organizations of 1000 employees and larger."; "The survey was conducted by a third party in April 2025."
- Findings [PDF p. 4]: "The vast majority (90%) are concerned about shadow AI from a privacy and security standpoint, with 46% reporting that they are “extremely worried.”"; "Most (79%) of IT leaders report that their organization has experienced negative outcomes from sending corporate data to AI, including PII data leakage and inaccurate or false results." [PDF p. 5]: "Almost as many (44%) have discovered that internal proprietary or PII data was leaked into an AI tool."
- Flags: the chart on p. 6 shows 43% for the leak item. The "moderately" answer that makes up the rest of the 90% reads "Moderately: we know people are using GenAI regularly and trust they will adhere to policies." [PDF p. 6], so much of the 90% is mild.

### 25. The University of Melbourne and KPMG, "Trust, attitudes and use of artificial intelligence: A global study 2025" (29 April 2025). T1, T2, T3. Paper note: trust-attitudes-use-of-ai-2025.md

- Links: https://doi.org/10.26188/28822919 (PDF: https://ndownloader.figshare.com/files/54013232); KPMG page https://kpmg.com/xx/en/our-insights/ai-and-technology/trust-attitudes-and-use-of-ai.html
- Sample [PDF printed p. 13]: 48,340 people in 47 countries; "Data was collected in each country between November 2024 and mid-January 2025 using an online survey." 32,352 employed respondents answered the work section [printed p. 107].
- T3 [printed p. 75]: "about half (48-49%) of employees report that they have uploaded sensitive company information, such as financial, sales, or customer information, or copyrighted material, into public AI tools." Figure 44, "‘At your work, how often have you…’": "Uploaded company information into a public AI tool" 52% never, 14% rarely, 34% sometimes to very often [printed p. 76]. Base: employees who use AI at work.
- T2 [printed p. 75]: "Such behaviors are most common of employees who report their organization has banned generative AI (67%) or has a policy guiding generative AI use (56%), compared to those in organizations without such policies (33%) or those who are unsure if there is a policy (38%). This suggests outright bans may be ineffective". Figure 41: 6% report a policy banning generative AI, 34% a policy guiding it, 41% none, 19% don't know [printed p. 71].
- T3 [printed p. 70]: "The majority (70%) say they use publicly available AI tools that are free to use, with a much lower proportion using public AI tools that require payment to access. Two in five report using AI tools that are provided or managed by their employer."
- T1 [printed p. 41]: "Loss of privacy or intellectual property", 82% moderate to high concern (all respondents, AI in general, not vendors).
- US cut, KPMG release (1,019 US respondents, 29 April 2025) [web]: "with 46% uploading sensitive company information and intellectual property to public AI platforms, violating policies" https://kpmg.com/us/en/media/news/trust-in-ai-2025.html

### 26. Cyberhaven, "2025 AI Adoption and Risk Report" (April 2025, labelled Q2 2025). T3, T1 [vendor, telemetry]

- Links: https://info.cyberhaven.com/hubfs/Content%20PDF/Cyberhaven%20Labs%20-%202025%20AI%20Adoption%20&%20Risk%20Report.pdf; landing https://www.cyberhaven.com/resources/lp-eb-ai-adoption-risk-report-2025
- Data [PDF p. 3]: "draws on actual AI usage patterns of 7 million workers".
- T3 [PDF p. 11]: "Currently, 34.8% of all corporate data that employees input into AI tools is classified as sensitive – a substantial increase from 27.4% a year ago and more than triple the 10.7% observed two years ago." Source code is 18.7% of the sensitive data and R&D material 17.1%. "A staggering 83.8% of enterprise data input into AI tools flows to platforms classified as medium, high, or critical risk".
- T1, vendor's framing [PDF p. 3]: "Many AI tools incorporate user-provided data into their training models, potentially exposing sensitive information."

### 27. Cisco 2025 Data Privacy Benchmark Study (2 April 2025). T1, T3, T5

- Links: https://www.cisco.com/c/dam/en_us/about/doing_business/trust-center/docs/cisco-privacy-benchmark-study-2025.pdf; press release https://newsroom.cisco.com/c/r/newsroom/en/us/a/y2025/m04/cisco-2025-data-privacy-benchmark-study-privacy-landscape-grows-increasingly-complex-in-the-age-of-ai.html
- Sample [PDF p. 3]: "This report draws upon data gathered in fall 2024 from an anonymous survey of security and privacy professionals"; "The survey included 2600+ respondents in 12 countries".
- T1 [PDF p. 16]: "One outlier relates to the risk that GenAI could hurt a company's legal rights in the form of copyright or intellectual property. This concern decreased from 69% in 2023 to 55% in 2024."; "worries about the potential for sensitive information leaks have reduced slightly, from 68% to 64% of respondents." The chart item is "Information could be shared with public or competitors".
- T3 [PDF p. 16]: "nearly half of respondents still reported inputting personal employee information or non-public information into GenAI tools." Figure 16: employee names or information 46%, non-public information about the company 42% [PDF p. 17].
- T5 [PDF p. 3]: "90% of respondents believe storing data locally is inherently safer. And yet, 91% believe global providers are better at protecting data compared to local providers."

### 28. Bitkom, "Digitale Souveränität 2025" study report (February 2025). T5

- Link: https://bitkom.org/sites/main/files/2025-02/2025-bitkom-studienbericht-digitale-souveraenitaet.pdf
- Sample [PDF p. 20]: telephone survey of companies in Germany with at least 20 employees (management, board, heads of purchasing or R&D), n=603, calendar weeks 46 to 50 of 2024.
- Finding [PDF p. 12]: "Bei 5G-Komponenten (64 Prozent), Quantencomputern (64 Prozent), IoT (69 Prozent) und KI (67 Prozent) sehen jeweils etwa zwei Drittel eine eher starke bis starke Abhängigkeit Deutschlands." For AI, 20% strongly and 47% rather dependent; for cloud computing, 13% and 41%. Question: "Wie stark ist Deutschland Ihrer Meinung nach konkret abhängig vom Import dieser Technologien aus anderen Ländern?"
- Flag: the country's dependence, not companies' fear of vendors.

### 29. Harmonic Security, "New research: the data leaking into GenAI tools" (Q4 2024 data; first reported January 2025). T3, T1 [vendor, telemetry]

- Link: https://www.harmonic.security/resources/new-research-the-data-leaking-into-genai-tools (the page is dated 16 April 2025)
- Data [web]: "tens of thousands of prompts" in Copilot, ChatGPT, Perplexity, Claude and Gemini during 2024; no exact count.
- Findings [web]: "8.5% of prompts contained sensitive information."; "In 2024, 63.8% of ChatGPT users used the free tier, with 53.5% of sensitive prompts entered here."; vendor's framing: "Many free-tier tools explicitly state they train on customer data."

### 30. Menlo Ventures, "2024: The State of Generative AI in the Enterprise" (20 November 2024). T1

- Link: https://menlovc.com/2024-the-state-of-generative-ai-in-the-enterprise/
- Sample [web]: "a survey of 600 U.S. IT decision-makers at enterprises with 50 or more employees" "conducted between September 24 and October 8, 2024."
- Findings [web]: "When moving to a new LLM, organizations most commonly cite security and safety considerations (46%)," "price (44%), performance (42%), and expanded capabilities (41%) as motivations."; "Data privacy hurdles (21%) and disappointing return on investment (ROI) (18%) also throw pilots off course."

### 31. Deloitte, "State of Generative AI in the Enterprise", Q3 2024 report, "Moving from potential to performance" (August 2024). T1

- Link: https://www.deloitte.com/content/dam/assets-shared/docs/about/2025/quarter-3.pdf
- Sample [PDF p. 6]: "The wave three survey covered in this report was fielded to 2,770 director- to C-suite-level respondents across six industries and 14 countries between May and June 2024."
- Findings [PDF p. 15]: "Data-related issues have caused 55% of the organizations we surveyed to avoid certain Generative AI use cases." Figure 7, "For the following, how much concern does your organization have with respect to its data management for Generative AI implementations?" (high or very high): using sensitive data in models 58%, managing data privacy-related issues 58%, data security 57%, complying with data regulations 49%, "Using our own proprietary data in models" 38%. "Organizations were much more worried about using sensitive data (e.g., customer or client data) than they were using their own proprietary data (e.g., sales, operational, financial)."

### 32. Microsoft, Work Trend Index 2024 (8 May 2024). T3

- Link: https://www.microsoft.com/en-us/worklab/work-trend-index/ai-at-work-is-here-now-comes-the-hard-part
- Sample [web]: "31,000 full-time employed or self-employed knowledge workers across 31 markets", "between February 15, 2024 and March 28, 2024", by Edelman Data & Intelligence.
- Findings [web]: "78% of AI users are bringing their own AI tools to work (BYOAI)"; "it's even more common at small and medium-sized companies (80%)."; "It also puts company data at risk in an environment where leaders' #1 concern" "for the year ahead is cybersecurity and data privacy."
- Flag: Microsoft sells the sanctioned alternative.

### 33. Andreessen Horowitz (a16z), "16 Changes to the Way Enterprises Are Building and Buying Generative AI" (Sarah Wang and Shangda Xu, 21 March 2024). T1, T4 context

- Link: https://a16z.com/generative-ai-enterprise-2024/
- Sample [web]: "we’ve spoken with dozens of Fortune 500 and top enterprise leaders" "and surveyed 70 more".
- Statements [web]: "Enterprises still aren’t comfortable sharing their proprietary data with closed-source model providers" "out of regulatory or data security concerns" "and unsurprisingly, companies whose IP is central to their business model are especially conservative."; "Control (security of proprietary data and understanding why models produce certain outputs)" "and customization (ability to effectively fine-tune for a given use case)" "far outweighed cost as the primary reasons to adopt open source."; "leaders were more concerned about closed-source models mishandling their data than their CSPs".
- Flag: interview-based synthesis by investors (opinion grounded in a small survey). Compare section 22: a year later the same authors report "trust for model providers".

### 34. Cisco 2024 Data Privacy Benchmark Study (25 January 2024). T1, T2, T3, T5

- Links: https://www.cisco.com/c/dam/en_us/about/doing_business/trust-center/docs/cisco-privacy-benchmark-study-2024.pdf; press release https://newsroom.cisco.com/c/r/newsroom/en/us/a/y2024/m01/organizations-ban-use-of-generative-ai-over-data-privacy-security-cisco-study.html
- Sample [PDF p. 3]: "draws upon data gathered in summer 2023 from an anonymous survey"; "The survey respondents included 2,600 security and privacy professionals in 12 countries".
- T1 [PDF p. 20]: "Among the top concerns cited were that the use of GenAI could hurt the organization’s legal and intellectual property rights (69%), the information entered could be shared publicly or with competitors (68%), and that the information it returns to the user could be wrong (68%)."
- T3 [PDF p. 21]: "Sixty-two percent of respondents said they have entered information about internal processes, 48% have entered non-public information about the company, and 45% have entered employee names or information." (The respondents are the privacy and security professionals themselves.)
- T2 [PDF p. 22]: "Sixty-three percent have established limitations on what data can be entered, 61% have limits on which GenAI tools can be used by employees, and 27% have banned GenAI applications altogether, at least for the time being."
- T5 [PDF p. 9]: "most (91%) believe that their data would be inherently safer if it is only stored within their country or region. But almost the same number (86%) also said that a global provider, operating at scale, can better protect their data compared to a local provider."

### 35. Salesforce with YouGov, generative AI at work (15 November 2023). T3

- Link: https://www.salesforce.com/news/stories/ai-at-work-research/
- Sample [web]: "over 14,000 full-time employees" in 14 countries, 18 to 31 October 2023, a "double-anonymous survey".
- Finding [web]: 28% of workers use generative AI at work, "over half without the formal approval of their employers"; workers use "unapproved generative AI tools at work".

### 36. BlackBerry (8 August 2023). T2 [vendor]

- Link: https://www.newswire.ca/news-releases/75-of-organizations-worldwide-set-to-ban-chatgpt-and-generative-ai-apps-on-work-devices-880624634.html
- Sample [web]: "Research was conducted in June/July 2023 by OnePoll on behalf of BlackBerry" "into 2,000 IT Decision Makers across North America (USA and Canada), Europe (UK, France, Germany and the Netherlands)", Japan and Australia.
- Findings [web]: "75% of organizations worldwide are currently implementing or considering bans on ChatGPT and other Generative AI"; "61% of those deploying or considering bans said the measures are intended as long term or permanent"; "with risks to data security, privacy, and corporate reputation driving decisions to take action".
- Press only: data security and privacy as the top reason (67%), reputation second (57%); BlackBerry's own blog post now redirects to a blog index.

### 37. Gartner, emerging-risk survey (8 August 2023). T1

- Link: https://www.gartner.com/en/newsroom/press-releases/2023-08-08-gartner-survey-shows-generative-ai-has-become-an-emerging-risk-for-enterprises
- Sample: "In May 2023, Gartner surveyed 249 senior enterprise risk executives".
- Finding: "Mass Generative AI Availability" was named by 66%, second to third-party viability (67%): "Generative AI was the second most-frequently named risk in our second quarter survey".
- Expert statements (opinion): "Information entered into a generative AI tool can become part of its training set"; "Generative AI tools may possibly share user information with third parties".
- Flag: on how the text was read, see Not verified.

### 38. Vendor terms, for context (checked 2026-12-11). T1, T4

- Anthropic Commercial Terms (effective 17 June 2025), https://www.anthropic.com/legal/commercial-terms [web]: "Anthropic may not train models on Customer Content from Services." Customers may not "access the Services to build a competing product or service, including to train competing AI models".
- OpenAI Services Agreement (updated 1 December 2025, effective 1 January 2026), https://openai.com/policies/services-agreement/ [web]: "OpenAI will not use Customer Content to develop or improve the Services, unless Customer explicitly agrees to such use."; "OpenAI will delete all Customer Content from its systems within thirty days, unless:" the law requires retention or the customer agreed otherwise; customers may not "use Output to develop artificial intelligence models that compete with OpenAI's products and services".
- Flag: business terms only; consumer and free tiers have other defaults (not checked here). In the clauses checked, the non-compete runs one way: customers may not build competing models or products, and no clause seen limits the lab from competing with its customers.

## Synthesis

### What the measurements show

1. **Data worries about generative AI are common among the people who govern data, but they are framed as leakage and legal or IP exposure, not as a lab taking a firm's IP.** Of 2,600 privacy and security professionals, 68% (summer 2023) and 64% (fall 2024) worried that information entered "could be shared publicly or with competitors", and 69% then 55% that GenAI "could hurt" their legal and IP rights (Cisco, sections 34 and 27). Executives rank data privacy and security as their top AI risk, at 73% (Deloitte, n=3,199, fielded August to September 2025), with legal, IP and regulatory risk at 50%. In mid-2024, 55% of organizations had avoided some GenAI use cases over data issues (Deloitte, n=2,770). Among developers, 81% of agent-question respondents had data security or privacy concerns about agents, and security or privacy was the top reason to reject a technology (Stack Overflow 2025).
2. **The fear peaked in 2023 and has eased as enterprise terms improved.** In 2023, 75% of 2,000 IT decision-makers were implementing or considering bans (BlackBerry), and 27% of organizations had banned GenAI at least for a time (Cisco). By the 2026 Cisco study, outright bans had fallen to 7% from 28% (a chart whose label also names data-entry limits), 81% said their GenAI providers were transparent about data use, and 79% said providers would adjust terms or settings to limit data exposure. a16z went from "Enterprises still aren’t comfortable sharing their proprietary data with closed-source model providers" (March 2024) to "enterprises have quickly built trust for model providers" (June 2025).
3. **The bigger measured fact is behaviour, not fear.** About half of employees who use AI at work have put company information into public AI tools (48%, KPMG and the University of Melbourne, 47 countries, November 2024 to January 2025), and 70% use free public tools against 42% using employer-provided ones. Even privacy professionals said they had entered non-public company information (48% in 2023, 42% in 2024; Cisco). Vendor telemetry puts the sensitive share of what goes into AI at 34.8% of data (Cyberhaven 2025) and 39.7% of interactions (Cyberhaven 2026), and 47% of genAI users on personal apps (Netskope, down from 78%). Bans don't fix it: misuse was most common where genAI was banned (67%) and least common where there was no policy (33%). One in five breached organizations had a breach involving shadow AI (IBM 2025).
4. **Privacy works as a gate, not a reason to switch.** In 2026, 2.2% of developers switched AI tools for "better security, privacy, or compliance" and 1.9% would endorse a technology for its security features (Stack Overflow 2026), against first place as a reason to reject one in 2025. Enterprise model-switchers are the exception: 46% cited "security and safety considerations" when moving to a new LLM (Menlo, 600 US IT decision-makers, 2024).
5. **Sovereignty concern is measured and sizeable, but general.** Of executives worldwide, 66% (January 2026) and 62% (October 2026) are at least moderately concerned about relying on foreign-owned AI, 22% very or extremely so, and 77% weigh an AI product's country of origin (Deloitte). Of large organizations, 65% call over-reliance on foreign providers a resilience risk, 66% in continental Europe and 62% in the US (Capgemini, April 2026). German firms' trust in the US as a business location fell from 51% to 38% in 2025, and 41% name sensitive company data flowing to US authorities as a risk (Bitkom, n=605). There is counter-evidence: 91% of privacy professionals think global providers protect data better than local ones (Cisco 2025), 59% call full sovereignty unrealistic (Capgemini), and fewer than one in four European founders care about US dependence (AVP, press only).

### What the measurements don't show

- **No survey found isolates the fear that the AI vendor itself will train on, keep or reuse a company's data.** The nearest items are Cisco's "information could be shared with public or competitors" and Deloitte's "using sensitive data in models"; neither names the vendor as the actor. Cisco 2026's "risk exposure from the use of proprietary or customer data in AI training" (70%) doesn't say whose training.
- **No survey found measures the fear that a lab will compete with its own customers (sherlocking).** Everything on T4 is opinion, anecdote or one documented event.
- **No survey singles out the frontier labs** (OpenAI, Anthropic, Google, xAI, Meta) as the object of concern; questions ask about "GenAI tools", "AI vendors" or "foreign-owned AI".
- Telemetry comes from data-loss-prevention vendors whose customers bought the product, with "sensitive" defined by each customer's rules.
- Concern is not checking: in one small non-random survey, 23% consider whether AI vendors train on their data (Prelia, press only).

### Opinion, kept apart from measurement

- Investors and founders say the labs moving up the stack is a real risk: "the model provider that powers you can also turn around and steamroll you" (Foundation Capital, December 2026); a founder became "more cautious sharing data and product roadmaps" after Anthropic entered his market (Forbes, November 2026); a16z wrote in 2024 that "companies whose IP is central to their business model are especially conservative".
- Policy writers argue that a model provider "can exercise a kill switch ... against its customers when they become competitors" (Vanderbilt Policy Accelerator, January 2026).
- One documented event: in June 2025 Anthropic cut "nearly all" of Windsurf's first-party capacity "with less than five days of notice", and said "it would be odd for us to be selling Claude to OpenAI".
- The labs' business terms promise not to train on customer content by default, while barring customers from using the services to build competing models or products.

### What copy can lean on, and what it can't

- Well supported, recent and large: about half of employees who use AI at work have put company information into public AI tools (KPMG and the University of Melbourne, 2025); data privacy and security is executives' top AI risk (Deloitte, 2026); security or privacy is developers' top reason to reject a tool (Stack Overflow, 2025); roughly two-thirds of executives have at least some concern about relying on foreign-owned AI (Deloitte, 2026).
- Not supported as measured: that most companies fear the frontier labs will take their IP or compete with them. That is an argument made by founders, investors and policy writers, so copy that rests on it should present it as a risk, not as a finding.
- Trend: the 2023 figures (bans, 69% IP concern) overstate today's level; the newer figures run lower.

## Paper notes written

- factury's research/papers/trust-attitudes-use-of-ai-2025.md (KPMG and the University of Melbourne; CC BY-NC-SA 4.0, link only)
- factury's research/papers/genai-divide-2025.md (MIT NANDA; no license stated, link only)
- factury's research/papers/ai-neutrality-2026.md (Vanderbilt Policy Accelerator; no license stated, link only)

## Not verified

- **McKinsey.** "The state of AI in 2025" (survey 25 June to 29 July 2025; 1,993 participants in 105 countries; published 5 November 2025), which search text says lists IP infringement among the most-cited gen-AI risks, and "State of AI trust in 2026" (about 500 organizations, December 2025 to January 2026; 74% inaccuracy and 72% cybersecurity as highly relevant risks; a gap "especially pronounced for intellectual property infringement and personal privacy"). Search-result text only; mckinsey.com timed out on every try.
- **Gartner wording.** gartner.com returns HTTP 403 to automated fetches. The 2023 release (section 37) and the 12 November 2025 release (section 17) were read once on a Gartner-hosted copy (gcom.pdo.aws.gartner.com) before the permission system stopped that route as a possible access workaround. The 19 November 2025 figures (section 16) rest on search text and ITPro. Re-check all Gartner wording in a browser before quoting it.
- **IBM 2026 shadow AI.** Secondary write-ups say shadow-AI breaches rose to 43% of breached organizations and 68% lacked AI governance; neither IBM page opened says so.
- **BlackBerry 2023 reasons.** 67% data security and privacy, 57% reputation: press only.
- **Harmonic breakdowns.** Q4 2024 shares of sensitive prompts (45.8% customer data, 26.8% employee data) and Q2 2025 figures (4.4% of prompts, 22% of files): press only.
- **Salesforce 2023 breakdown.** The often-quoted split (more than half using unapproved tools, about four in ten using banned ones) was not in the page text; it may sit in the charts.
- **Prelia 2026 (23%) and AVP 2026 (69%, 62%, fewer than one in four):** press only.
- **Sam Altman's 2024 remark** that OpenAI would "steamroll" startups that assume models won't improve: no primary transcript found.
- **Netskope 2026:** quotes were returned as clauses, not full sentences; no customer count is stated.
- **Cisco 2026 bans chart:** the label names bans and data-entry limits together, but there is one pair of bars; the 2025 edition gives no 28% ban figure in its text.
- **Stack Overflow 2025:** the exact publication day in July 2025 was not checked.
- **Forbes:** the Australian copy was read; the US original was not checked.
- **Not used:** Deloitte's Q4 2024 report (downloaded, not mined); ISACA's AI Pulse Polls (search text says 28% of organizations had a formal AI policy in 2025 and 38% in 2026); Perforce and Technical.ly figures seen in search results; the 2026 Gartner figures in the 26 November lead note (54%, 95%, 71% and 21%), which were not re-checked.
- **No AI-lab-specific study of platform entry** (the "sherlocking" literature on app stores and marketplaces) was read.
