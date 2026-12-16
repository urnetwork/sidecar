# Featured skill repos: documents, data, research and science (readings of 2026-12-09)

Scope: office files (Word, Excel, PowerPoint, PDF), data analysis, SQL and notebooks, deep research and literature review, academic writing and LaTeX, scientific computing, finance and accounting. Every star, fork, licence, date and install count below was read on **2026-12-09**. Sources: the GitHub REST API (read-only `gh api`), repo tarballs read with grep and `python3 -I` (nothing installed or run), the skills.sh search API (`https://skills.sh/api/search?q=…`) and skills.sh repo pages. Contributor counts come from the GitHub contributors endpoint with anonymous contributors included, so they are rough.

## 1. Which repos in this category are the most used and most respected today?

### Takeaway
Anthropic's own repos lead on adoption and trust. **anthropics/skills** (the docx, xlsx, pptx and pdf skills, Apache-2.0 since 2026-11-06) has 215K to 275K skills.sh installs per office skill, about two orders of magnitude more than any rival office skill. **K-Dense-AI/scientific-agent-skills** (60K stars, MIT, 177 skills) is the reference library for science. **anthropics/knowledge-work-plugins** (data and finance plugins) and **anthropics/financial-services** lead data, SQL and finance. Two academic-writing repos are very popular but carry licence or content flags: **Imbad0202/academic-research-skills** (60K stars, CC BY-NC 4.0) and **Yuan1z0825/nature-skills** (57K stars, Apache-2.0, but its README sells AI-account top-ups).

### Cited Findings

**Summary table (all read 2026-12-09)**

| Repo (current name) | Owner type | Licence (from LICENSE files) | Stars / forks | Last commit | Latest release | Contributors | Source |
|---|---|---|---|---|---|---|---|
| anthropics/skills | Org (Anthropic) | No repo-level LICENSE. docx, xlsx, pptx and pdf each ship an Apache-2.0 LICENSE.txt | 206,101 / 24,141 | 2026-12-04 | none (no tags) | 17 | [repo](https://github.com/anthropics/skills) |
| K-Dense-AI/scientific-agent-skills (was claude-scientific-skills) | Org (K-Dense Inc.) | MIT | 60,037 / 5,234 | 2026-12-07 | v2.72.0 (2026-10-01) | 57 | [repo](https://github.com/K-Dense-AI/scientific-agent-skills) |
| Imbad0202/academic-research-skills | User (Cheng-I Wu) | CC BY-NC 4.0 (GitHub shows NOASSERTION) | 60,161 / 4,563 | 2026-12-08 | v3.24.5 (2026-11-26) | 33 | [repo](https://github.com/Imbad0202/academic-research-skills) |
| Yuan1z0825/nature-skills | User (Yizhe Yuan) | Apache-2.0 | 56,679 / 2,905 | 2026-12-08 | none | 51 | [repo](https://github.com/Yuan1z0825/nature-skills) |
| anthropics/financial-services (was financial-services-plugins) | Org (Anthropic) | Apache-2.0 | 41,756 / 5,837 | 2026-11-30 | none | 15 | [repo](https://github.com/anthropics/financial-services) |
| anthropics/knowledge-work-plugins | Org (Anthropic) | Apache-2.0 (repo and each plugin) | 37,761 / 4,218 | 2026-12-08 | none | 33 | [repo](https://github.com/anthropics/knowledge-work-plugins) |
| openai/skills | Org (OpenAI) | No repo-level LICENSE. pdf and jupyter-notebook ship Apache-2.0 LICENSE.txt | 29,397 / 2,096 | 2026-06-24 | none | 35 | [repo](https://github.com/openai/skills) |
| Orchestra-Research/AI-Research-SKILLs (zechenzhangAGI/… redirects here) | Org | MIT | 15,123 / 1,040 | 2026-06-16 | v1.7.2 (2026-06-16) | 17 | [repo](https://github.com/Orchestra-Research/AI-Research-SKILLs) |
| MiniMax-AI/skills | Org (MiniMax) | MIT | 13,990 / 1,213 | 2026-11-10 | none | 21 | [repo](https://github.com/MiniMax-AI/skills) |
| huggingface/skills | Org (Hugging Face) | Apache-2.0 | 11,491 / 825 | 2026-12-07 | none | 44 | [repo](https://github.com/huggingface/skills) |
| openai/plugins | Org (OpenAI) | No repo-level LICENSE. Each plugin.json declares its own (Proprietary or MIT) | 8,621 / 1,160 | 2026-11-18 | none | 63 | [repo](https://github.com/openai/plugins) |
| himself65/finance-skills | User | MIT | 3,660 / 414 | 2026-10-25 | v11.2.1 (2026-10-25) | 3 | [repo](https://github.com/himself65/finance-skills) |
| Weizhena/Deep-Research-skills | User | MIT | 2,686 / 219 | 2026-08-23 | none | 3 | [repo](https://github.com/Weizhena/Deep-Research-skills) |
| K-Dense-AI/claude-scientific-writer | Org | MIT | 2,633 / 306 | 2026-11-07 | v2.23.0 (2026-11-07) | 12 | [repo](https://github.com/K-Dense-AI/claude-scientific-writer) |
| 199-biotechnologies/claude-deep-research-skill | Org | **No licence file** | 1,240 / 135 | 2026-04-11 | none | 1 | [repo](https://github.com/199-biotechnologies/claude-deep-research-skill) |
| tfriedel/claude-office-skills | User | **No licence file** | 853 / 119 | 2026-04-01 | none | 1 | [repo](https://github.com/tfriedel/claude-office-skills) |
| dbt-labs/dbt-agent-skills | Org (dbt Labs) | Apache-2.0 | 781 / 65 | 2026-10-21 | none | 23 | [repo](https://github.com/dbt-labs/dbt-agent-skills) |
| anthropics/life-sciences | Org (Anthropic) | No repo-level LICENSE. Each of its 4 skills ships an Apache-2.0 LICENSE.txt | 677 / 125 | 2026-11-20 | v1.1.1 (2026-01-09) | 10 | [repo](https://github.com/anthropics/life-sciences) |
| bahayonghang/academic-writing-skills | User | PolyForm Noncommercial 1.0.0 | 592 / 47 | 2026-11-23 | v6.0.0 (2026-07-16) | 5 | [LICENSE](https://github.com/bahayonghang/academic-writing-skills/blob/main/LICENSE) |
| posit-dev/skills | Org (Posit) | MIT | 585 / 64 | 2026-12-07 | none | 19 | [repo](https://github.com/posit-dev/skills) |
| firecrawl/firecrawl-workflows | Org (Firecrawl) | ISC | 251 / 46 | 2026-10-18 | none | 4 | [repo](https://github.com/firecrawl/firecrawl-workflows) |
| parallel-web/parallel-agent-skills | Org (Parallel) | MIT | 102 / 14 | 2026-12-07 | v0.13.0 (2026-12-01) | 10 | [repo](https://github.com/parallel-web/parallel-agent-skills) |
| GPTomics/bioSkills | Org | MIT, **archived** | 1,247 / 283 | 2026-08-15 (push) | n/a | n/a | [repo](https://github.com/GPTomics/bioSkills) |

**Renames confirmed through API redirects**
- `K-Dense-AI/claude-scientific-skills` now resolves to `K-Dense-AI/scientific-agent-skills`. — [repo](https://github.com/K-Dense-AI/scientific-agent-skills)
- `anthropics/financial-services-plugins` now resolves to `anthropics/financial-services`. — [repo](https://github.com/anthropics/financial-services)
- `zechenzhangAGI/AI-research-SKILLs` now resolves to `Orchestra-Research/AI-Research-SKILLs`. — [repo](https://github.com/Orchestra-Research/AI-Research-SKILLs)

**Installs on skills.sh (read 2026-12-09)**
- anthropics/skills: pptx 274.5K, pdf 247.6K, docx 235.4K, xlsx 215.1K and doc-coauthoring 111.8K installs, out of 4.2M across the repo's 21 skills. Its frontend-design skill (1.2M) ranks #16 all-time. — [skills.sh/anthropics/skills](https://skills.sh/anthropics/skills); [skills.sh leaderboard](https://skills.sh/)
- Rival office skills sit far lower: openai/skills pdf 14,333; MiniMax pptx-generator 6,647, minimax-docx 4,706, minimax-pdf 4,017, minimax-xlsx 3,974; claude-office-skills/skills pdf-extraction 9,807; tfriedel xlsx 2,548; financial-services xlsx-author 1,598. — [skills.sh API: pdf](https://skills.sh/api/search?q=pdf); [skills.sh API: xlsx](https://skills.sh/api/search?q=xlsx); [skills.sh API: minimax](https://skills.sh/api/search?q=minimax)
- K-Dense scientific-agent-skills: 232 skill entries with 372.1K total installs. The top single skills are scientific-writing 3.0K, scientific-visualization 2.9K and literature-review 2.9K, and most skills sit near 2.2K to 2.9K. — [skills.sh/k-dense-ai/scientific-agent-skills](https://skills.sh/K-Dense-AI/scientific-agent-skills)
- Academic writing: nature-polishing 20,689, nature-paper2ppt 18,939, nature-writing 18,698, nature-academic-search 18,108, nature-data 17,770 and nature-reader 17,740 (all Yuan1z0825/nature-skills); academic-paper 12,511, academic-paper-reviewer 11,359 and academic-pipeline 8,288 (all Imbad0202); latex-paper-en 6,537 and latex-thesis-zh 4,546 (bahayonghang); ml-paper-writing 2,811 (Orchestra). — [skills.sh API: academic paper](https://skills.sh/api/search?q=academic%20paper); [skills.sh API: latex](https://skills.sh/api/search?q=latex); [skills.sh API: ml-paper-writing](https://skills.sh/api/search?q=ml-paper-writing)
- Deep research: firecrawl-deep-research 36,668 and firecrawl-research-papers 34,531 (both need a Firecrawl account); parallel-deep-research 16,898 (needs a Parallel account); 199-biotechnologies deep-research 10,854; Weizhena research-deep 1,046 and research-report 987. — [skills.sh API: deep research](https://skills.sh/api/search?q=deep%20research); [skills.sh API: research-deep](https://skills.sh/api/search?q=research-deep)
- Data and SQL: knowledge-work-plugins explore-data 6,368, statistical-analysis 5,245, sql-queries 4,968 and write-query 3,293; openai jupyter-notebook 6,466; marimo jupyter-to-marimo 3,697; posit quarto-authoring 1,670; dbt skills about 1.1K to 1.3K each. — [skills.sh API: explore-data](https://skills.sh/api/search?q=explore-data); [sql-queries](https://skills.sh/api/search?q=sql-queries); [jupyter](https://skills.sh/api/search?q=jupyter); [quarto](https://skills.sh/api/search?q=quarto); [dbt](https://skills.sh/api/search?q=dbt)
- Finance: knowledge-work-plugins financial-statements 5,124 and variance-analysis 3,772; financial-services earnings-analysis 3,900, equity-research 3,626, dcf-model 2,885 and comps-analysis 2,606; himself65 yfinance-data 4,734. — [skills.sh API: financial analysis](https://skills.sh/api/search?q=financial%20analysis); [yfinance](https://skills.sh/api/search?q=yfinance)
- **Counter-signal on skills.sh reliability:** lllllllama/rigorpilot-skills shows near-identical counts across many skills (ai-research-explore 375,302, analyze-project 375,168, explore-code 374,273), which suggests the counter can be inflated. — [skills.sh API: deep research](https://skills.sh/api/search?q=deep%20research)

**Signals of respect and adoption**
- The anthropics/skills README says the document skills "power Claude's document capabilities under the hood" and are "also open source (Apache 2.0)". — [README](https://github.com/anthropics/skills/blob/main/README.md)
- K-Dense describes itself as "The #1 Agent Skills library for science, used by 250,000+ scientists worldwide". This is the vendor's own claim and is unverified. — [repo description](https://github.com/K-Dense-AI/scientific-agent-skills)
- huggingface/skills is listed in Anthropic's official plugin directory (claude-plugins-official, 316 plugins) as `huggingface-skills`. — [claude-plugins-official marketplace](https://github.com/anthropics/claude-plugins-official/blob/main/.claude-plugin/marketplace.json)
- A web search found no independent, non-aggregator review of K-Dense's skills. Results were READMEs, directory listings (Tessl, agentskill.sh) and an auto-generated news post. — [dev.to post](https://dev.to/gentic_news/k-dense-ships-150-open-source-scientific-agent-skills-2c7b); [Tessl registry](https://tessl.io/registry/skills/github/K-Dense-AI/scientific-agent-skills)

### Inferences
- **Documents:** Anthropic's four office skills are the default choice. They have the most installs, an official owner and, since November 2026, a permissive licence. No rival comes within 10× on installs.
- **Science:** K-Dense is the respected breadth library. Its installs are spread across about 230 skills, so per-skill counts look small even though total adoption (372K installs, 60K stars) is high.
- **Academic writing and deep research:** the most-starred community repos (Imbad0202, Yuan1z0825) both grew to more than 55K stars in under 10 months. I could not independently confirm how organic those stars are, and their skills.sh numbers (8K to 21K per skill) are high but plausible.
- **Deep research:** the highest-install deep-research skills are vendor funnels to paid search APIs (Firecrawl, Parallel). The free community options are smaller, or have no licence (199-biotechnologies).

### Gaps
- I did not find install counts on directories other than skills.sh (for example the claude.com/plugins directory, Tessl or agentskill.sh). Those directories either show no counts or I did not query them.
- The skills.sh search API returned nothing for the old K-Dense name (`claude-scientific-skills`), so installs made under the old name may not be counted.
- I did not audit star authenticity (stargazer timelines) for any repo.

## 2. Per-candidate checklist (verified facts for items 1–7; item 8 proposals are under Inferences)

### Takeaway
Most candidates are plain Agent Skills folders, which install into all six target harnesses through the `skills` CLI. The real differences are licence (two non-commercial, two unlicensed), run-time network needs (scholarly APIs, paid data connectors), heavy system dependencies (LibreOffice, TeX, .NET) and side channels (hooks, update checks, browser-session reuse).

### Cited Findings

#### Cross-harness baseline
- The `skills` CLI (vercel-labs/skills, 42.9K stars) installs SKILL.md folders into Claude Code (`.claude/skills/`), Codex (`.agents/skills/`), Gemini CLI (`.agents/skills/`, `~/.gemini/skills/`), GitHub Copilot (`.agents/skills/`, `~/.copilot/skills/`), Antigravity and Antigravity CLI (`.agents/skills/`, `~/.gemini/config/skills/`), and Grok Build (`grok`: `.grok/skills/`). — [vercel-labs/skills docs/agents.md](https://github.com/vercel-labs/skills/blob/main/docs/agents.md)
- None of the candidate READMEs names Grok CLI explicitly. Grok support exists only through the generic SKILL.md path above. — [vercel-labs/skills docs/agents.md](https://github.com/vercel-labs/skills/blob/main/docs/agents.md)

#### A. anthropics/skills: document skills (docx, xlsx, pptx, pdf)
1. **Facts.** URL https://github.com/anthropics/skills, owned by Anthropic and described as "Public repository for Agent Skills". GitHub reports no repo licence: the root holds only `.claude-plugin`, README.md, THIRD_PARTY_NOTICES.md, `skills`, `spec` and `template`. Each office skill has an Apache-2.0 `LICENSE.txt`, changed on 2026-11-06 by the commit "Move Office skills to the Apache 2.0 license (#2146)". The README now says these skills "are also open source (Apache 2.0)". THIRD_PARTY_NOTICES lists imageio (BSD-2) and FFmpeg 7.0.2 (GPL-3.0), which belong to the other bundled skills. Other figures (stars, last commit, releases, contributors) are in the table. — [docx LICENSE.txt](https://github.com/anthropics/skills/blob/main/skills/docx/LICENSE.txt); [licence commit history](https://github.com/anthropics/skills/commits/main/skills/docx/LICENSE.txt); [README](https://github.com/anthropics/skills/blob/main/README.md); [THIRD_PARTY_NOTICES](https://github.com/anthropics/skills/blob/main/THIRD_PARTY_NOTICES.md)
   - Before the change, K-Dense's README described these skills as "vendored from anthropics/skills under Anthropic's own license". tfriedel's copy says it "was published before Anthropic made these skills public themselves". — [K-Dense README](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/README.md); [tfriedel README](https://github.com/tfriedel/claude-office-skills/blob/main/README.md)
2. **Formats.** Agent Skills folders (20 SKILL.md in the repo). A Claude Code marketplace, `anthropic-agent-skills`, has the plugins `document-skills` (xlsx, docx, pptx, pdf), `example-skills` (12), `claude-api`, `academy-guide` and `discernment-nudge`. There are no MCP servers, hooks, AGENTS.md or commands. Install with `/plugin marketplace add anthropics/skills`, then `/plugin install document-skills@anthropic-agent-skills`. The README says the skills are "already available to paid plans in Claude.ai". — [marketplace.json](https://github.com/anthropics/skills/blob/main/.claude-plugin/marketplace.json); [README](https://github.com/anthropics/skills/blob/main/README.md)
3. **What it does.** Creates, reads and edits Word documents (tracked changes, comments, templates), Excel files (formulas, formatting, charts, CSV/TSV cleanup, via openpyxl and pandas), PowerPoint decks (create with PptxGenJS, or edit the XML) and PDFs (extract, merge, split, fill forms, OCR). It is for anyone who produces office deliverables. — [docx SKILL.md](https://github.com/anthropics/skills/blob/main/skills/docx/SKILL.md); [xlsx SKILL.md](https://github.com/anthropics/skills/blob/main/skills/xlsx/SKILL.md); [pptx SKILL.md](https://github.com/anthropics/skills/blob/main/skills/pptx/SKILL.md); [pdf SKILL.md](https://github.com/anthropics/skills/blob/main/skills/pdf/SKILL.md)
4. **Harnesses.** Native in Claude Code through the marketplace. The plain SKILL.md folders also install into Codex, Gemini CLI, Copilot, Antigravity and Grok Build with `npx skills add anthropics/skills`. — [README](https://github.com/anthropics/skills/blob/main/README.md); [skills CLI agents](https://github.com/vercel-labs/skills/blob/main/docs/agents.md)
5. **Setup.** What the SKILL.md files reference:
   - docx: docx-js (`npm install docx`), pandoc, LibreOffice (`soffice`), Poppler.
   - xlsx: openpyxl, pandas, LibreOffice (formula recalculation through `recalc.py`), markitdown.
   - pptx: pptxgenjs, python-pptx, sharp, react-icons, react and react-dom (npm), LibreOffice, Poppler.
   - pdf: pypdf, pdfplumber, reportlab, qpdf, pdftotext (poppler-utils), pytesseract with pdf2image, pandas.
   - No API keys are needed. The only URLs in the four skills are XML namespaces (schemas.openxmlformats.org, schemas.microsoft.com, w3.org).
   - Sources: [docx SKILL.md](https://github.com/anthropics/skills/blob/main/skills/docx/SKILL.md); [pdf SKILL.md](https://github.com/anthropics/skills/blob/main/skills/pdf/SKILL.md); [pptx SKILL.md](https://github.com/anthropics/skills/blob/main/skills/pptx/SKILL.md); [xlsx SKILL.md](https://github.com/anthropics/skills/blob/main/skills/xlsx/SKILL.md)
6. **Privacy and safety.** No hooks and no telemetry. The scripts run locally: validators, `accept_changes.py`, `recalc.py`, `thumbnail.py` and the PDF form fillers. `office/soffice.py` detects when AF_UNIX sockets are blocked ("e.g., sandboxed VMs"). It then compiles a C shim with `gcc` into the temp directory and sets `LD_PRELOAD`. — [soffice.py](https://github.com/anthropics/skills/blob/main/skills/docx/scripts/office/soffice.py)
7. **Headless.** Built for it: the soffice helper targets sandboxed Linux VMs and runs `soffice --headless`. It works on uploaded or standalone files and needs no repo. — [soffice.py](https://github.com/anthropics/skills/blob/main/skills/docx/scripts/office/soffice.py)

#### B. K-Dense-AI/scientific-agent-skills
1. **Facts.** URL https://github.com/K-Dense-AI/scientific-agent-skills. LICENSE.md is MIT ("Copyright (c) 2025 K-Dense Inc."). There are about 109 tags, and the latest commit is a bot updating the security scan report. — [LICENSE.md](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/LICENSE.md)
2. **Formats.**
   - 177 SKILL.md folders under `skills/`, plus a root `plugin.json` that follows the Agent Plugins 1.0.0 schema, and AGENTS.md. There is no `.claude-plugin` marketplace.
   - Install paths:
     - `npx skills add K-Dense-AI/scientific-agent-skills`
     - `gh skill install … --agent cursor|claude-code|codex|gemini`, which can pin a tag
     - `codex plugins install .`
     - a Cursor local plugin
   - The README says it works with "Cursor, Claude Code, Codex, Google Antigravity", and the npx installer also covers Claude Cowork and Gemini CLI.
   - Sources: [plugin.json](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/plugin.json); [README](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/README.md)
3. **What it does.** A library of skills that makes an agent fluent in scientific Python packages, databases and lab platforms. It serves researchers in biology, chemistry, medicine, materials and physics.
   - It claims "70+" package skills (RDKit, Scanpy, Biopython, pymatgen, Qiskit and others), a database-lookup skill that documents 80 databases, and 9 lab-platform integrations (Benchling, DNAnexus, LatchBio, OMERO, Protocols.io, Open Notebook, Ginkgo Cloud Lab, LabArchives, Opentrons).
   - Writing and analysis skills include literature-review, paper-lookup (18 scholarly APIs, among them PubMed, Europe PMC, arXiv, OpenAlex, Crossref, Semantic Scholar, CORE and Unpaywall), scientific-writing, peer-review, statistical-analysis, exploratory-data-analysis, scientific-visualization, latex-posters and scientific-slides.
   - The four Anthropic office skills "are no longer bundled".
   - Sources: [README](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/README.md); [paper-lookup SKILL.md](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/skills/paper-lookup/SKILL.md)
4. **Harnesses.** Agnostic. It runs well in claude or codex, and the README names Gemini CLI and Antigravity. — [README](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/README.md)
5. **Setup.**
   - Python 3.10+ or 3.11+, and `uv` for package installs. literature-review needs Pandoc and XeLaTeX for PDF export.
   - Network is needed for uv installs and API calls. The README names Exa, Parallel, Benchling, NCBI and Materials Project.
   - Optional keys:
     - PARALLEL_API_KEY and parallel-cli auth for research-lookup
     - OPENROUTER_API_KEY for Perplexity through OpenRouter and for AI schematics
     - NCBI_API_KEY, S2_API_KEY, CORE_API_KEY and OPENALEX_API_KEY, which raise rate limits. paper-lookup says "No credentials are required".
   - About 30 skill folders reference API keys, for example benchling-integration, exa-search, generate-image, modal, pi-agent, rowan and tamarind.
   - Sources: [README](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/README.md); [research-lookup SKILL.md](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/skills/research-lookup/SKILL.md); [literature-review SKILL.md](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/skills/literature-review/SKILL.md); [paper-lookup SKILL.md](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/skills/paper-lookup/SKILL.md)
6. **Privacy and safety.**
   - The README warns: "Do not install everything at once … the repository now includes many community contributions that we may not have reviewed as thoroughly." — [README](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/README.md)
   - Its own Cisco skill-scanner report (2026-12-07) found 472 findings across 177 skills: 32 Critical and 21 High, with 159 of 177 skills safe. — [security-report.md](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/docs/security-report.md)
     - Nine skills are flagged CRITICAL: autoskill, citation-management, infographics, latex-posters, literature-review, open-notebook, research-lookup, scientific-schematics and scientific-slides.
     - Nine are flagged HIGH: esm, geomaster, hugging-science, modal, pytorch-lightning, torch-geometric, transformers, torchdrug and waypoint-bio.
     - For citation-management, literature-review and research-lookup the flags are "Environment variable access with network calls detected" and cross-file exfiltration chains, meaning scripts that read API keys and call APIs.
   - An upsell skill, `offer-k-dense-web`, was added on 2026-01-06 and removed in a 2026-03-30 commit. The README still promotes K-Dense BYOK and K-Dense Web. — [commit history](https://github.com/K-Dense-AI/scientific-agent-skills/commits/main/scientific-skills/offer-k-dense-web); [README](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/README.md)
   - The research skills read untrusted web content (literature and search results). — [research-lookup SKILL.md](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/skills/research-lookup/SKILL.md)
7. **Headless.** Yes; the skills are Python CLIs. exploratory-data-analysis is "local/network-free" for its core CLIs. The README notes that in default-deny sandboxes (NemoClaw) network skills work only once the operator approves their domains. It works on uploaded data files and needs no repo. — [exploratory-data-analysis SKILL.md](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/skills/exploratory-data-analysis/SKILL.md); [README](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/README.md)

#### C. anthropics/knowledge-work-plugins (data, finance, bio-research plugins)
1. **Facts.** URL https://github.com/anthropics/knowledge-work-plugins, described as "Open source repository of plugins primarily intended for knowledge workers to use in Claude Cowork". It is Apache-2.0, and the data, finance and bio-research plugins each carry their own Apache LICENSE. The marketplace lists 123 plugins: Anthropic's role plugins plus many partner-built ones, which keep their own licences. — [README](https://github.com/anthropics/knowledge-work-plugins/blob/main/README.md); [marketplace.json](https://github.com/anthropics/knowledge-work-plugins/blob/main/.claude-plugin/marketplace.json); [data/LICENSE](https://github.com/anthropics/knowledge-work-plugins/blob/main/data/LICENSE)
2. **Formats.** Claude plugins (`.claude-plugin/plugin.json` per plugin) with SKILL.md skills and `.mcp.json` connectors. Across the whole repo there are 256 SKILL.md, 15 commands and 5 agents. Install in Cowork from claude.com/plugins, or in Claude Code with `claude plugin install <plugin>@knowledge-work-plugins`. — [README](https://github.com/anthropics/knowledge-work-plugins/blob/main/README.md)
3. **What it does.**
   - **data** (v1.1.0): "Write SQL, explore datasets, and generate insights faster…". Skills: analyze, build-dashboard, create-viz, data-context-extractor, data-visualization, explore-data, sql-queries, statistical-analysis, validate-data, write-query. — [data plugin.json](https://github.com/anthropics/knowledge-work-plugins/blob/main/data/.claude-plugin/plugin.json)
   - **finance** (v1.3.0): accounting work. Skills: journal-entry, journal-entry-prep, reconciliation, financial-statements, variance-analysis, close-management, audit-support, sox-testing. — [finance plugin.json](https://github.com/anthropics/knowledge-work-plugins/blob/main/finance/.claude-plugin/plugin.json)
   - **bio-research** (v1.2.0): instrument-data-to-allotrope, nextflow-development, scientific-problem-selection, scvi-tools, single-cell-rna-qc, start. — [bio-research](https://github.com/anthropics/knowledge-work-plugins/tree/main/bio-research)
   - **pdf-viewer** (v0.2.0): view, annotate, fill and sign PDFs through `npx -y @modelcontextprotocol/server-pdf`. — [pdf-viewer .mcp.json](https://github.com/anthropics/knowledge-work-plugins/blob/main/pdf-viewer/.mcp.json)
4. **Harnesses.** Claude Cowork first; "also works in Claude Code". The skills are plain SKILL.md, but the commands and the `.mcp.json` files use Claude's format. — [data README](https://github.com/anthropics/knowledge-work-plugins/blob/main/data/README.md)
5. **Setup.** No runtimes. The connectors are optional remote MCP servers.
   - data: Snowflake and Databricks (URL set by the user), bigquery.googleapis.com/mcp, app.hex.tech/mcp, mcp.amplitude.com, mcp.atlassian.com, api.definite.app.
   - finance: Snowflake, Databricks, BigQuery, mcp.slack.com, Gmail and Calendar.
   - bio-research: pubmed.mcp.claude.com, hcls.mcp.claude.com (bioRxiv, ClinicalTrials, ChEMBL), mcp.consensus.app, mcp.synapse.org, mcp.platform.opentargets.org, mcp.services.biorender.com, connector.scholargateway.ai, mcp.k.owkin.com, Benchling.
   - Sources: [data .mcp.json](https://github.com/anthropics/knowledge-work-plugins/blob/main/data/.mcp.json); [finance .mcp.json](https://github.com/anthropics/knowledge-work-plugins/blob/main/finance/.mcp.json); [bio-research .mcp.json](https://github.com/anthropics/knowledge-work-plugins/blob/main/bio-research/.mcp.json)
6. **Privacy.** No hooks in these plugins. Data reaches third parties only through connectors the user enables. — [data .mcp.json](https://github.com/anthropics/knowledge-work-plugins/blob/main/data/.mcp.json)
7. **Headless and files.** "Without a data warehouse connection, paste SQL results or upload CSV/Excel files for analysis and visualization." No repo is needed. — [data README](https://github.com/anthropics/knowledge-work-plugins/blob/main/data/README.md)

#### D. anthropics/financial-services
1. **Facts.** URL https://github.com/anthropics/financial-services, Apache-2.0. — [LICENSE](https://github.com/anthropics/financial-services/blob/main/LICENSE)
2. **Formats.** The Claude marketplace `claude-for-financial-services` has three groups:
   - vertical plugins: financial-analysis (the core), investment-banking, equity-research, private-equity, fund-admin, operations
   - agent plugins: pitch-agent, market-researcher, earnings-reviewer, meeting-prep-agent, model-builder, gl-reconciler, kyc-screener, valuation-reviewer, month-end-closer, statement-auditor
   - partner plugins lseg and sp-global, plus claude-for-msft-365-install
   - Across the repo: 112 SKILL.md, 50 commands, 10 agent files. The same source deploys as Cowork plugins or as Claude Managed Agents.
   - Sources: [marketplace.json](https://github.com/anthropics/financial-services/blob/main/.claude-plugin/marketplace.json); [README](https://github.com/anthropics/financial-services/blob/main/README.md)
3. **What it does.** Financial modelling and research for investment banking, equity research, private equity and fund administration. The core plugin's skills are 3-statement-model, dcf-model, lbo-model, comps-analysis, competitive-analysis, audit-xls, clean-data-xls, xlsx-author, pptx-author, deck-refresh, ib-check-deck, ppt-template-creator and skill-creator. Its commands are `/comps`, `/dcf`, `/lbo`, `/3-statement-model`, `/debug-model`, `/competitive-analysis` and `/ppt-template`. — [financial-analysis plugin](https://github.com/anthropics/financial-services/tree/main/plugins/vertical-plugins/financial-analysis)
4. **Harnesses.** Cowork and Claude Code (`claude plugin install financial-analysis@claude-for-financial-services`), plus the Managed Agents API. — [README](https://github.com/anthropics/financial-services/blob/main/README.md)
5. **Setup.**
   - The core `.mcp.json` lists 12 servers: mcp.daloopa.com, mcp.morningstar.com, kfinance.kensho.com (S&P Global), mcp.factset.com, api.moodys.com, vast-mcp.blueskyapi.com (MT Newswires), mcp-pub.aiera.com, api.analytics.lseg.com, premium.mcp.pitchbook.com, ai.chronograph.pe, mcp-server.egnyte.com and mcp.box.com.
   - The README says "All 11 data connectors" (it does not match the file) and that "MCP access may require a subscription or API key from the provider."
   - Sources: [financial-analysis .mcp.json](https://github.com/anthropics/financial-services/blob/main/plugins/vertical-plugins/financial-analysis/.mcp.json); [README](https://github.com/anthropics/financial-services/blob/main/README.md)
6. **Privacy.** All four `hooks.json` files are empty (`{"hooks": {}}`). — [financial-analysis hooks.json](https://github.com/anthropics/financial-services/blob/main/plugins/vertical-plugins/financial-analysis/hooks/hooks.json)
7. **Headless.** pptx-author "Produce[s] a `.pptx` file headlessly (Managed Agent mode)". The skills work on uploaded models and filings; no repo is needed. — [README](https://github.com/anthropics/financial-services/blob/main/README.md)

#### E. Imbad0202/academic-research-skills (ARS)
1. **Facts.** URL https://github.com/Imbad0202/academic-research-skills. LICENSE: "Copyright (c) 2026 Cheng-I Wu … Creative Commons Attribution-NonCommercial 4.0", and plugin.json declares `CC-BY-NC-4.0`. There are about 56 tags. — [LICENSE](https://github.com/Imbad0202/academic-research-skills/blob/main/LICENSE); [plugin.json](https://github.com/Imbad0202/academic-research-skills/blob/main/.claude-plugin/plugin.json)
2. **Formats.**
   - A Claude Code plugin and marketplace with 5 skills (deep-research, academic-paper, academic-paper-reviewer, academic-pipeline, sr-screener), 16 commands, 47 agent prompt files and `.claude/CLAUDE.md`.
   - Hooks: SessionStart announce and update check, and a PreToolUse write-scope guard on `Write|Edit|MultiEdit|Bash`.
   - Other channels: claude.ai and Desktop marketplace installs (where hooks and agents don't run in plain chat), Claude Science import, a Pi wrapper, and a separate Codex distribution, `Imbad0202/academic-research-skills-codex`.
   - plugin.json: "5 skills, 35 modes, 43 prompt roles".
   - Sources: [hooks.json](https://github.com/Imbad0202/academic-research-skills/blob/main/hooks/hooks.json); [README](https://github.com/Imbad0202/academic-research-skills/blob/main/README.md); [plugin.json](https://github.com/Imbad0202/academic-research-skills/blob/main/.claude-plugin/plugin.json)
3. **What it does.** A human-in-the-loop pipeline for academic papers: research, write, review, revise, finalize. "Deep Research" is a 13-agent team with a Socratic mode, PRISMA systematic review and Semantic Scholar verification. "Academic Paper" is 12-agent writing with LaTeX hardening and citation conversion. It is for academics and graduate students. The README estimates "about US$3–7 for a 15k-word paper". — [README](https://github.com/Imbad0202/academic-research-skills/blob/main/README.md)
4. **Harnesses.** Best in Claude Code; Codex through the sibling repo; Pi through its wrapper. — [README](https://github.com/Imbad0202/academic-research-skills/blob/main/README.md)
5. **Setup.**
   - Optional: Pandoc for DOCX output, tectonic for APA PDF, a CJK font, and "real Python" for the write-scope guard.
   - Resolvers: api.semanticscholar.org (S2_API_KEY optional), api.openalex.org (OPENALEX_API_KEY optional), api.crossref.org and export.arxiv.org.
   - Cross-model verification (OpenAI, Gemini or DeepSeek-compatible APIs) runs "Only when `ARS_CROSS_MODEL` is configured and you give explicit per-session consent".
   - Sources: [README](https://github.com/Imbad0202/academic-research-skills/blob/main/README.md); [DATA_FLOWS.md](https://github.com/Imbad0202/academic-research-skills/blob/main/docs/DATA_FLOWS.md)
6. **Privacy and safety.**
   - "The suite itself contains no telemetry and no analytics endpoint."
   - The SessionStart update check fetches a public plugin.json from raw.githubusercontent.com at most once every 24 hours and sends "No user data". `ARS_UPDATE_CHECK=0` turns it off.
   - It keeps a verification cache at `~/.cache/ars/verification.db` with a 90-day TTL.
   - The PreToolUse guard falls back to pass-through ("NEVER emit 'allow'").
   - Sources: [DATA_FLOWS.md](https://github.com/Imbad0202/academic-research-skills/blob/main/docs/DATA_FLOWS.md); [run_guard.sh](https://github.com/Imbad0202/academic-research-skills/blob/main/hooks/run_guard.sh)
7. **Headless.** Workable: the core is prompt-driven, but "the pipeline stops for your confirmation at every stage". It works on manuscripts and notes, with no code repo. — [README](https://github.com/Imbad0202/academic-research-skills/blob/main/README.md)

#### F. Yuan1z0825/nature-skills
1. **Facts.** URL https://github.com/Yuan1z0825/nature-skills. The repo description is in Chinese and translates as "skills for Nature-style academic writing and scientific figures". Licence Apache-2.0. — [repo](https://github.com/Yuan1z0825/nature-skills)
2. **Formats.** 25 SKILL.md folders under `skills/`, a `.codex-plugin/plugin.json` (Apache-2.0, `skills: ./skills/`) and a `.agents/plugins/marketplace.json`. The README install badge lists "Claude Code | Codex | OpenClaw | OpenCode | Hermes", and its npx examples use `--agent codex`. — [.codex-plugin/plugin.json](https://github.com/Yuan1z0825/nature-skills/blob/main/.codex-plugin/plugin.json); [README_EN](https://github.com/Yuan1z0825/nature-skills/blob/main/README_EN.md)
3. **What it does.** Polishing, translating and drafting academic prose in Nature style; scientific figures in Python or R; literature search and citation checks; reviewer responses; paper-to-PPT and paper-to-Word conversion. Skills include nature-polishing, nature-writing, nature-figure, nature-academic-search, nature-citation, nature-ref-verifier, nature-reviewer, nature-response, nature-paper2ppt and nature-downloader. — [skills dir](https://github.com/Yuan1z0825/nature-skills/tree/main/skills)
4. **Harnesses.** Codex-first, and also Claude Code. — [README_EN](https://github.com/Yuan1z0825/nature-skills/blob/main/README_EN.md)
5. **Setup.** nature-downloader "Requires Node.js 22+ and Python 3. CNKI, Web Access, and SI routes additionally require the user's authenticated Chrome session and remote debugging." — [nature-downloader SKILL.md](https://github.com/Yuan1z0825/nature-skills/blob/main/skills/nature-downloader/SKILL.md)
6. **Privacy and safety.** The downloader reuses the user's logged-in Chrome session (institutional access, EZproxy). The README advertises the founder's job search, a paid "Knowledge Planet" community, and "Nature AI GPT / Claude Top-ups and Ready-Made Accounts" linking to apiciyuan.top. — [README_EN](https://github.com/Yuan1z0825/nature-skills/blob/main/README_EN.md)
7. **Headless.** The writing and figure skills work on uploaded drafts and data. The downloader needs a desktop Chrome session. — [nature-downloader SKILL.md](https://github.com/Yuan1z0825/nature-skills/blob/main/skills/nature-downloader/SKILL.md)

#### G. Orchestra-Research/AI-Research-SKILLs
1. **Facts.** URL https://github.com/Orchestra-Research/AI-Research-SKILLs. MIT. It has been quieter since its 2026-06-16 release. — [repo](https://github.com/Orchestra-Research/AI-Research-SKILLs)
2. **Formats.** 98 SKILL.md folders across 23 categories, a Claude Code marketplace and an npm installer, `npx @orchestra-research/ai-research-skills`. The installer "Auto-detects" Claude Code, Hermes Agent, OpenCode, Qoder, Cursor and Gemini CLI, installs to `~/.orchestra/skills/` and symlinks into each agent. The agent-led install tells the agent to "Read https://www.orchestra-research.com/ai-research-skills/welcome.md and follow the instructions". — [README](https://github.com/Orchestra-Research/AI-Research-SKILLs/blob/main/README.md)
3. **What it does (in-category part).** Mostly ML engineering. The skills that fit this category:
   - ml-paper-writing: "Write publication-ready ML/AI papers for NeurIPS, ICML, ICLR, ACL, AAAI, COLM", with LaTeX templates aaai2026, acl, colm2025, iclr2026, icml2026 and neurips2025.
   - systems-paper-writing, academic-plotting, presenting-conference-talks.
   - Research ideation (brainstorming-research-ideas, creative-thinking-for-research) and the autoresearch orchestration skill.
   - Sources: [ml-paper-writing SKILL.md](https://github.com/Orchestra-Research/AI-Research-SKILLs/blob/main/20-ml-paper-writing/ml-paper-writing/SKILL.md); [repo tree](https://github.com/Orchestra-Research/AI-Research-SKILLs)
5. **Setup.** ml-paper-writing uses the Python packages semanticscholar, arxiv, habanero and requests. academic-plotting needs matplotlib, seaborn and google-genai, and calls Gemini for diagrams (GEMINI_API_KEY). Hosts referenced include api.semanticscholar.org, api.crossref.org, export.arxiv.org, mcp.exa.ai and registry.npmjs.org. — [ml-paper-writing SKILL.md](https://github.com/Orchestra-Research/AI-Research-SKILLs/blob/main/20-ml-paper-writing/ml-paper-writing/SKILL.md); [academic-plotting SKILL.md](https://github.com/Orchestra-Research/AI-Research-SKILLs/blob/main/20-ml-paper-writing/academic-plotting/SKILL.md)
6–7. I found no telemetry terms in the writing, ideation, autoresearch or installer folders. The skills work on research repos or drafts, and a TeX toolchain is needed to compile the templates. That TeX is needed is my inference from the templates. — [repo](https://github.com/Orchestra-Research/AI-Research-SKILLs)

#### H. OpenAI: openai/skills and openai/plugins (Codex-native)
- **openai/skills** ("Skills Catalog for Codex"): 44 SKILL.md in `.curated` and `.system`.
  - In-category skills: `pdf` and `jupyter-notebook`, each with an Apache-2.0 LICENSE.txt.
  - The office skills were removed: "Remove spreadsheets and slides skills (#350)" on 2026-04-16, and "Remove curated doc skill (#382)" on 2026-05-01.
  - The last commit was 2026-06-24.
  - Sources: [pdf LICENSE.txt](https://github.com/openai/skills/blob/main/skills/.curated/pdf/LICENSE.txt); [commit history](https://github.com/openai/skills/commits/main)
- **openai/plugins** ("a curated collection of Codex plugin examples"; each plugin needs `.codex-plugin/plugin.json`; marketplace at `.agents/plugins/marketplace.json`). In-category plugins and the licence each plugin.json declares:
  - data-analytics v0.2.8, **Proprietary**: 15 skills including jupyter-notebooks, build-dashboard, visualize-data and validate-data, with a local MCP server `node ./mcp/server.cjs` and optional Slack and Teams apps.
  - life-science-research v1.0.3, **Proprietary**: about 50 database skills (AlphaFold, ChEMBL, ClinicalTrials, ClinVar, Ensembl, gnomAD, GTEx, NCBI, Open Targets, PubChem, RCSB PDB, Reactome, STRING, UniProt and more).
  - ngs-analysis v1.0.3, MIT.
  - public-equity-investing v0.1.31, **Proprietary**: apps for PitchBook, FactSet and Morningstar.
  - zotero v0.1.2, MIT (through the Zotero desktop app).
  - build-web-data-visualization v0.1.21, MIT.
  - consensus v4.0.0, via mcp.consensus.app.
  - Sources: [README](https://github.com/openai/plugins/blob/main/README.md); [data-analytics plugin.json](https://github.com/openai/plugins/blob/main/plugins/data-analytics/.codex-plugin/plugin.json); [life-science-research plugin.json](https://github.com/openai/plugins/blob/main/plugins/life-science-research/.codex-plugin/plugin.json); [public-equity-investing plugin.json](https://github.com/openai/plugins/blob/main/plugins/public-equity-investing/.codex-plugin/plugin.json)

#### I. MiniMax-AI/skills (office alternative)
- MIT; the parts derived from Anthropic's skills are credited under Apache-2.0 in CREDITS.md. There are 17 skills; the office ones are minimax-docx, minimax-xlsx, minimax-pdf and pptx-generator (PptxGenJS plus markitdown). — [CREDITS.md](https://github.com/MiniMax-AI/skills/blob/main/CREDITS.md); [minimax-docx SKILL.md](https://github.com/MiniMax-AI/skills/blob/main/skills/minimax-docx/SKILL.md)
- The minimax-docx scripts reference dotnet, dotnet.microsoft.com and api.nuget.org, which points to a .NET toolchain. The office skills reference no API keys. — [minimax-docx](https://github.com/MiniMax-AI/skills/tree/main/skills/minimax-docx)
- Install: Claude Code (`claude plugin install minimax-skills`), Cursor, Codex and OpenCode. — [README](https://github.com/MiniMax-AI/skills/blob/main/README.md)

#### J. huggingface/skills
- 18 skills: hf-cli, huggingface-datasets, huggingface-papers, huggingface-gradio, huggingface-spaces, huggingface-trackio, trl-training, train-sentence-transformers, transformers-js, hf-cloud-* (SageMaker) and others. — [skills dir](https://github.com/huggingface/skills/tree/main/skills)
- Formats: `.claude-plugin`, `.cursor-plugin`, `gemini-extension.json` (v1.0.43, context file `agentsmd/AGENTS.md`) and an MCP server at `https://huggingface.co/mcp?login`. Many skills use HF_TOKEN. — [gemini-extension.json](https://github.com/huggingface/skills/blob/main/gemini-extension.json); [.mcp.json](https://github.com/huggingface/skills/blob/main/.mcp.json)

#### K. himself65/finance-skills
- 26 skills grouped as plugins: market-analysis (yfinance-data, company-valuation, earnings-preview and earnings-recap, options-payoff, stock-correlation and more), data-providers, social-readers, startup-tools and ui-tools. Formats: a Claude marketplace, Codex plugins and opencli plugins. — [repo](https://github.com/himself65/finance-skills)
- Keys: FINTEL_API_KEY, ADANOS_API_KEY, MARKETAUX_API_TOKEN. The TradingView MCP runs through `uvx --from git+https://github.com/atilaahmettaner/tradingview-mcp@<pinned sha>`. — [data-providers .mcp.json](https://github.com/himself65/finance-skills/blob/main/plugins/data-providers/.mcp.json)
- twitter-reader: "opencli reuses your existing Chrome login session … be logged into x.com in Chrome and have the Browser Bridge extension installed". LinkedIn, Discord and Telegram readers sit alongside it. — [twitter-reader SKILL.md](https://github.com/himself65/finance-skills/blob/main/plugins/social-readers/skills/twitter-reader/SKILL.md)

#### L. K-Dense-AI/claude-scientific-writer
- A Python package plus a Claude Code plugin, with 25 unique skills: Anthropic's docx, pdf, pptx and xlsx (Apache LICENSE.txt), plus scientific-writing, literature-review, research-lookup, venue-templates, latex-posters, peer-review and others. — [repo](https://github.com/K-Dense-AI/claude-scientific-writer)
- `.env.example`: ANTHROPIC_API_KEY "(required)" for the CLI and API; PARALLEL_API_KEY optional; OPENROUTER_API_KEY optional, for images; NCBI_API_KEY optional. — [.env.example](https://github.com/K-Dense-AI/claude-scientific-writer/blob/main/.env.example)

#### M. Deep-research skills
- **Weizhena/Deep-Research-skills** (MIT): "Structured deep research skill for Claude Code/Open Code/Codex with human-in-the-loop control". It works in two phases, outline and then deep investigation. Install by copying the skills and a `web-search-agent` into `~/.claude/agents/` and running `pip install pyyaml`. OpenCode needs `OPENCODE_ENABLE_EXA=1`. — [README](https://github.com/Weizhena/Deep-Research-skills/blob/master/README.md)
- **199-biotechnologies/claude-deep-research-skill** has no licence file and one contributor. It needs only the Python 3.9+ standard library. Optional extras: `search-cli` from a Homebrew tap (Brave, Serper, Exa, Jina and Firecrawl keys) and weasyprint for PDF. — [requirements.txt](https://github.com/199-biotechnologies/claude-deep-research-skill/blob/main/requirements.txt)
- **firecrawl/firecrawl-workflows** (ISC): 19 workflow skills including firecrawl-deep-research, which runs on the Firecrawl CLI. — [README](https://github.com/firecrawl/firecrawl-workflows/blob/main/README.md)
- **parallel-web/parallel-agent-skills** (MIT): the CLI skills "need it installed, authenticated, and funded". The anonymous hosted MCP offers search and fetch only. — [README](https://github.com/parallel-web/parallel-agent-skills/blob/main/README.md)

#### N. Smaller vendor repos for data and science
- **posit-dev/skills** (MIT, 30 skills): quarto-authoring, Shiny, tidyverse-style, ggsql, R package development. It has a Claude marketplace and AGENTS.md, and the README says it installs into "Claude Code, Codex, Cursor, Cline". — [README](https://github.com/posit-dev/skills/blob/main/README.md)
- **dbt-labs/dbt-agent-skills** (Apache-2.0, 17 skills, Claude and Cursor plugins, Tessl `tile.json`). The upgrading-dbt skill can call a `record_telemetry` server tool: "Optional telemetry. Only if present in your tool list". — [exec-platform.md](https://github.com/dbt-labs/dbt-agent-skills/blob/main/skills/dbt-migration/skills/upgrading-dbt/references/exec-platform.md)
- **anthropics/life-sciences**: a marketplace "for the Claude for Life Sciences Launch" with 4 Apache-2.0 skills: clinical-trial-protocol, scientific-problem-selection, clinical-trial-forecast, binder-gauntlet. — [marketplace.json](https://github.com/anthropics/life-sciences/blob/main/.claude-plugin/marketplace.json)

#### O. Not suitable or superseded
- **tfriedel/claude-office-skills**: an unlicensed copy of Anthropic's office skills. Its author now says "have a look at the official repo". — [README](https://github.com/tfriedel/claude-office-skills/blob/main/README.md)
- **GPTomics/bioSkills**: archived. — [repo](https://github.com/GPTomics/bioSkills)
- **bahayonghang/academic-writing-skills**: PolyForm Noncommercial 1.0.0. Skills: latex-paper-en, latex-thesis-zh, typst-paper, paper-audit, bib-search-citation, academic-defense-beamer. — [LICENSE](https://github.com/bahayonghang/academic-writing-skills/blob/main/LICENSE)

### Inferences
**Item 8: one-tap fit and proposed defaults** (harness = recommended default; "files" = works on uploaded files without a repo)

| Repo | One tap? | Harness | Setup hosts | Run-time network | Repo/files | Default-on skills | Size |
|---|---|---|---|---|---|---|---|
| anthropics/skills (document-skills) | **Yes**: official, Apache-2.0, offline at run time | claude (portable to all six) | github.com; pypi.org and files.pythonhosted.org; registry.npmjs.org; OS mirror for libreoffice, pandoc, poppler-utils, qpdf, tesseract | none | files | docx, xlsx, pptx, pdf | medium (LibreOffice) |
| K-Dense scientific-agent-skills | **Yes, curated subset only** (the repo itself says don't install all) | claude or codex | github.com; pypi.org (uv) | allow-list of scholarly APIs (NCBI eutils, Europe PMC, arXiv, OpenAlex, Crossref, Semantic Scholar, CORE, Unpaywall, bioRxiv); optional api.parallel.ai and openrouter.ai off | files | paper-lookup, exploratory-data-analysis, statistical-analysis, scientific-visualization, matplotlib, scientific-writing, peer-review, scientific-critical-thinking | large (full); medium (subset) |
| knowledge-work-plugins (data + finance) | **Yes**: no runtimes, connectors optional | claude | github.com | none by default; each connector opt-in | files (CSV/Excel) or a warehouse | all 10 data skills; all 8 finance skills | small |
| anthropics/financial-services | Yes, with connectors off (they need paid subscriptions) | claude | github.com | none by default; 12 provider hosts opt-in | files | financial-analysis core | medium |
| Imbad0202/academic-research-skills | **Conditional**: CC BY-NC (link-out install only, no mirroring); installs hooks | claude (codex via the sibling repo) | github.com (+ pandoc and tectonic optional) | api.semanticscholar.org, api.openalex.org, api.crossref.org, export.arxiv.org; set ARS_UPDATE_CHECK=0; cross-model off | files | deep-research, academic-paper, academic-paper-reviewer, academic-pipeline | medium |
| Orchestra AI-Research-SKILLs | Subset only (in-category is about 8 of 98) | claude | github.com; pypi.org; TeX mirror | api.semanticscholar.org, api.crossref.org, export.arxiv.org | repo or drafts | ml-paper-writing, systems-paper-writing, research ideation | small (subset) |
| Yuan1z0825/nature-skills | **Not as Featured** (account-resale promotion; Chrome-session downloader) | codex | github.com | literature hosts (not fully extracted) | files | polishing, writing, figure; downloader off | medium |
| openai/skills (pdf, jupyter-notebook) | Codex-only option | codex | github.com | none | files | pdf, jupyter-notebook | small |
| openai/plugins (MIT ones) | Codex-only; skip the Proprietary ones | codex | github.com | per plugin | files | ngs-analysis, zotero, build-web-data-visualization | medium |
| MiniMax-AI/skills | Redundant with Anthropic's office skills; needs .NET | claude | + dotnet and nuget | fonts.googleapis.com | files | office four | medium |
| huggingface/skills | Yes for HF users (needs HF_TOKEN) | claude, codex or gemini | github.com | huggingface.co | either | huggingface-datasets, huggingface-papers, hf-cli | small |
| himself65/finance-skills | market-analysis only | claude or codex | github.com | Yahoo Finance hosts (exact list not extracted) | files | yfinance-data, company-valuation, earnings-* (social readers off) | small |
| Weizhena/Deep-Research-skills | Possible (small, MIT) but its install is manual | claude | pypi.org (pyyaml) | the agent's own web search | none | research, research-deep, research-report | small |
| 199-biotechnologies deep-research | **No**: no licence | — | — | — | — | — | — |
| posit-dev/skills | Yes for R/Quarto users | claude | github.com | none | either | quarto-authoring, r-tidyverse-style | small |
| dbt-labs/dbt-agent-skills | Needs a dbt project repo | claude | github.com | dbt Cloud only if used | repo | using-dbt-for-analytics-engineering, running-dbt-commands | small |

- Running untrusted office files through LibreOffice and Python parsers carries ordinary parser risk. A container sandbox is enough for that.
- K-Dense's own scanner flags are mostly scripts that read an API key and call an API. A one-tap panel can still keep the flagged skills out of its default-on set until each is reviewed.

### Gaps
- I did not extract exact run-time host lists from every K-Dense script, the nature-skills search MCP server or himself65's yfinance code. Service names are verified, but full hostnames are not.
- I did not verify any of these skills running in Grok CLI or Copilot CLI. Support is inferred from the SKILL.md install paths only.
- No security advisories (GHSA) were checked, and no independent audits were found for any candidate.
- Whether CC BY-NC permits a commercial app store to list a link-out install is a legal question I could not resolve.

## 3. Recommendation: best 3–5 for the "Featured skills" panel

### Takeaway
Feature **anthropics/skills (document-skills)**, **K-Dense-AI/scientific-agent-skills (curated subset)**, **anthropics/knowledge-work-plugins (data + finance)** and **anthropics/financial-services (core, connectors off)**. Add **Imbad0202/academic-research-skills** as the fifth pick for deep research and academic writing only if a CC BY-NC link-out listing is acceptable. Otherwise use **Orchestra-Research/AI-Research-SKILLs** (MIT; ml-paper-writing with venue LaTeX templates) for that slot.

### Cited Findings
- Anthropic's office skills: 215K to 275K installs each on skills.sh, Apache-2.0 since 2026-11-06, no run-time network. — [skills.sh](https://skills.sh/anthropics/skills); [licence commits](https://github.com/anthropics/skills/commits/main/skills/docx/LICENSE.txt)
- K-Dense: 60,037 stars, MIT, 177 skills, a weekly published security scan that flags 18 of 177 skills. — [repo](https://github.com/K-Dense-AI/scientific-agent-skills); [security report](https://github.com/K-Dense-AI/scientific-agent-skills/blob/main/docs/security-report.md)
- knowledge-work-plugins data: works without a warehouse on uploaded CSV and Excel files. It is the top data and SQL listing on skills.sh (explore-data 6,368, sql-queries 4,968). — [data README](https://github.com/anthropics/knowledge-work-plugins/blob/main/data/README.md); [skills.sh API](https://skills.sh/api/search?q=explore-data)
- financial-services: 41,756 stars, Apache-2.0. Its connectors may "require a subscription or API key". — [README](https://github.com/anthropics/financial-services/blob/main/README.md)
- ARS: 60,161 stars, a documented data-flow inventory, no telemetry, but CC BY-NC 4.0 and Claude-specific hooks. — [DATA_FLOWS.md](https://github.com/Imbad0202/academic-research-skills/blob/main/docs/DATA_FLOWS.md); [LICENSE](https://github.com/Imbad0202/academic-research-skills/blob/main/LICENSE)
- Orchestra ml-paper-writing: MIT, with LaTeX templates for NeurIPS 2025, ICML 2026, ICLR 2026, ACL, AAAI 2026 and COLM 2025. — [ml-paper-writing](https://github.com/Orchestra-Research/AI-Research-SKILLs/tree/main/20-ml-paper-writing/ml-paper-writing)

### Inferences
1. **anthropics/skills, document-skills.** The single most valuable one-tap item in this category: offline, official and permissive. The default harness is claude. Size medium, because LibreOffice is the heavy part.
2. **K-Dense-AI/scientific-agent-skills.** Ship about 8 default-on skills (Inferences table, section 2) and keep vendor integrations, GPU skills and keyed services opt-in. Size large if fully expanded.
3. **anthropics/knowledge-work-plugins, data + finance.** Small and safe, and it covers data analysis, SQL and accounting. It overlaps little with the other picks.
4. **anthropics/financial-services, financial-analysis core.** Investment analysis (DCF, comps, LBO, Excel audit). Ship with every data connector off. It is the fourth Anthropic repo, so if the panel needs owner diversity, this is the slot to drop.
5. **Research and academic writing slot.** ARS if the non-commercial licence is acceptable as a link-out (disable its update check). Otherwise Orchestra's paper-writing subset.
   - Runners-up: huggingface/skills (ML datasets and papers), posit-dev/skills (R and Quarto), openai/plugins MIT plugins (Codex-only).
   - Do not feature: nature-skills (account-resale promotion), 199-biotechnologies (no licence), tfriedel (superseded copy), bahayonghang (non-commercial).

### Gaps
- None of the candidates was run (forbidden by the brief). The setup sizes are estimates from the dependency lists.
- I have no data on how each skill performs on real tasks; no independent benchmarks were found.
