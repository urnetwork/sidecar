# Evidence for question 3: how coding agents find and reference files

Part A holds paper quotes checked against each PDF on 2026-12-07 (page numbers as in each factury note). Part B is the practice evidence (official docs, source code, engineering posts) gathered the same day, with its own conflicts and "could not confirm" lists. Abstract-only papers are listed at the end of Part A and are not filed.

# Part A: papers

## Agentless (Xia, Deng, Dunn and Zhang, arXiv 2407.01489v2) — note agentless-2407.01489.md

Link: https://arxiv.org/abs/2407.01489 ; read: https://arxiv.org/pdf/2407.01489v2 (CC BY 4.0)

- "Agentless is able to achieve both the highest performance (32.00%, 96 correct fixes) and low cost ($0.70) compared with all existing open-source software agents" (p. 1)
- "A GENTLESS constructs a concise representation of the repository's file and directory structure, similar to the Linux tree command." ... "The repository structure format provides the necessary file paths alongside the neighboring file names to maintain organizational information in the original codebase." (p. 6)
- "To compliment the prompting-based localization (using file names only), A GENTLESS also uses a simple embedding-based retrieval method" ... "A GENTLESS first filters out irrelevant folders." (p. 6)
- "For each issue, we first localize to the top three suspicious files" ... "text-embedding-3-small [73] model to compute the embedding with chunk size of 512" (p. 9)
- Table 2, file level, "Contains GT" / LoC / Avg. $: prompting-based 78.67% / 3,221 / $0.02; embedding-based without irrelevant filtering 67.67% / 3,388 / $0.05; with filtering 70.33% / 3,622 / $0.04; combined 81.67% / 3,424 / $0.06 (p. 12)
- "using the prompting-based or the embedding-based retrieval method alone can locate the ground truth file in 78.7% and 67.7% of cases respectively. This can be further improved by combining them to obtain 81.7% correct file l[ocalization]" (p. 13)

## LocAgent (Chen et al., arXiv 2503.09089v2) — note locagent-2503.09089.md

Link: https://arxiv.org/abs/2503.09089 ; read: https://arxiv.org/pdf/2503.09089v2 (CC BY 4.0)

- Index hierarchy: "(1) We build an entity ID index as a unique identifier for each node using its fully qualified name. For example, a function calculate_sum in the MathUtils class located in src/utils.py would be represented as: src/utils.py:MathUtils.calculate_sum. (2) We construct a global dictionary to map the entity name (e.g., calculate_sum) to all nodes that share the same name. (3) We index entity IDs through an inverted index (i.e., BM25) to handle keyword searches that don't exactly match the IDs or names of entities. (4) For cases where input keywords aren't part of the entities' IDs ... we build an inverted index that maps code chunk(s) to each entity" (p. 5)
- "The indexing process typically takes only a few seconds per codebase" (p. 2)
- "Dense retrieval methods require maintaining and continuously updating vector representations of the entire codebase" (p. 2)
- Table 4 (SWE-bench Lite, 274 examples), file Acc@1 / Acc@3 / Acc@5: BM25 38.69 / 51.82 / 61.68; CodeRankEmbed 52.55 / 77.74 / 84.67; Agentless (Claude-3.5) 72.63 / 79.20 / 79.56; SWE-agent (Claude-3.5) 77.37 / 87.23 / 90.15; OpenHands (Claude-3.5) 76.28 / 89.78 / 90.15; LocAgent Qwen2.5-7B(ft) 70.80 / 84.67 / 88.32; Qwen2.5-32B(ft) 75.91 / 90.51 / 92.70; Claude-3.5 77.74 / 91.97 / 94.16 (p. 8)
- Table 6 ablation (file Acc@5, Qwen2.5-7B(ft)): ours 88.32; w/o TraverseGraph 86.13; w/o RetrieveEntity 87.59; w/o SearchEntity 68.98; w/o BM25 index 75.18 (p. 9)
- Table 5 cost per example: Claude-3.5 $0.66; Qwen2.5-7B(ft) $0.05; Qwen2.5-32B(ft) $0.09 (p. 9)
- "Agentless performs even worse than retrieval-based methods when exploration beyond the query is needed (hop ≥ 0) due to its simplistic localization process and limited view focused only on the repository structure." (p. 9)

## How Much Do Structural Tools Help Small Coding Agents? (Bellam, arXiv 2610.33958v3) — note structural-tools-small-agents-2610.33958.md

Link: https://arxiv.org/abs/2610.33958 ; read: https://arxiv.org/pdf/2610.33958v3 (CC BY 4.0)

- Setup: "Nine open-weight models (Qwen3 0.6B to 32B, Gemma 4 E2B to 12B) run one fixed localization harness on 500 held-out SWE-bench tasks under four tool sets (grep only; plus embedding search; plus code-graph tools; both) and a placebo arm whose structural tools return random entities, with five sampled seeds per condition: 170,500 episodes" (abstract, p. 1)
- "The full tool set raises canonical function Acc@10 by +0.058 (Qwen3-0.6B), +0.077 (1.7B), +0.101 (4B), +0.068 (8B) and +0.073 (14B), and by +0.081 and +0.066 for Gemma 4 E2B and E4B. Qwen3-32B gains +0.026 [+0.007, +0.045], a near miss" (p. 4)
- "For models up to 14B the structural tools are worth six to ten points of canonical function Acc@10, and 13 to 18 points of file Acc@5 for Qwen3 up to 8B, with fewer steps and seconds per episode than grep alone at 1.7B to 8B. For a 32B model they are worth two to three points in a harness where it already searches well and ten points in a harness where it does not." (p. 8)
- "The embedding index, not the code graph, accounts for the benefit, and a 4B model with tools does not reach a 32B model without them." (p. 1)
- "Grep-only episodes of small Qwen3 models rarely produce a valid location string: the share of episodes with at least one valid entry is 0.07 (G) against 0.32 (ET) at 0.6B, 0.35 against 0.70 at 1.7B and 0.44 against 0.83 at 4B." (p. 6)
- "Normalised by headroom, the conversion of a shown answer is 0.09 at 1.7B, 0.24 at 4B and 0.40 at 32B" (p. 7)
- "The practitioner's question is not 'does my model need tools' but 'how often does my model find the code without them'" (p. 8)

## Embeddings vs. Grep (Xue et al., arXiv 2611.20455v1) — note embeddings-vs-grep-2611.20455.md

Link: https://arxiv.org/abs/2611.20455 ; read: https://arxiv.org/pdf/2611.20455v1 (CC BY 4.0)

- "REPOPREMIUM-CORE holds 1,265 queries over 10,200 indexed files (from 35 to 2,752 per repository" (p. 3)
- "Against whole-file BM25 the curated premium nearly vanishes (+0.121 → +0.034), and the raw premiums shrink by a third to over a half. Counting test files as relevant inflates it again. What survives is mostly wider coverage." (p. 6)
- "With BM25 over whole files in both arms, generation adds 0.11–0.19 nDCG@10 to BM25, and generate-then-grep is never behind the canonical encoder." (p. 6)
- "When the encoder embeds the expanded query, it gains +0.03 to +0.07, against +0.12 to +0.21 for BM25" ... "Identifiers, APIs and error terms alone close the premium; prose search phrases do not" (p. 6)
- "BM25 strictly beats dense retrieval on 24% of CUR-PRE and 21% of RAW-POST queries" ... "All reach AUROC 0.47–0.54" (p. 8)
- Guidelines: "G2 Keep dense retrieval and fuse it with whole-file BM25; per-query routing did not beat the fusion. If the caller is an agent, spend on the model before the search endpoint. G3 When a query lacks the code's vocabulary, add LLM-written anchors before searching." (p. 8)

## SWE-agent (Yang et al., NeurIPS 2024; arXiv 2405.15793v3) — note swe-agent-2405.15793.md (used again)

Link: https://arxiv.org/abs/2405.15793 ; read: the factury copy, swe-agent-2405.15793.pdf (CC BY 4.0)

- "We introduce the special commands find_file, search_file, and search_dir, which output a summary of search results when searching for filenames and strings within files or directories." ... "The search commands return at most 50 results for each search query; if a search exceeds this number, we do not report the results and instead suggest that the agent write a more specific query." (pp. 3 to 4)
- "when given a large number of search results, agents tend to look through every match exhaustively, calling next until each result has been inspected. This inefficient behavior can exhaust an agent's cost budget or context window, leading to even worse performance than the not having additional search tools at all (15.7%↓ 2.3 for No search vs. 12.0%↓ 6.0 with Iterative search)." (p. 6; summarized search, the default, 18.0%)
- "Some exploration patterns (e.g., chains of cd, ls, cat) are extremely inefficient. grep or find look ups can perform better but occasionally produce many lines of irrelevant results." (p. 5)
- "an agent will start with a broad, directory-level keyword search, before then zooming into specific files and lines." (pp. 7 to 8)

## Linking E-Mails and Source Code Artifacts (Bacchelli, Lanza and Robbes, ICSE 2010) — note linking-emails-code-2010.md

Links: https://doi.org/10.1145/1806799.1806855 ; read: http://web.archive.org/web/20260308091452/http://sback.it/publications/icse2010.pdf (PDF pages; p. 1 = proceedings p. 375)

- "F-measure ranges are: 0.24–0.63 for regular expressions (choosing the regular expression according to the language of the system); 0.14–0.33 for VSM with tf-idf; and 0.14–0.53 for LSI." ... "the lightweight methods based on regular expressions outperform information retrieval approaches consistently. Indeed, authors of e-mails often mention source code entities by name, hence the benefit of accounting for indirect references (the higher recall of LSI and VSM), is offset by their sensibility to noise (much lower precision)." (p. 8)
- "We obtained a lower precision with Freenet and JMeter, because they have a higher number of class names that are dictionary words (e.g., Node or Client for Freenet, Cut or Copy for JMeter)." (p. 5)
- "since e-mails can discuss about entities without ever mentioning their names, these methods cannot reach a recall value of 1." (p. 6)
- "Lightweight methods do not require a pre-processing of the corpus ... however their efficiency is inversely proportional to the number of documents. To make them more efficient, one would need to build a specialized index on the corpus." (p. 6)
- "The best approach to link email and source code is using regular expressions, while being careful that these are tailored to the programming language in use." (p. 9)
- Benchmark: 51% of messages read by two annotators; "A complete agreement was reached on 92% of these messages" (p. 4)

## Abstract-only items (not checked against a PDF, not filed)

- "Deep Agentic Search for Repository-Level Code Question Answering: An Empirical Study" (arXiv 2608.01507, August 2026), https://arxiv.org/abs/2608.01507. Abstract: "Semantic search answered 65.2% of questions correctly against 46.2% for deep agentic search, and it produced each correct answer at less than half the cost." ... "the single largest share of its failures, 41.8%, occurred at the hand-off between the planner and its sub-agent, and these were usually silent".
- ContextBench (arXiv 2602.05892, February 2026), https://arxiv.org/abs/2602.05892: "sophisticated agent scaffolding yields only marginal gains in context retrieval" (abstract, quoted in Part B).
- SweRank (arXiv 2505.07849), CoSIL (arXiv 2503.22424) and OrcaLoca (arXiv 2502.00350): issue-localization methods (retrieve-and-rerank; graph search; agent) reported state of the art on SWE-bench Lite by their authors; seen in search results only.

# Part B: practice (official docs, source code and engineering posts, fetched 2026-12-07)

# How coding agents find and reference files: practice as of December 2026

Collected 2026-12-07 from official docs, source code at pinned commits, and the tool makers' own posts. Quotes are exact; where I removed markdown link syntax inside a quote, the words are unchanged. "Vendor claim" marks numbers a company published about its own product. Unless a bullet says otherwise, every number was measured by the company that published it.

---

## 1. Claude Code (Anthropic)

### @-mentions: what they insert
Pages: https://code.claude.com/docs/en/common-workflows (section "Reference files and directories"), https://code.claude.com/docs/en/tools-reference, https://code.claude.com/docs/en/mcp, https://code.claude.com/docs/en/env-vars. The pages are undated; they cite releases up to v2.1.319.

- What @ is for — "Use @ to quickly include files or directories without waiting for Claude to read them." — https://code.claude.com/docs/en/common-workflows
- A file mention inlines the content, up to a limit of **25,000 tokens** or **256 KB** — "This includes the content of the file in the conversation when it fits the Read tool's token limit, 25,000 tokens by default. A text file larger than 256KB isn't included." — https://code.claude.com/docs/en/common-workflows
- A directory mention inserts a listing, not the files — "Directory references show file listings, not contents" — https://code.claude.com/docs/en/common-workflows
- A mention also loads CLAUDE.md files from the file's directory and its parents — "@ file references add `CLAUDE.md` in the file's directory and parent directories to context" — https://code.claude.com/docs/en/common-workflows
- Paths and the picker — "File paths can be relative or absolute" / "Type `@` to open a path suggestion menu, then press Enter or Tab to accept the highlighted path and Enter again to send the message" — https://code.claude.com/docs/en/common-workflows
- An @ include makes no tool call, so PreToolUse hooks don't run — "Your PreToolUse hooks don't run when Claude Code includes a file you reference with `@`, because it makes no tool call." A Read deny rule still blocks the include: "Claude Code doesn't include a file that the rule matches." — https://code.claude.com/docs/en/common-workflows
- Option to send paths only (v2.1.299+) — "Claude then receives the paths you referenced with a note to read them using its file tools. The variable requires Claude Code v2.1.299 or later, and Claude Code ignores it in project and local settings." (the variable is `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1`) — https://code.claude.com/docs/en/common-workflows
- A mentioned file that Read refuses (binary types) arrives as a path only — "If you `@`-mention a file that Read refuses, Claude receives the file's path but not its contents." — https://code.claude.com/docs/en/tools-reference
- Files are not cached between reads — "Claude reads files fresh on each tool call, so it sees edits you make in another application the next time it reads that file." — https://code.claude.com/docs/en/common-workflows
- MCP resources work through the same @ menu — "MCP servers can expose resources that you can reference using @ mentions, similar to how you reference files. With `claude -p`, a resource mention stays plain text." / "Type `@` in your prompt to see available resources from all connected MCP servers. Resources appear alongside files in the autocomplete menu." / "Use the format `@server:protocol://resource/path` to reference a resource" / "Resources are automatically fetched and included as attachments when referenced" / "Resource paths are fuzzy-searchable in the @ mention autocomplete" — https://code.claude.com/docs/en/mcp
- The docs' example of an MCP mention — "Show me the data from @github:repos/owner/repo/issues" — https://code.claude.com/docs/en/common-workflows

### The @ file picker
Page: https://code.claude.com/docs/en/settings-reference (entries `fileSuggestion` and `respectGitignore`)

- The built-in picker walks the filesystem; you can replace it with your own command — "Run your own command to supply `@` file path autocomplete instead of the built-in file suggestion. The built-in suggestion uses fast filesystem traversal; a large monorepo may do better with project-specific indexing such as a pre-built file index." — https://code.claude.com/docs/en/settings-reference#filesuggestion
- Command contract: **5-second** timeout, a JSON query on stdin, at most **15** results shown — "Claude Code runs the command with the same environment variables as hooks, including `CLAUDE_PROJECT_DIR`, and stops waiting after five seconds. The command receives JSON on stdin with a `query` field holding what you've typed so far:" (example `{"query": "src/comp"}`) / "Print newline-separated file paths to stdout. Claude Code shows at most 15:" — https://code.claude.com/docs/en/settings-reference#filesuggestion
- Config shape — `{"fileSuggestion": {"type": "command", "command": "~/.claude/file-suggestion.sh"}}`. The type is "object with `type`, always `"command"`, and `command`, the shell command to run". — https://code.claude.com/docs/en/settings-reference#filesuggestion
- .gitignore handling in the picker, **default true** — "Control whether the `@` file picker leaves out files that match `.gitignore` patterns. Appears in `/config` as **Respect .gitignore in file picker**." — https://code.claude.com/docs/en/settings-reference#respectgitignore
- The picker and the Glob tool have separate ignore settings — "Does not affect `@` file autocomplete, which has its own `respectGitignore` setting" (from the `CLAUDE_CODE_GLOB_NO_IGNORE` row) — https://code.claude.com/docs/en/env-vars
- Cross-session suggestions in the same menu (v2.1.232+) — "when you type at least one letter after the `@`, Claude Code also suggests your other live sessions on this machine" — https://code.claude.com/docs/en/interactive-mode

### Glob, Grep and Read (search tools)
Page: https://code.claude.com/docs/en/tools-reference

- **Change by late 2026:** Glob and Grep are not in the default tool set on macOS, Linux or WSL. Claude runs `find` and `grep` through Bash instead, and those are embedded **bfs** and **ugrep** — "On Windows, it's part of the default tool set. On macOS, Linux, and WSL, Claude Code leaves Glob and Grep out of the default tool set, and Claude searches with `find` and `grep` through the Bash tool instead. In Claude's shell those two commands run embedded versions of `bfs` and `ugrep`, and the searches reach your hooks and permission rules as `Bash` calls." — https://code.claude.com/docs/en/tools-reference#glob-tool-behavior
  - Observed in this research session: a `grep -o -E` command run through Claude Code's Bash tool failed with "ugrep: error: error at position 769 ... exceeds complexity limits". So `grep` in that shell really is ugrep.
  - The tools return in specific cases: `--tools`/`--allowedTools` name them, Bash is denied, a subagent lists them without Bash, or Code Mode is on.
- Glob sorts by **modification time** and caps at **100** files — "Results are sorted by modification time and capped at 100 files. If the cap is hit, Claude sees a truncation flag in the result and can narrow the pattern." — https://code.claude.com/docs/en/tools-reference#glob-patterns-and-results
- Glob ignores .gitignore by default (the opposite of Grep) — "Glob doesn't respect `.gitignore` by default, so it finds gitignored files alongside tracked ones. This differs from Grep, which skips gitignored files. To make Glob respect `.gitignore`, set `CLAUDE_CODE_GLOB_NO_IGNORE=false` before launching Claude Code." — https://code.claude.com/docs/en/tools-reference
- Grep runs on ripgrep — "Grep is built on ripgrep and uses ripgrep's regex syntax, not POSIX grep." — https://code.claude.com/docs/en/tools-reference#grep-tool-behavior
- Grep's default output is paths only — "`files_with_matches`: file paths only, no line content. This is the default." The other modes are `content` and `count`; the parameters are `head_limit`, `offset`, `glob`, `type` and `multiline`. — https://code.claude.com/docs/en/tools-reference#grep-tool-behavior
- Grep skips gitignored files — "Grep respects `.gitignore`, so gitignored files are skipped. To search a gitignored file, Claude passes its path directly." — https://code.claude.com/docs/en/tools-reference
- Before v2.1.208, a bad regex looked like zero results — "Before v2.1.208, Claude Code reported a rejected input as `No files found` instead of an error, even when the searched-for text existed in the target files." — https://code.claude.com/docs/en/tools-reference
- The bundled rg can be swapped for the system one — "Set to `0` to use system-installed `rg` instead of `rg` included with Claude Code" (`USE_BUILTIN_RIPGREP`) — https://code.claude.com/docs/en/env-vars ; `sandbox.ripgrep`: "Use your own ripgrep binary inside the sandbox" — https://code.claude.com/docs/en/settings-reference
- Read limits: **25,000 tokens** per call and **256 KB** for a whole file, read in pages after that; `allow_large` arrived in v2.1.296 — "By default one call returns at most 25,000 tokens, or the value you set in `CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS`, and refuses a whole file over 256 KB, so Claude reads a larger file in pages with `offset` and `limit`. On Claude Code v2.1.296 or later it can instead read the whole file, or a long line range, in one call by setting `allow_large: true` when it needs to" — https://code.claude.com/docs/en/tools-reference#large-files
- Read takes files only — "Read only reads files, not directories. Claude lists directory contents with a shell command such as `ls`." — https://code.claude.com/docs/en/tools-reference
- Directions for finding files — "Install a code intelligence plugin for your language to give Claude precise "go to definition" and "find references" navigation" (an LSP tool is also listed) — https://code.claude.com/docs/en/common-workflows

### Why Anthropic chose agentic search over RAG or a vector index
- Comment from the Claude Code team on Hacker News, **2025-02-24** (account `bcherny`) — "Right -- Claude Code doesn't use RAG currently. In our testing we found that agentic search out-performed RAG for the kinds of things people use Code for." — https://news.ycombinator.com/item?id=43164253
- Latent Space podcast. The page is dated May 7, 2025; Boris Cherny (Claude Code lead) and Cat Wu (PM) speak at [00:45:30]–[00:46:20] — https://www.latent.space/p/claude-code
  - Early versions used RAG with Voyage embeddings — "And originally, we tried very, very early versions of Claude actually used RAG. So we, like, indexed the code base, and I think we were just using Voyage. So, you know, just off-the-shelf RAG, and that worked pretty well."
  - Result: a qualitative "by a lot", based mostly on "vibes" — "And eventually, we landed on just agentic search as the way to do stuff. And there were two big reasons, maybe three big reasons. So one is it outperformed everything. By a lot. By a lot. And this was surprising." Asked "In what benchmark?", he answered: "This was just vibes, so internal vibes. There's some internal benchmarks also, but mostly vibes. It just felt better." **No numbers were given.**
  - The method — "Just using regular code searching, you know, glob, grep, just regular code search."
  - Reasons 2 and 3 were staleness and security — "there was this whole, like, indexing step that you have to do for RAG. And there's a lot of complexity that comes with that because the code drifts out of sync. And then there's security issues because this index has to live somewhere."
  - The tradeoff, stated outright — "You know, even for our code base, it's very sensitive. So we're kind of, we don't want to upload it to a third-party thing. It could be a first-party thing. But then we still have this out-of-sync issue. And agentic search just sidesteps all of that. So essentially, at the cost of latency and tokens, you now have really awesome search without security downsides."
- Anthropic Engineering, "Effective context engineering for AI agents", **Sep 29, 2025** (Applied AI team) — https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents
  - "Claude Code is an agent that employs this hybrid model: CLAUDE.md files are naively dropped into context up front, while primitives like glob and grep allow it to navigate its environment and retrieve files just-in-time, effectively bypassing the issues of stale indexing and complex syntax trees."
  - "Rather than pre-processing all relevant data up front, agents built with the “just in time” approach maintain lightweight identifiers (file paths, stored queries, web links, etc.) and use these references to dynamically load data into context at runtime using tools."
  - Paths themselves carry signal — "To an agent operating in a file system, the presence of a file named test_utils.py in a tests folder implies a different purpose than a file with the same name located in src/core_logic/" / "Folder hierarchies, naming conventions, and timestamps all provide important signals that help both humans and agents understand how and when to utilize information."
  - The baseline it argues against — "Today, many AI-native applications employ some form of embedding-based pre-inference time retrieval to surface important context for the agent to reason over."
- Anthropic Engineering, "Building agents with the Claude Agent SDK" (`datePublished` 2025-09-29) — https://www.anthropic.com/engineering/building-agents-with-the-claude-agent-sdk
  - "Semantic search is usually faster than agentic search, but less accurate, more difficult to maintain, and less transparent."
  - "It involves ‘chunking’ the relevant context, embedding these chunks as vectors, and then searching for concepts by querying those vectors."
  - "Given its limitations, we suggest starting with agentic search, and only adding semantic search if you need faster results or more variations."
  - "When Claude encounters large files, like logs or user-uploaded files, it will decide which way to load these into its context by using bash scripts like grep and tail."
  - "In essence, the folder and file structure of an agent becomes a form of context engineering."

---

## 2. OpenAI Codex CLI

Source: https://github.com/openai/codex at commit `df0654213864c75c8f8ab10451bbcd01b608af58` (2026-11-26, "Fix Unicode highlighting in fuzzy file search (#64214)"), the latest commit touching `codex-rs/file-search`.

- The crate is `codex-file-search` (lib `codex_file_search`). Its dependencies include `ignore`, `nucleo`, `crossbeam-channel` and `unicode-segmentation`. — https://raw.githubusercontent.com/openai/codex/df0654213864c75c8f8ab10451bbcd01b608af58/codex-rs/file-search/Cargo.toml
- Walker and matcher, from the README — "Fast fuzzy file search tool for Codex." / "Uses <https://crates.io/crates/ignore> under the hood (which is what `ripgrep` uses) to traverse a directory (while honoring `.gitignore`, etc.) to produce the list of files to search and then uses <https://crates.io/crates/nucleo-matcher> to fuzzy-match the user supplied `PATTERN` against the corpus." — https://raw.githubusercontent.com/openai/codex/df0654213864c75c8f8ab10451bbcd01b608af58/codex-rs/file-search/README.md
  - Minor mismatch: the README names `nucleo-matcher`, but Cargo.toml depends on `nucleo`, the higher-level crate built on nucleo-matcher. lib.rs uses `nucleo::Nucleo`, `Injector`, and `Config::DEFAULT.match_paths()`.
- Library defaults: **limit 20, threads 2, respect_gitignore true** (`FileSearchOptions::default()`) — https://raw.githubusercontent.com/openai/codex/df0654213864c75c8f8ab10451bbcd01b608af58/codex-rs/file-search/src/lib.rs
- Walker settings: hidden files included, symlinks followed, gitignore applied only inside a git repo — code comments read "// Allow hidden entries." (`.hidden(false)`), "// Follow symlinks to search their contents." (`.follow_links(true)`), `.require_git(true)`, then `build_parallel()` — lib.rs (same URL)
- Why `require_git(true)` — "The walker uses `require_git(true)` to match git's own ignore semantics: git never reads `.gitignore` files from directories above the repository root. Without this flag, the `ignore` crate reads `.gitignore` files from *all* ancestor directories—a deliberate divergence from git intended for non-git use cases—allowing a broad parent ignore (e.g. `~/.gitignore` containing `*`) to silently suppress every file in the walk." — lib.rs
- Turning gitignore off — "When disabled, the walker turns off `.gitignore`, git-global/exclude rules, `.ignore`, and parent-directory ignore scanning." — lib.rs
- Ranking — "Sort matches in-place by descending score, then ascending path." The worker checks for cancellation every **1024** entries (`const CHECK_INTERVAL: usize = 1024;`). The test helper `create_pattern` uses `CaseMatching::Ignore`, `Normalization::Smart` and `AtomKind::Fuzzy`. — lib.rs
- Thread count is an I/O choice: **2 threads** in the CLI (limit 64) — "While it is common to default to the number of logical CPUs when creating a thread pool, empirically, the I/O of the filetree traversal offers limited parallelism and is the bottleneck, so using a smaller number of threads is more efficient. (Empirically, using more than 2 threads doesn't seem to provide much benefit.)" The `--limit` default is `"64"` and `--threads` is `"2"`. — https://raw.githubusercontent.com/openai/codex/df0654213864c75c8f8ab10451bbcd01b608af58/codex-rs/file-search/src/cli.rs
- In the TUI composer, @ runs one live session updated on every keystroke — "Session-based orchestration for `@` file searches." / "`ChatComposer` publishes every change of the `@token` as `AppEvent::StartFileSearch(query)`. This manager owns a single `codex-file-search` session for the current search root, updates the query on every keystroke, and drops the session when the query becomes empty." The session uses `..Default::default()` (limit 20, 2 threads); the popup shows `MAX_POPUP_ROWS = 8`. — https://raw.githubusercontent.com/openai/codex/df0654213864c75c8f8ab10451bbcd01b608af58/codex-rs/tui/src/file_search.rs and .../tui/src/bottom_pane/popup_consts.rs
- The app server (IDE clients) uses **50 matches and up to 12 threads** — `const MATCH_LIMIT: usize = 50;` `const MAX_THREADS: usize = 12;` `let threads = cores.min(MAX_THREADS);` — https://raw.githubusercontent.com/openai/codex/df0654213864c75c8f8ab10451bbcd01b608af58/codex-rs/app-server/src/fuzzy_file_search.rs
- Picking a file inserts the path as text, not the contents. Images are attached — "Replace the active `@token` (the one under the cursor) with `path`." / "If the path contains whitespace, wrap it in double quotes so the local prompt arg parser treats it as a single argument." An image path that is a file is attached with `attach_image` (`if Self::is_image_path(selected_path) && full_path.is_file()`). — https://raw.githubusercontent.com/openai/codex/df0654213864c75c8f8ab10451bbcd01b608af58/codex-rs/tui/src/bottom_pane/chat_composer.rs
- The agent itself finds files with `rg` in the shell; the system prompt says so — "When searching for text or files, prefer using `rg` or `rg --files` respectively because `rg` is much faster than alternatives like `grep`. (If the `rg` command is not found, then use alternatives.)" (line 5 of `gpt-5.2-codex_prompt.md`, line 250 of `gpt_5_2_prompt.md`) — https://raw.githubusercontent.com/openai/codex/df0654213864c75c8f8ab10451bbcd01b608af58/codex-rs/core/gpt-5.2-codex_prompt.md
- Parallel reads — "Parallelize tool calls whenever possible - especially file reads, such as `cat`, `rg`, `sed`, `ls`, `git show`, `nl`, `wc`." — https://raw.githubusercontent.com/openai/codex/df0654213864c75c8f8ab10451bbcd01b608af58/codex-rs/core/gpt_5_2_prompt.md

---

## 3. Cursor (now "Grok Build")

**Flag:** as of 2026-12-07, cursor.com pages carry the banner "Cursor is now Grok Build →". `https://cursor.com/llms.txt` begins "# SpaceXSI Docs", described as "Official SpaceXSI (xAI) developer documentation at https://docs.grok.com". The old doc URLs `cursor.com/docs/context/{codebase-indexing,semantic-search,mentions}.md` now return a docs.grok.com "404 — Page not found". The product docs below come from docs.grok.com and from cursor.com/docs pages that still resolve.

### @ context
- What @ can reference — "Type `@` in the chat input to attach specific context to your conversation." / "**Files & Folders**: `@auth.ts` or `@src/components/` to include files or folders (type `/` after selecting a folder to navigate deeper)". Other types are `@Terminals`, `@Chats`, `@Commit (Diff of Working State)`, `@Branch (Diff with Main)` and `@Browser`. — https://docs.grok.com/build/agents-window/help/customization/context.md
- @ is optional; the agent searches on its own — "If you're not sure which files matter, skip it—Agent finds relevant files through its own search." — same URL
- `.cursorignore` blocks Agent, Tab and @ mentions, but not the terminal or MCP tools — "The terminal and MCP server tools used by Agent cannot block access to code governed by `.cursorignore`" / "Grok Build automatically ignores files in `.gitignore` and the default ignore list below." / "`.cursorignore` and `.cursorindexingignore` are Agents Window features. The Terminal UI has no equivalent and does not read either file" — https://docs.grok.com/build/agents-window/reference/ignore-file.md

### Agent search tools (current docs)
- Instant Grep is a local index — "Grok Build ships with Instant Grep, a custom search engine that outperforms `ripgrep` on large codebases. It runs automatically; no configuration needed." / "Instant Grep builds and queries its index on your machine. Grok Build does not upload file paths or code to build a search index, and it does not store embeddings of your codebase for search." — https://cursor.com/docs/agent/tools/search.md
- Explore subagent — "Agent can spawn an Explore subagent that runs in its own context window with a faster model. It executes many parallel searches without bloating the main conversation, returning only the relevant findings." — same URL
- Search by meaning still exists alongside grep — "When you don't know the exact symbol or text, Agent can search your codebase by meaning. It combines this with grep to find relevant files and trace exact references." / "Notice how the first tool call is "Search codebase." Agent finds relevant files, then follows up with grep to fill in the details." — https://docs.grok.com/build/agents-window/learn/understanding-your-codebase.md
- **Conflict or ambiguity:** the search page says the product "does not store embeddings of your codebase for search", yet the learn page describes searching "by meaning", and the Jan 2026 blog (below) describes server-side embeddings with Merkle-tree sync. The sentence may refer only to Instant Grep; the docs don't say.

### Measured: semantic search vs grep-only (blog, Nov 6, 2025; Stefan Heule, Emily Jia and Naman Jain) — https://cursor.com/blog/semsearch
All numbers are vendor-measured.
- Offline: **+12.5%** average answer accuracy, **6.5%–23.5%** depending on model — "While you could rely exclusively on grep and similar command-line tools for search, we've found that semantic search significantly improves agent performance, especially over large codebases: Achieving on average 12.5% higher accuracy in answering questions (6.5%–23.5% depending on the model)."
- Offline setup — "We maintain an evaluation dataset, Cursor Context Bench, focused on retrieving information in codebases with known correct answers." / "This evaluation is run over all of the most-used models in Cursor, including our own Composer." / "The comparison looks at performance with two sets of available tools: one that includes semantic search and one that does not." The per-model numbers appear only in a chart.
- Online A/B design (grep-only baseline) — "We ran an A/B test where both groups used the same model, but one group's agent had access to semantic search while the other relied solely on traditional search tools like grep."
- Code retention: **+0.3%** overall, **+2.6%** on codebases with **1,000+ files** — "We see agent code retention increases by 0.3% when semantic search is available." / "This effect increases to 2.6% on large codebases with 1,000 files or more." / "The effect size is lower here since the A/B test is on all agent queries and not all requests require search."
- Dissatisfaction: **+2.2%** without semantic search — "We observed a 2.2% increase in dissatisfied follow-up user requests when semantic search was not available."
- Their position: use both — "Our agent makes heavy use of grep as well as semantic search, and the combination of these two leads to the best outcomes." / "Semantic search is currently necessary to achieve the best results, especially in large codebases."
- How the embedding model was trained — "Our approach uses agent sessions as training data: when an agent works through a task, it performs multiple searches and opens files before finding the right code." / "We provide these traces to an LLM, which ranks what content would have been most helpful at each step." / "We then train our embedding model to align its similarity scores with these LLM-generated rankings."
- A secondary reading of the chart, from a vector-DB vendor's talk (Kuba Rogut, turbopuffer): "roughly 24% relative answer-accuracy improvement for Composer, with about 12.5% averaged across models" — https://ai.engineer/talks/zKk7sDMGDEQ-benchmarking-semantic-code-retrieval-on-claude

### Codebase indexing: Merkle tree, chunks, embeddings (blog, Jan 27, 2026; Jeremy Stribling) — https://cursor.com/blog/secure-codebase-indexing
- Merkle tree for change detection — "Cursor builds its first view of a codebase using a Merkle tree, which lets it detect exactly which files and directories have changed without reprocessing everything." / "The Merkle tree features a cryptographic hash of every file, along with hashes of each folder that are based on the hashes of its children." / "Cursor compares those hashes to the server's version to see exactly where the two Merkle trees diverge."
- Syntactic chunks and an embedding cache keyed by content — "When a file changes, Cursor splits it into syntactic chunks." / "Cursor caches embeddings by chunk content." / "Most edits leave most chunks unchanged." / "Creating embeddings is the expensive step, which is why Cursor does it asynchronously in the background."
- Cold start: semantic search waits until **80%** of indexing is done — "But large repositories with tens of thousands of files can take hours to process if indexed naively, and semantic search isn't available until at least 80% of that work is finished."
- Teammates' clones are **92%** similar, so indexes are reused through a simhash — "In fact, clones of the same codebase average 92% similarity across users within an organization." / "When a new user joins, the client computes the Merkle tree for a new codebase and derives a value called a similarity hash (simhash) from that tree."
- Access is proven with Merkle hashes — "Each node in the tree is a cryptographic hash of the content beneath it. You can only compute that hash if you have the file."
- Time-to-first-query (vendor-measured): median **7.87 s → 525 ms**; p90 **2.82 min → 1.87 s**; p99 **4.03 h → 21 s** — "For the median repo, time-to-first-query drops from 7.87 seconds to 525 milliseconds At the 90th percentile it falls from 2.82 minutes to 1.87 seconds At the 99th percentile it falls from 4.03 hours to 21 seconds."

### Fast indexed regex search for agents (blog, Mar 23, 2026; Vicent Marti) — https://cursor.com/blog/fast-regex-search
- Agents rely on grep, and regex is still needed alongside semantic search — "the agents just love to use grep." / "We've talked in the past about how much you can improve Agent performance by using semantic indexes for many tasks, but there are specific queries which the model can only resolve by searching with regular expressions." / "Most Agent harnesses, including ours, default to using ripgrep when providing a search tool."
- ripgrep's limit, and the **15-second** figure — "No matter how fast ripgrep can match on the contents of a file, it has one serious limitation: it needs to match on the contents of all files." / "We routinely see rg invocations that take more than 15 seconds, and that really stalls the workflow of anybody who's actively interacting with the Agent to guide it as it writes code."
- Method: a trigram inverted index, refined with position and next-character masks, then "sparse n-grams". The post cites google/codesearch and sourcegraph/zoekt as prior art — "Projects like google/codesearch and sourcegraph/zoekt provide good performance for large indexes using an inverted index of trigrams".
- The index stays on the user's machine — "we're building and querying the indexes in the users' machines." / "Doing this on the client is trivial, and also sidesteps a lot of security and privacy concerns around data storage."
- Freshness: a regex index must be exact, while embeddings tolerate staleness — "Unlike with semantic indexes, an index for regular expression search also needs to be very fresh, particularly when it comes to the model reading its own writes. We don't have to continuously update our semantic index because re-computing the embeddings for a file after it is modified does not cause the new embedding to significantly displace itself in the multi-dimensional space." / "if the agent is searching for specific text and it does not find it, it'll often go into a wild goose chase, waste tokens, and defeat the purpose of our performance optimization in the first place."
- Sync scheme: a git commit base plus an overlay — "we control the state of the index by basing it off a commit in the underlying Git repository. User and agent changes are stored as a layer on top of it."
- On-disk layout: a postings file plus a hash table that is mmapped — "We then mmap this table, and only this table, in the editor process, and use it to serve queries with a binary search."
- Embeddings live on the server, the regex index on the client — "All the designs we've seen so far have been deployed on the server side, and the semantic indexes we've talked about are also managed and queried on the server."

---

## 4. Zed

### Agent panel context (@-mentions) — https://zed.dev/docs/ai/agent-panel (undated)
- "The agent can search your codebase to find relevant context, but providing it explicitly improves response quality and reduces latency."
- "Add context by typing @ in the message editor."
- What can be mentioned — "You can mention files, directories, symbols, previous threads, skills, diagnostics, branch diffs, and URLs to fetch." (The current page does not list "rules".)
- "When you paste multi-line code selections copied from a buffer, Zed automatically formats them as @-mentions with the file context."
- Images — "To add an image, you can either search in your project’s folder by @-mentioning it, or drag it from your file system directly into the Agent Panel message editor."

### Built-in tools for finding files — https://zed.dev/docs/ai/tools
- The list varies — "The exact tool list can vary by Agent Profile, selected model provider, and Zed version."
- `find_path` — "Quickly finds files by matching glob patterns (like “**/*.js”), returning matching file paths alphabetically." (The rendered HTML mangles the glob into `*<em>/</em>.js`; the source doc comment reads `"**/*.js"`.)
- `grep` — "Searches file contents across the project using regular expressions, preferred for finding symbols in code without knowing exact file paths."
- `list_directory` — "Lists files and directories in a given path, providing an overview of filesystem contents."
- `read_file` — "Reads the content of a specified file in the project, allowing access to file contents."
- Other tools on the page: `diagnostics`, `fetch`, `search_web`, edit tools, `terminal`, `skill`, `spawn_agent`.

### Source (zed-industries/zed at `fff0cda0b944f191c9fa7eac981e00e45ae581ba`, 2026-12-04, `crates/agent/src/tools/`)
- find_path returns **50 per page**, sorted alphabetically — "Returns matching file paths sorted alphabetically" / "Prefer the `grep` tool to this tool when searching for symbols unless you have specific information about paths." / "Results are paginated with 50 matches per page. Use the optional 'offset' parameter to request subsequent pages." (`const RESULTS_PER_PAGE: usize = 50;`). It matches the glob against each worktree's in-memory snapshot (`snapshot.entries(false, 0)`) instead of walking the disk per call. — https://raw.githubusercontent.com/zed-industries/zed/fff0cda0b944f191c9fa7eac981e00e45ae581ba/crates/agent/src/tools/find_path_tool.rs
- grep returns **20 per page**, case-insensitive by default, using the Rust `regex` crate, and shows the enclosing syntax node as context — "Results are paginated with 20 matches per page." / "A regex pattern to search for in the entire project. Note that the regex will be parsed by the Rust `regex` crate." / "Whether the regex is case-sensitive. Defaults to false (case-insensitive)." / "The syntax-ancestor prefix includes its first line and up to this many following lines. Defaults to 10." / "The number of lines to include before and after the matched lines in fallback context. Defaults to 2." It runs `project.search(...)` with `SearchQuery::regex(...)` and excludes `file_scan_exclusions` and `private_files` (comment: "// Exclude global file_scan_exclusions and private_files settings"). — https://raw.githubusercontent.com/zed-industries/zed/fff0cda0b944f191c9fa7eac981e00e45ae581ba/crates/agent/src/tools/grep_tool.rs
- read_file truncates lines at **2000** characters and numbers lines like `cat -n` — "Maximum number of characters displayed per line before truncating." (`const MAX_LINE_LEN: usize = 2000;`) / "This format matches what the model expects in the edit tool" — https://raw.githubusercontent.com/zed-industries/zed/fff0cda0b944f191c9fa7eac981e00e45ae581ba/crates/agent/src/tools/read_file_tool.rs

### Agent Client Protocol file-system methods — https://agentclientprotocol.com/protocol/file-system (protocolVersion 1 in the examples)
- **Unsaved buffers are exposed by design** — "The filesystem methods allow Agents to read and write text files within the Client's environment. These methods enable Agents to access unsaved editor state and allow Clients to track file modifications made during agent execution."
- "The `fs/read_text_file` method allows Agents to read text file contents from the Client's filesystem, including unsaved changes in the editor."
- The methods must be negotiated first — "If `readTextFile` or `writeTextFile` is `false` or not present, the Agent **MUST NOT** attempt to call the corresponding filesystem method." (capabilities `clientCapabilities.fs.readTextFile` and `writeTextFile`)
- Read parameters: `sessionId` (required; "The session determines which filesystem roots are in scope for the path."), `path` ("Absolute path to the file to read"), `line` ("Optional line number to start reading from (1-based)") and `limit` ("Optional maximum number of lines to read"). The result is `{"content": "..."}`.
- Write: `fs/write_text_file` with `sessionId`, `path` ("Absolute path to the file to write.") and `content`. "The Client **MUST** create the file if it doesn't exist." Success returns an empty result.
- The protocol has no directory listing or search method; finding files is left to the agent's own tools. This page documents only read and write.

---

## 5. Aider repo map

- Docs: graph ranking under a token budget, default **1k** — "Aider optimizes the repo map by selecting the most important parts of the codebase which will fit into the active token budget." / "The token budget is influenced by the --map-tokens switch, which defaults to 1k tokens." / "It does this by analyzing the full repo map using a graph ranking algorithm, computed on a graph where each source file is a node and edges connect files which have dependencies." / "But it does expand the repo map significantly at times, especially when no files have been added to the chat and aider needs to understand the entire repo as best as possible." — https://aider.chat/docs/repomap.html (undated)
- Blog, Oct 22, 2023, "Building a better repository map with tree sitter" — "This repository map is now built automatically using tree-sitter to extract symbol definitions from source files." / "The tree-sitter repository map replaces the ctags based map that aider originally used." / "Aider optimizes the repo map by selecting the most important parts of the codebase which will fit into the token budget assigned by the user (via the --map-tokens switch, which defaults to 1k tokens)." — https://aider.chat/2023/10/22/repomap.html
- Source: Aider-AI/aider at `94bd7abd17cdbcdab91b445b3ab165ecd2220938` (2026-02-11), file `aider/repomap.py` — https://raw.githubusercontent.com/Aider-AI/aider/94bd7abd17cdbcdab91b445b3ab165ecd2220938/aider/repomap.py
  - Ranking — `nx.pagerank(G, weight="weight", personalization=personalization, dangling=personalization)` (networkx PageRank)
  - Personalization — `personalize = 100 / len(fnames)` (comment: "Default personalization for unspecified files is 1/num_nodes"). A file in the chat gets `+personalize`. A file mentioned in the chat gets `max(current_pers, personalize)`. A file whose path components match a mentioned identifier gets another `+personalize` ("Add personalization *once* if any path component matches a mentioned ident").
  - Edge weights by identifier: mentioned in chat **×10**; snake, kebab or camel case with length ≥ 8 **×10**; leading `_` **×0.1**; defined in more than 5 files **×0.1**; reference coming from a chat file **×50**; reference count dampened by `math.sqrt(num_refs)` ("scale down so high freq (low value) mentions don't dominate").
  - Growth with no files in chat — "With no files in the chat, give a bigger view of the entire repo": `target = min(int(max_map_tokens * self.map_mul_no_files), self.max_context_window - padding)` with `padding = 4096`. The constructor defaults are `map_tokens=1024` and `map_mul_no_files=8`.
- CLI defaults: multiplier **2**, map tokens unset — `--map-multiplier-no-files` "Multiplier for map tokens when no files are specified (default: 2)"; `--map-tokens` default `None`, "Suggested number of tokens to use for repo map, use 0 to disable"; `--map-refresh` choices `auto`, `always`, `files`, `manual` (default `auto`). — https://raw.githubusercontent.com/Aider-AI/aider/94bd7abd17cdbcdab91b445b3ab165ecd2220938/aider/args.py
- The budget scales with the model's window, **1024 to 4096** — `get_repo_map_tokens()`: `map_tokens = 1024`; if the model reports `max_input_tokens`, `map_tokens = max_inp_tokens / 8`, then `min(map_tokens, 4096)` and `max(map_tokens, 1024)`. — https://raw.githubusercontent.com/Aider-AI/aider/94bd7abd17cdbcdab91b445b3ab165ecd2220938/aider/models.py
- **Conflicts:** (a) the docs say the default is "1k tokens", but when `--map-tokens` is unset the code uses max_input_tokens/8, clamped to 1024–4096 (for example, 4096 for a 200k-token model). (b) The `RepoMap` class defaults to a no-files multiplier of 8, while the CLI default is 2.

---

## 6. GitHub Copilot in VS Code

Pages: https://code.visualstudio.com/docs/copilot/reference/workspace-context (the page shows 12/2/2026) and https://code.visualstudio.com/docs/copilot/chat/copilot-chat-context

- The agent combines search tools on its own — "When you send a prompt, Copilot analyzes what information it needs and automatically selects the right combination of search tools to either answer your question or start generating code edits." — workspace-context
- Built-in tools (from the table) — Semantic search (`#codebase`): "Finds code that matches the meaning of your question, not just exact keywords. Requires a workspace index." Grep: "Searches for exact text or regex patterns across files. Works without an index." File search: "Finds files by name or glob pattern." Usages: "Combines Find All References, Find Implementation, and Go to Definition to trace how symbols are used across files." There are also Text search, List directory and Read file. — workspace-context
- Small workspaces can be read whole — "These tools work for any workspace size. For small projects, the entire workspace can be read directly into the agent's context." — workspace-context
- An index doesn't mean everything goes into the prompt — "An index helps find relevant snippets; it doesn't put the entire workspace into each model request." — workspace-context
- The remote index is built by GitHub, once per repository — "GitHub repositories: GitHub indexes the GitHub repositories in your workspace." / "This index only needs to be built once per repository, which means it is often instantly available." / "This is fast for small and medium-sized projects, but might take some time if your repository contains hundreds of thousands of files." / "Remote indexing works for repositories hosted on GitHub.com or GitHub Enterprise Cloud. It is not supported for GitHub Enterprise Server." — workspace-context
- Non-GitHub folders use "external ingest", which uploads files to GitHub — "For local folders and repositories without a supported GitHub or Azure DevOps repository index, Copilot can use external ingest. This uploads indexable workspace files to GitHub to make them searchable. It must be permitted by your account's policy and enabled for the workspace." — workspace-context
- What gets indexed — "VS Code indexes relevant text files that are part of your current project. This is not limited to specific file types or programming languages." / "The workspace index also excludes files that are excluded from VS Code by the files.exclude setting or by a .gitignore file. Binary files, such as images or PDFs, are not indexed." — workspace-context
- Fallback when there is no index — "If an index is still building or unavailable because of policy or workspace settings, agents can still search your code with text search, grep, file search, and language intelligence. These tools don't require a semantic index." — workspace-context
- `#codebase` is optional — "No. Agents automatically use semantic search when it makes sense. You don't need to add #codebase to your prompt. The #codebase tool is always semantic and provides consistent results. If you want to force a semantic search for a specific prompt, you can still add #codebase as a context item." — workspace-context
- Every search match costs context — "When an agent searches your workspace with text search or grep, every match returned becomes part of the conversation context, even if the agent never opens the file." — workspace-context
- .gitignore is bypassed for open or selected files — ".gitignore is bypassed if you have a file open or have text selected within an ignored file." — workspace-context
- `#file` and `#folder` — "Type # followed by a file or folder name to mention it in your prompt, or type #selection to attach the code currently selected in the active editor." / "A workspace index helps locate code, but doesn't attach every file to the conversation." / "In sandboxed Copilot harness sessions, attaching a file can grant read access for the session without changing sandbox settings." — copilot-chat-context
- Harness change — "The Local harness is deprecated and will be removed in February 2027." — copilot-chat-context
- **Conflict:** the chat-context page says tool #-mentions are Local-only: "The following context pickers and mentions apply only to Local harness sessions and aren't supported in the default Copilot harness : ... Tool # -mentions ( #codebase , #fetch , #read/... , Add Context > Tools )". It suggests using "Describe what you want in natural language". The workspace-context FAQ (above) says "you can still add #codebase as a context item."

---

## 7. Other positions, with reasons and numbers

### Cline: no index, by design (blog, May 27, 2025, signed "-Nick") — https://cline.bot/blog/why-cline-doesnt-index-your-codebase-and-why-thats-a-good-thing
- "We don't index your codebase, and this choice isn't an oversight, it's a fundamental design decision that delivers better code quality, stronger security, and more reliable results."
- Chunking breaks code apart — "But here's the problem: when you chunk code for embeddings, you're literally tearing apart its logic." / "A function call might be in chunk 47, its definition in chunk 892, and the critical context that explains why it exists?"
- Staleness — "An index, by definition, is a snapshot frozen in time." / "With RAG for a production codebase that's constantly changing, indexing isn't a one-time or periodic job."
- Security — "When you create vector embeddings, you're creating a secondary representation of your most valuable IP that needs to be stored somewhere. Cloud provider? Self-hosted? Either way, you've just doubled your security surface."
- The alternative: following imports — "When you point Cline at your codebase, it reads code the way you do – file by file, connection by connection."
- The admitted cost — "Yes, RAG can save tokens. If you're building a $20/month product, those savings matter."
- **The post contains no measured numbers.**

### Sourcegraph Cody: replaced embeddings with search (blog, Feb 15, 2024, Alex Isken) — https://sourcegraph.com/blog/how-cody-understands-your-codebase
- "We previously used an embedding model (text-embedding-ada-002 from OpenAI) to collapse tokens (source code) into a vector."
- Reasons — "Your code has to be sent to a 3rd party (OpenAI) for processing, and not everyone wants their code to be relayed in this way." / "The process of creating embeddings and keeping them up-to-date introduces complexity that Sourcegraph admins have to manage." / "As the size of a codebase increases, so does the respective vector database, and searching vector databases for codebases with >100,000 repositories is complex and resource-intensive."
- The replacement: BM25-style search — "We were able to replace embeddings for context retrieval with Sourcegraph's native platform" / "To compute relevance, Cody incorporates an adapted form of the BM25 ranking function alongside other signals learned and tuned to the specific task at hand." / "This new solution doesn't require sending code to an embedding processor, it requires zero additional config, and it scales to massive codebases."
- Limits and scale: up to **10** repositories per query; customers range from **~100** to **100,000+** repositories — "as of this post, users can select up to 10 repositories at a time"
- They kept the door open — "we believe there are likely opportunities to leverage embeddings in some form in the future"

### Augment Code Context Engine (undated product page; all vendor claims) — https://www.augmentcode.com/context-engine
- Pitch against grep — "Most coding agents build context by grepping files, opening broad spans, and replaying everything they found into the model." / "The Context Engine is not just grep or keyword matching." / "Augment semantically indexes and maps your code, understanding relationships between hundreds of thousands of files."
- **Vendor claim: 33% lower spend, same pass rate, against Claude Code with the same model** — "On Terminal Bench 2.0 with Opus 4.7, Auggie spent 33% less than Claude Code while solving tasks at effectively the same rate." The headline figures are "33% Lower Spend 32% Fewer Tokens Opus 4.7 Same Model", and the page also shows "Pass rate +1.9 pts" and "Saved per run $421.34". Cache reads are shown as "Augment 1.58B Claude 2.27B" and cache writes as "Augment 52.8M Claude 63.8M".
- **Vendor claim: 41% lower spend on internal private repos** — "Internal evaluations on private repositories showed the same pattern: near-parity on solved tasks with 41% lower total spend."
- I did not check the methodology behind the page's "Read the benchmark" link.

### Third-party benchmark from a vector-DB vendor (AI Engineer Europe 2026, "Benchmarking semantic code retrieval on Claude Code", Kuba Rogut, turbopuffer) — https://ai.engineer/talks/zKk7sDMGDEQ-benchmarking-semantic-code-retrieval-on-claude
- Setup: **50 tasks** (a subset of ContextBench); embeddings from voyage-code-3; three conditions — "Stock Claude Code Default search and file reads Windowed reads Reads limited to 50 lines at a time Windowed reads + semantic search Same read limit, plus TPuff Search" / "The aggregate covers 50 tasks in Rogut’s experiment, not the full public benchmark."
- Precision: stock Claude Code file **65%**, line **33%**, symbol **43%**; windowed reads plus semantic search reach **87%** file precision — "Rogut reports these approximate results: Condition File precision Line precision Symbol precision Stock Claude Code 65% 33% 43% Windowed reads + semantic search 87% — —"
- Recall favors stock grep-style exploration — "Stock Claude Code has the highest file recall in the reported comparison. Broad exploration helps it encounter more target files." / "Windowed reads and windowed reads plus semantic search have roughly similar aggregate recall, with some decreases when semantic search is added."
- The speaker's own caveat — "Consequently, the entire increase from stock Claude Code to the combined condition cannot be attributed to semantic search alone; restricting reads contributes too." / "These are Rogut’s reported experimental results, not a general guarantee for other models or repositories."
- The page says, as a talk claim, that Cursor indexes into turbopuffer — "Cursor made a different investment: it indexed codebases into turbopuffer to support semantic retrieval."
- A companion talk from the same vendor: "RAG is dead, right?" — https://ai.engineer/talks/UM6sFg_jdlE-rag-is-dead-right-kuba-rogut ("Claude Code and Codex make filesystem search a visible part of an agent’s work, so the term often becomes shorthand for grepping files.")

### Academic benchmark: ContextBench (arXiv 2602.05892, submitted 5 Feb 2026, v3 11 Feb 2026) — https://arxiv.org/abs/2602.05892
- Scale: **1,136** tasks, **66** repositories, **8** languages, **4** frontier LLMs, **5** coding agents — "ContextBench consists of 1,136 issue-resolution tasks from 66 repositories across eight programming languages, each augmented with human-annotated gold contexts." / "Using ContextBench, we evaluate four frontier LLMs and five coding agents."
- Findings — "Our results show that sophisticated agent scaffolding yields only marginal gains in context retrieval ("The Bitter Lesson" of coding agents), LLMs consistently favor recall over precision, and substantial gaps exist between explored and utilized context."

---

## Conflicts and flags (summary)
- **Claude Code:** Glob and Grep are documented tools, but on macOS, Linux and WSL they are now off by default, and search goes through embedded `bfs`/`ugrep` in Bash. Anything written about Claude Code's "Glob/Grep tools" describes Windows, subagents, `--tools`, or older versions. Glob also skips .gitignore by default while Grep honors it.
- **Cursor:** now "Grok Build" (xAI/"SpaceXSI" docs). The search docs say it "does not store embeddings of your codebase for search", while other docs and 2025–2026 blogs describe semantic search over server-side embeddings. The scope of that sentence is unclear.
- **Copilot:** whether `#codebase` works in the default Copilot harness. One page says it is Local-only; another says you can still add it.
- **Aider:** the documented "1k" default versus the code's model-scaled 1024–4096; the class multiplier of 8 versus the CLI default of 2.
- **Codex:** the README names `nucleo-matcher`, Cargo.toml depends on `nucleo`; the library default limit is 20, the CLI's 64, the app server's 50.
- Every Cursor, Augment and turbopuffer number is a vendor measurement. Anthropic's "outperformed everything" claim is explicitly "mostly vibes", with unspecified internal benchmarks and no published numbers.

---

## Could not confirm
- **The Claude Code lead's X post** (reported in secondary sources as early 2026: "Early versions of Claude Code used RAG + a local vector db, but we found pretty quickly that agentic search generally works better..."). I saw it only quoted on third-party blogs (zenn.dev, smartscope.blog), not at the source. I did not fetch X. The primary statements above (HN 2025-02-24, Latent Space 2025-05-07) say the same thing.
- **The matching algorithm of Claude Code's built-in @ picker** (fuzzy scorer, whether it uses `rg --files`, `git ls-files` or its own walker, and its result count). The docs say only "fast filesystem traversal"; "fuzzy-searchable" is documented for MCP resources only, and the 15-result cap for the custom command only.
- **Codex's runtime nucleo pattern settings.** I saw `CaseMatching::Ignore` / `Normalization::Smart` / `AtomKind::Fuzzy` only in the `#[cfg(test)]` helper; I didn't trace the non-test query parsing.
- **Cursor's "16.8 s → 13 ms" Instant Grep figure** (reported by Analytics India Magazine). It is not in the text of Cursor's Mar 23, 2026 post; that post's timing comparison appears only as a chart without numbers. Cursor's per-model Context Bench results are likewise only in a chart.
- **Cursor's old codebase-indexing docs** (sync interval, chunk sizes, path obfuscation). The `cursor.com/docs/context/codebase-indexing` URL now returns a docs.grok.com 404, and `cursor.com/security` rendered no indexing text without JavaScript. The Merkle and chunk facts above come only from the Jan 27, 2026 blog.
- **Whether Grok Build (ex-Cursor) still runs server-side embedding search**; the current docs are ambiguous (see Conflicts).
- **Zed:** "rules" as an @-mention type is not in the current agent-panel docs. I didn't check whether Zed's `grep` tool (`project.search`) sees unsaved buffer edits, or whether Zed's ACP client returns unsaved buffer contents. The protocol spec says clients may, "including unsaved changes in the editor".
- **VS Code Copilot:** current docs give no local-index file-count limits. They describe GitHub remote indexes, Azure DevOps and "external ingest" instead, with no numeric caps. I didn't fetch what `#file` attaches (full content or a reference); that is on the linked "Read attached files and folders" page.
- **Sourcegraph after 2024** (for example Amp's position on embeddings). Only the Feb 15, 2024 Cody post was checked.
- **Augment's benchmark method** (task set, run counts, variance). Only the product page's claims were captured.
- The claude-context (Zilliz) MCP README has no numeric benchmark claim at the current master, so none is reported.
