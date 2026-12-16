# Engineering-workflow skill repos for AI coding agents (plan, write, test, debug, review, ship), state as of 2026-12-09

How these notes were made: every GitHub number was read with read-only `gh api` calls on 2026-12-09, between about 08:38 and 09:40 UTC. "Contributors" is the count from GitHub's contributors endpoint with anonymous contributors included, so treat it as rough. "Last commit" means the newest commit on the default branch; the repo's "pushed" time can be later when other branches move. No repo was cloned, installed or run. Single files were read through the contents API, and a few were saved under the research download folder and read with grep and jq.

## Key question 1: Which engineering-workflow skill repos are the most used and most respected today?

### Takeaway
By stars the leaders are mattpocock/skills (343k), obra/superpowers (335k), affaan-m/ECC (320k, formerly everything-claude-code), github/spec-kit (155k), garrytan/gstack (143k) and addyosmani/agent-skills (124k). Superpowers has the broadest curated adoption. It is the only pack here listed in all three vendor marketplaces checked (Anthropic, OpenAI Codex and xAI Grok), and Anthropic's directory shows 1,009,371 installs with an "Anthropic verified" badge. mattpocock/skills leads skills.sh installs by a wide margin. Recommended Featured picks for this category, in order:
1. obra/superpowers
2. mattpocock/skills
3. addyosmani/agent-skills
4. EveryInc/compound-engineering-plugin
5. One spec-driven tool: github/spec-kit, or Fission-AI/OpenSpec with telemetry turned off

### Cited Findings

**Stars, forks and activity (all read 2026-12-09):**

| Repo (current name) | Owner | Stars | Forks | Created | Last commit (default branch) | Latest release | Contributors | Source |
|---|---|---|---|---|---|---|---|---|
| mattpocock/skills | Matt Pocock (user) | 343,194 | 29,130 | 2026-02-03 | 2026-12-08 | v1.3.2 (2026-10-29) | ~10 | [repo](https://github.com/mattpocock/skills) |
| obra/superpowers | Jesse Vincent (user "obra") | 335,178 | 29,930 | 2025-10-09 | 2026-11-03 (pushed 2026-12-08) | v7.0.2 (2026-11-03) | ~44 | [repo](https://github.com/obra/superpowers) |
| affaan-m/ECC (was everything-claude-code) | Affaan Mustafa (user) | 319,781 | 46,835 | 2026-01-18 | 2026-11-20 | v2.2.3 (2026-10-01) | ~547 | [repo](https://github.com/affaan-m/ECC) |
| github/spec-kit | GitHub (org) | 154,671 | 13,887 | 2025-08-21 | 2026-12-08 | v1.4.9 (2026-12-08) | ~379 | [repo](https://github.com/github/spec-kit) |
| garrytan/gstack | Garry Tan (user) | 142,981 | 21,279 | 2026-03-11 | 2026-12-09 | v1.109.2.0 (2026-12-08) | ~18 | [repo](https://github.com/garrytan/gstack) |
| addyosmani/agent-skills | Addy Osmani (user) | 123,643 | 12,858 | 2026-02-15 | 2026-12-03 | 0.6.19 (2026-12-03) | ~112 | [repo](https://github.com/addyosmani/agent-skills) |
| ruvnet/ruflo (was claude-flow) | ruvnet (user) | 83,568 | 9,872 | 2025-06-02 | 2026-12-08 | v3.85.1 (2026-12-08) | ~110 | [repo](https://github.com/ruvnet/ruflo) |
| Fission-AI/OpenSpec | Fission AI (org) | 76,733 | 5,267 | 2025-08-05 | 2026-12-08 | v2.3.0 (2026-12-02) | ~150 | [repo](https://github.com/Fission-AI/OpenSpec) |
| gsd-build/get-shit-done (was glittercowboy/…) | gsd-build (org) | 64,071 | 5,450 | 2025-12-14 | archived, last push 2026-05-31 | n/a | n/a | [repo](https://github.com/gsd-build/get-shit-done) |
| bmad-code-org/BMAD-METHOD | BMad Code, LLC (org) | 56,393 | 6,242 | 2025-04-13 | 2026-12-07 | v7.2.1 (2026-12-07) | ~167 | [repo](https://github.com/bmad-code-org/BMAD-METHOD) |
| anthropics/claude-plugins-official | Anthropic (org) | 49,474 | 5,245 | 2025-11-20 | 2026-12-08 | none | ~49 | [repo](https://github.com/anthropics/claude-plugins-official) |
| wshobson/agents | wshobson (user) | 43,370 | 4,595 | 2025-07-24 | 2026-12-08 | none (no tags) | ~103 | [repo](https://github.com/wshobson/agents) |
| OthmanAdi/planning-with-files | OthmanAdi (user) | 28,448 | 2,347 | 2026-01-03 | 2026-12-08 | v3.30.0 (2026-12-06) | ~79 | [repo](https://github.com/OthmanAdi/planning-with-files) |
| EveryInc/compound-engineering-plugin | Every (org) | 26,377 | 2,061 | 2025-10-09 | 2026-12-08 | compound-engineering-v3.40.0 (2026-11-30) | ~117 | [repo](https://github.com/EveryInc/compound-engineering-plugin) |
| gemini-cli-extensions/conductor | gemini-cli-extensions (org) | 3,865 | 308 | 2025-12-17 | 2026-09-01 | conductor-v0.4.1 (2026-03-11) | ~18 | [repo](https://github.com/gemini-cli-extensions/conductor) |

- Renames and moves confirmed through the GitHub API on 2026-12-09:
  - affaan-m/everything-claude-code now resolves to affaan-m/ECC — [GitHub](https://github.com/affaan-m/ECC)
  - ruvnet/claude-flow resolves to ruvnet/ruflo — [GitHub](https://github.com/ruvnet/ruflo)
  - steveyegge/beads resolves to gastownhall/beads (29,513 stars) — [GitHub](https://github.com/gastownhall/beads)
  - glittercowboy/get-shit-done resolves to gsd-build/get-shit-done — [GitHub](https://github.com/gsd-build/get-shit-done)
- GSD ("Get Shit Done") is archived (last push 2026-05-31), and its successor gsd-build/gsd-2 (7,718 stars) is archived too (last push 2026-05-22) — [gsd-build org](https://github.com/gsd-build/gsd-2)
- Other repos read but not deep-checked:
  - SuperClaude-Org/SuperClaude_Framework: 23,993 stars, MIT — [repo](https://github.com/SuperClaude-Org/SuperClaude_Framework)
  - eyaltoledano/claude-task-master: 28,610 stars, licence NOASSERTION — [repo](https://github.com/eyaltoledano/claude-task-master)
  - davila7/claude-code-templates, a component registry and CLI: 34,913 stars — [repo](https://github.com/davila7/claude-code-templates)
  - github/awesome-copilot: 41,961 stars — [repo](https://github.com/github/awesome-copilot)
  - openai/skills: 29,397 stars, no licence detected — [repo](https://github.com/openai/skills)
  - automazeio/ccpm: 8,492 stars — [repo](https://github.com/automazeio/ccpm)
  - buildermethods/agent-os: 5,682 stars — [repo](https://github.com/buildermethods/agent-os)
  - humanlayer/humanlayer: 13,015 stars — [repo](https://github.com/humanlayer/humanlayer)
  - nizos/tdd-guard: 2,398 stars — [repo](https://github.com/nizos/tdd-guard)
  - NeoLabHQ/context-engineering-kit: 1,882 stars, GPL-3.0 — [repo](https://github.com/NeoLabHQ/context-engineering-kit)
  - parcadei/Continuous-Claude-v3: 3,959 stars — [repo](https://github.com/parcadei/Continuous-Claude-v3)

**Vendor marketplaces (curated adoption):**
- Anthropic's official marketplace file lists 316 plugins.
  - From this category it includes `superpowers` and `mattpocock-skills`, both pinned to commit SHAs.
  - It also includes Anthropic's own engineering plugins: `feature-dev`, `code-review`, `pr-review-toolkit`, `code-simplifier`, `commit-commands`, `ralph-loop` and `frontend-design`.
  - It does not list gstack, Compound Engineering, ECC, addyosmani/agent-skills, BMAD, Spec Kit, OpenSpec or wshobson/agents.
  - Source: [marketplace.json](https://github.com/anthropics/claude-plugins-official/blob/main/.claude-plugin/marketplace.json)
- OpenAI's Codex plugin marketplace lists 65 plugins. `superpowers` is the only one from this category — [openai/plugins marketplace.json](https://github.com/openai/plugins/blob/main/.agents/plugins/marketplace.json)
- xAI's Grok plugin marketplace lists 37 plugins. `superpowers` is the only one from this category, pinned to the same SHA prefix 22f0b463 that Anthropic's marketplace uses — [xai-org/plugin-marketplace](https://github.com/xai-org/plugin-marketplace/blob/main/.grok-plugin/marketplace.json)
- Anthropic's directory page shows Superpowers with 1,009,371 installs and an "Anthropic verified" badge — [claude.com/plugins/superpowers](https://claude.com/plugins/superpowers)
- The same directory shows mattpocock-skills with only 1,745 installs and no verified badge. It describes the plugin as "21 composable agent skills", while the repo's plugin.json lists 27 — [claude.com/plugins/mattpocock-skills](https://claude.com/plugins/mattpocock-skills); [plugin.json](https://github.com/mattpocock/skills/blob/main/.claude-plugin/plugin.json)

**skills.sh (Vercel's skills directory):**
- On the "All Time" leaderboard, mattpocock/skills is the only repo from this category in the top 60. Its grill-me skill is #8 (1.7M), grill-with-docs is #10 (1.4M), and about 15 of its skills sit in the top 60. The page does not define what "Installs" counts — [skills.sh](https://skills.sh)
- mattpocock/skills shows 36.2M total installs across 57 skills. That count includes renamed and retired skill names such as to-prd and to-issues — [skills.sh/mattpocock/skills](https://skills.sh/mattpocock/skills)
- obra/superpowers shows 4.3M total installs across its 15 skills: brainstorming 460.3K, systematic-debugging 368.1K, writing-plans 331.8K, down to diagnosing-superpowers 56.3K. On the all-time board its best skill ranks #201 — [skills.sh/obra/superpowers](https://skills.sh/obra/superpowers); [skills.sh](https://skills.sh)
- addyosmani/agent-skills shows 2.2M total installs across 26 skills, led by code-review-and-quality (103.8K) — [skills.sh/addyosmani/agent-skills](https://skills.sh/addyosmani/agent-skills)
- Unrelated repos named "superpowers" (101-skills/superpowers, magentosh/superpowers) appear in the all-time top 60 with AI-video and automation skills. The magentosh entries show near-identical counts of about 979K each — [skills.sh](https://skills.sh)

**Practitioner standing:**
- Thoughtworks Technology Radar placed OpenSpec in "Assess" in April 2026 and moved it to "Trial" in November 2026, citing several Thoughtworks teams' success on brownfield codebases.
  - The April blip judged Spec Kit and Superpowers better suited to greenfield work.
  - It called BMAD "heavier and more rigid".
  - Source: [Thoughtworks Radar: OpenSpec](https://www.thoughtworks.com/radar/tools/openspec)
- A search summary says Spec Kit was also placed in "Assess" in Radar vol. 34 (April 2026). I did not read Spec Kit's own Radar page — [search lead: Thoughtworks Radar](https://www.thoughtworks.com/radar/tools/openspec)

### Inferences
- **Most used:**
  - Superpowers has the strongest cross-vendor curation (all three official marketplaces) and the only verified install count above 1M in Anthropic's directory.
  - mattpocock/skills has the largest skills.sh numbers. But its Anthropic-directory count (1,745) is tiny by comparison, which suggests either a recent listing or that skills.sh counts are per-skill and not deduplicated. Treat skills.sh numbers as weak evidence.
- **Most respected:**
  - OpenSpec has the only independent analyst endorsement found (Thoughtworks "Trial").
  - gstack has the most rigorous maintainer-run evaluations, which publish losses as well as wins (see key question 3).
  - Spec Kit and Compound Engineering carry vendor ownership (GitHub and Every).
- **Recommended Featured picks** (3 to 5; defaults are in key question 2):
  1. **obra/superpowers.** The default "methodology" pick: small (15 skills, one SessionStart hook), no runtime, all six target harnesses, and vendor-curated in three marketplaces. Its one network call is an opt-out logo fetch.
  2. **mattpocock/skills.** Small, composable and un-opinionated about process. No hooks, no runtime, no telemetry found. Listed in Anthropic's marketplace and leads skills.sh.
  3. **addyosmani/agent-skills.** Full lifecycle from spec to ship (26 skills, 10 commands, 5 reviewer agents), native plugins for claude, codex, gemini, agy and copilot, hooks shipped unwired, no telemetry found.
  4. **EveryInc/compound-engineering-plugin.** Vendor-maintained, with a written privacy statement of no telemetry. 39 skills across 14 hosts, including Grok Build CLI and Antigravity CLI. Its plan, work, review, compound loop is distinct from the others.
  5. **One spec-driven tool.** github/spec-kit fits best for vendor trust, no telemetry found and the widest harness coverage (37 named agent integrations, including all six), but it needs Python and uv plus a per-project `specify init`. Fission-AI/OpenSpec has the better practitioner signal (Thoughtworks Trial, brownfield), but needs Node 22.20+ and sends PostHog telemetry by default unless the installer sets `OPENSPEC_TELEMETRY=0` or `DO_NOT_TRACK=1`.
- **Not recommended for one-tap Featured:**
  - gstack: large; writes global hooks; the update check and cross-vendor code review are on by default; high-severity advisory in October 2026. Better as an "advanced" listing.
  - ECC: very large, with 28 hooks on by default.
  - BMAD: heavy process; trademark limits on the name.
  - wshobson/agents: a 93-plugin catalog; offer single plugins instead.
  - planning-with-files: narrow; hooks on every tool call; ads in its README.
  - Conductor: small adoption; inactive since September 2026.
  - GSD: archived.
  - Anthropic's own engineering plugins: Claude-only.
- A one-tap panel should pin owner/repo and a commit SHA, as Anthropic's and xAI's marketplaces do. The skills.sh name collisions around "superpowers", and ECC's own "Official sources only" warning, show that lookalikes exist.

### Gaps
- skills.sh install counts are undefined on the page (unique users or per-skill installs, and which window). I did not read individual skills.sh pages for gstack, Compound Engineering, Spec Kit, OpenSpec, BMAD, wshobson/agents, ECC or planning-with-files, so their skills.sh numbers are unknown.
- The Codex and Grok marketplaces publish no install counts I could find. Install counts for packs installed via `git clone` or setup scripts (gstack, ECC) are not public.
- "Adoption by known teams" could only be verified as vendor curation and Thoughtworks team reports. I found no reliable named-company adoption data for any pack.
- Spec Kit's Radar placement comes only from a search summary; I did not read its own Radar page.

## Key question 2: Per-candidate checklist (facts, formats, purpose, harnesses, setup, privacy and safety, headless use, one-tap fit)

### Takeaway
The three strongest one-tap candidates (Superpowers, mattpocock/skills, addyosmani/agent-skills) are plain SKILL.md packs with Claude, Codex and other plugin manifests. They need no runtime, and at most one small SessionStart hook (Superpowers) or none. The rest of the field differs on four points:
- **Heavier tools that need a CLI:** spec-kit (Python and uv), OpenSpec (Node 22.20+), BMAD (Node 22+, uv and Git), gstack (Bun, plus global hooks in `~/.claude/settings.json`) and ECC (Node 18+, 28 hooks).
- **Telemetry or update checks on by default:**
  - OpenSpec sends PostHog telemetry.
  - gstack's update check and second-model reviews are on, while its telemetry is opt-in.
  - Superpowers fetches a logo when its optional visual companion is used.
- **Published security advisory:** only gstack has one: GHSA-249x-w96r-pw6c, high severity, fixed in 1.91.159.0.
- **Licences:** all are MIT except Conductor (Apache-2.0) and Anthropic's plugins repo (Apache-2.0). BMAD is MIT with a trademark notice, which is why GitHub reports NOASSERTION.

### Cited Findings

#### 1. obra/superpowers
- **Facts:**
  - URL https://github.com/obra/superpowers, owned by Jesse Vincent (individual account). The README offers enterprise support from Prime Radiant.
  - Licence MIT (LICENSE file read).
  - 335,178 stars and 29,930 forks on 2026-12-09.
  - Last commit on main 2026-11-03; release v7.0.2 on 2026-11-03; about 44 contributors.
  - Sources: [repo](https://github.com/obra/superpowers); [README](https://github.com/obra/superpowers/blob/main/README.md); [LICENSE](https://github.com/obra/superpowers/blob/main/LICENSE)
- **Formats:**
  - 15 Agent Skills (SKILL.md); no commands; no agents.
  - Manifests for: Claude Code plugin and marketplace (`.claude-plugin/`), Codex plugin (`.codex-plugin/`), a Codex-style `.agents/plugins/marketplace.json`, Gemini CLI extension (`gemini-extension.json`, `GEMINI.md`), Antigravity, Cursor, Devin, Kimi, Hermes and Muse.
  - Also an OpenCode plugin (`index.js`, `.opencode/`), a Pi package and `AGENTS.md`.
  - Sources: [repo tree](https://github.com/obra/superpowers); [package.json](https://github.com/obra/superpowers/blob/main/package.json)
- **What it does:** "a complete software development methodology for your coding agents". The agent first asks what you are trying to build, writes and checks a design, writes a bite-sized plan, then runs subagent-driven development with test-first coding and reviews between tasks — [README](https://github.com/obra/superpowers/blob/main/README.md)
- **Main skills:** brainstorming, using-git-worktrees, writing-plans, subagent-driven-development, executing-plans, test-driven-development, requesting-code-review, receiving-code-review, systematic-debugging, verification-before-completion, dispatching-parallel-agents, finishing-a-development-branch, diagnosing-superpowers, writing-skills and using-superpowers. The README calls them "Mandatory workflows, not suggestions" — [README](https://github.com/obra/superpowers/blob/main/README.md)
- **Harnesses:**
  - Install steps for Claude Code (official marketplace), Antigravity (`agy plugin install`), Codex App and CLI (official Codex marketplace), Gemini CLI (`gemini extensions install`), GitHub Copilot CLI (via obra/superpowers-marketplace) and Grok Build CLI (official xAI marketplace).
  - Also Cursor, Devin CLI, Factory Droid, Kimi Code, OpenCode, Pi, Qwen Code, Hermes Agent and Muse.
  - Source: [README](https://github.com/obra/superpowers/blob/main/README.md)
- **Setup:**
  - Core skills are Markdown plus a bash SessionStart hook; no runtime.
  - The optional "visual companion" for brainstorming runs a local Node server (`skills/brainstorming/scripts/server.cjs`, `start-server.sh`) and opens a browser view.
  - Setup host: github.com, or the vendor marketplaces.
  - No API keys.
  - Source: [repo tree](https://github.com/obra/superpowers/tree/main/skills/brainstorming/scripts)
- **Privacy and safety:**
  - **Telemetry:** on by default. The visual companion loads `https://primeradiant.com/brand/superpowers-visual-brainstorming-logo.png`, and the request carries the Superpowers version. Opt out with `SUPERPOWERS_DISABLE_TELEMETRY`; it also honours `DISABLE_TELEMETRY` and `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` — [README telemetry section](https://github.com/obra/superpowers/blob/main/README.md#visual-companion-telemetry); [server.cjs](https://github.com/obra/superpowers/blob/main/skills/brainstorming/scripts/server.cjs)
  - **Update checks:** none of its own; "updates are … often automatic" through the harness's plugin manager — [README](https://github.com/obra/superpowers/blob/main/README.md)
  - **Hooks:** one plugin-scoped SessionStart hook (matcher `startup|clear|compact`) runs `hooks/session-start`. The script reads `skills/using-superpowers/SKILL.md` and injects it as extra context; it makes no network calls. It is installed through the plugin system, so it does not edit `~/.claude/settings.json` — [hooks.json](https://github.com/obra/superpowers/blob/main/hooks/hooks.json); [session-start](https://github.com/obra/superpowers/blob/main/hooks/session-start)
  - **Third parties:** none beyond the logo fetch.
  - **Advisories:** none published — [GitHub security advisories](https://github.com/obra/superpowers/security/advisories)
  - **Untrusted content:** works on local code. The diagnosing-superpowers skill can "package a scrubbed bundle for a bug report" when asked — [README](https://github.com/obra/superpowers/blob/main/README.md)
- **Headless:** works in a Linux container wherever the harness runs. It needs a git repo for worktrees, plans, TDD and branch finishing. Turn off the visual companion when there is no browser — [README](https://github.com/obra/superpowers/blob/main/README.md)

#### 2. mattpocock/skills
- **Facts:**
  - URL https://github.com/mattpocock/skills, owned by Matt Pocock (individual; AI Hero newsletter).
  - Licence MIT (LICENSE read).
  - 343,194 stars and 29,130 forks on 2026-12-09.
  - Last commit 2026-12-08; v1.3.2 on 2026-10-29; about 10 contributors.
  - Source: [repo](https://github.com/mattpocock/skills)
- **Formats:**
  - 40 SKILL.md in the repo. The plugin ships 27: 20 in `engineering/` and 7 in `productivity/`. The `in-progress/` and `misc/` folders are excluded, and misc is "frozen and unmaintained".
  - Claude Code plugin and marketplace; AGENTS.md and CLAUDE.md.
  - No hooks, no commands and no runtime.
  - Sources: [plugin.json](https://github.com/mattpocock/skills/blob/main/.claude-plugin/plugin.json); [SCOPE.md](https://github.com/mattpocock/skills/blob/main/SCOPE.md)
- **What it does:** "My agent skills that I use every day to do real engineering - not vibe coding". They are small, composable skills, set explicitly against frameworks that "own the process" (GSD, BMAD, Spec-Kit) — [README](https://github.com/mattpocock/skills/blob/main/README.md)
- **Main skills:**
  - `/grill-me` and `/grill-with-docs` (alignment interviews, a shared glossary, ADRs), described as "my most popular skills".
  - `/tdd`, `/diagnosing-bugs`, `/to-spec`, `/to-tickets`, `/triage`, `/implement`, `/code-review`, `/improve-codebase-architecture`, `/domain-modeling`, `/pr`, `/retro` and `/handoff`.
  - Source: [README](https://github.com/mattpocock/skills/blob/main/README.md)
- **Harnesses:**
  - Claude Code: `claude plugin install mattpocock-skills@claude-plugins-official`.
  - Codex: `codex plugin marketplace add mattpocock/skills`.
  - GitHub Copilot CLI: a plugin, plus an `extraKnownMarketplaces` entry in `~/.copilot/settings.json`.
  - Gemini CLI: `gemini skills install … --path skills/engineering` and `skills/productivity`, with manual updates.
  - Others via `npx skills@latest add` (cursor, opencode, devin, windsurf, amp, pi).
  - Grok CLI and Antigravity CLI are not named.
  - Source: [README](https://github.com/mattpocock/skills/blob/main/README.md)
- **Setup:**
  - No runtime needed. The `npx skills` route needs Node.
  - `/setup-matt-pocock-skills` runs once per repo and asks which issue tracker to use (GitHub, GitLab, local files), which triage labels apply, and where docs go.
  - Source: [README](https://github.com/mattpocock/skills/blob/main/README.md)
- **Privacy and safety:**
  - **Telemetry:** none found. There are no telemetry or analytics files in the tree, and the README's only outbound mention is a newsletter link — [repo tree](https://github.com/mattpocock/skills)
  - **Updates:** handled by the plugin manager ("Updates itself by default").
  - **Hooks:** none.
  - **Untrusted content:** issue-tracker skills (triage, to-tickets) read and write tickets in the tracker the user picks.
  - **Advisories:** none published.
  - Source: [README](https://github.com/mattpocock/skills/blob/main/README.md)
- **Headless:** yes (Markdown only). Engineering skills need a repo; productivity skills such as grill-me, teach and handoff do not.

#### 3. addyosmani/agent-skills
- **Facts:**
  - URL https://github.com/addyosmani/agent-skills, owned by Addy Osmani (individual account).
  - Licence MIT (LICENSE read).
  - 123,643 stars and 12,858 forks on 2026-12-09.
  - Last commit and release 0.6.19 on 2026-12-03; about 112 contributors.
  - Source: [repo](https://github.com/addyosmani/agent-skills)
- **Formats:**
  - 26 SKILL.md.
  - 10 lifecycle commands with wrappers per harness: Claude `.claude/commands`, Gemini `.gemini/commands` (TOML), and Antigravity `commands/*.toml` plus `plugin.json`.
  - 5 agents: accessibility-auditor, code-reviewer, security-auditor, test-engineer and web-performance-auditor.
  - Claude plugin and marketplace, Codex plugin (`.codex-plugin`, `.agents/plugins/marketplace.json`), and a Copilot CLI root `plugin.json`.
  - `evals/` holds 26 routing case files.
  - Sources: [README](https://github.com/addyosmani/agent-skills/blob/main/README.md); [plugin.json](https://github.com/addyosmani/agent-skills/blob/main/.claude-plugin/plugin.json)
- **What it does:** "Production-grade engineering skills for AI coding agents". It encodes senior-engineer workflows across Define, Plan, Build, Verify, Review and Ship — [README](https://github.com/addyosmani/agent-skills/blob/main/README.md)
- **Main commands and skills:**
  - Commands: `/spec`, `/plan`, `/build` (with `/build auto`), `/test`, `/constraints`, `/review`, `/webperf`, `/a11y`, `/code-simplify` and `/ship`.
  - Skills include spec-driven-development, planning-and-task-breakdown, incremental-implementation, test-driven-development, debugging-and-error-recovery, code-review-and-quality, security-and-hardening, interview-me and shipping-and-launch.
  - Source: [README](https://github.com/addyosmani/agent-skills/blob/main/README.md)
- **Harnesses:**
  - Claude Code ("recommended"; marketplace `addy-agent-skills`).
  - Codex CLI v0.122+ (native plugin).
  - Gemini CLI (`gemini skills install … --path skills`).
  - Antigravity CLI (`agy plugin install`). Known limitation: legacy wrapper commands are not discoverable, so invoke the skills directly.
  - GitHub Copilot CLI (plugin; skills only, lifecycle wrappers not registered).
  - Also OpenCode, Cursor (manual), Command Code, and "70+ agents" via `npx skills add`.
  - Grok is not named.
  - Source: [README](https://github.com/addyosmani/agent-skills/blob/main/README.md)
- **Setup:**
  - No runtime for skills.
  - The optional SessionStart script needs `jq`.
  - The browser-testing-with-devtools skill uses Chrome DevTools MCP (needs Chrome).
  - Source: [session-start.sh](https://github.com/addyosmani/agent-skills/blob/main/hooks/session-start.sh); [README](https://github.com/addyosmani/agent-skills/blob/main/README.md)
- **Privacy and safety:**
  - **Telemetry:** none found in the tree.
  - **Hooks:** shipped but not wired. The session-start script says it is "Not wired by the plugin", because Claude Code and Codex already route skills natively. The sdd-cache and simplify-ignore hooks are also optional.
  - **Advisories:** none published.
  - Source: [session-start.sh](https://github.com/addyosmani/agent-skills/blob/main/hooks/session-start.sh)
- **Headless:** yes. It needs a repo. Skip the DevTools skill without a browser.

#### 4. EveryInc/compound-engineering-plugin
- **Facts:**
  - URL https://github.com/EveryInc/compound-engineering-plugin, owned by Every (company org). Maintained by Kieran Klaassen and Trevin Chow.
  - Licence MIT (LICENSE read).
  - 26,377 stars and 2,061 forks on 2026-12-09.
  - Last commit 2026-12-08; release compound-engineering-v3.40.0 on 2026-11-30; about 117 contributors.
  - Sources: [repo](https://github.com/EveryInc/compound-engineering-plugin); [README](https://github.com/EveryInc/compound-engineering-plugin/blob/main/README.md)
- **Formats:**
  - 39 skills. The tree has 47 SKILL.md, including test fixtures.
  - 42 agent Markdown files and 9 command files.
  - Plugin manifests for Claude (`.claude-plugin`), Codex (`.codex-plugin`), Cursor, Grok (`.grok-plugin`), Antigravity (`.antigravity-plugin`, `.agy`), Devin, Kimi and omp; also `.agents/plugins/marketplace.json`.
  - A Bun-based CLI (`@every-env/compound-plugin`) converts and installs for other tools.
  - No hooks shipped (only test fixtures).
  - Sources: [repo tree](https://github.com/EveryInc/compound-engineering-plugin); [PRIVACY.md](https://github.com/EveryInc/compound-engineering-plugin/blob/main/PRIVACY.md)
- **What it does:** "AI skills that make each unit of engineering work easier than the last". The loop is brainstorm, plan, build, review, then "capture what you learned" so the next change benefits; "80% is in planning and review, 20% is in execution" — [README](https://github.com/EveryInc/compound-engineering-plugin/blob/main/README.md)
- **Main skills:** `/ce-brainstorm`, `/ce-plan`, `/ce-work`, `/ce-code-review`, `/ce-doc-review`, `/ce-compound`, `/ce-debug`, `/ce-commit-push-pr`, `/ce-resolve-pr-feedback`, `/ce-worktree`, `/ce-test-browser`, `/lfg`, `ce-explain` and `ce-pov` ("oracle this" adds independent model opinions) — [README](https://github.com/EveryInc/compound-engineering-plugin/blob/main/README.md); [skills tree](https://github.com/EveryInc/compound-engineering-plugin/tree/main/skills)
- **Harnesses:**
  - "Runs on 14 agent hosts".
  - Claude Code (own marketplace), Cursor (marketplace), Codex App (custom marketplace) and Codex CLI (`codex plugin marketplace add`).
  - Also Kimi Code CLI, Cline, Grok Build CLI, Devin CLI, GitHub Copilot, Factory Droid, Qwen Code, OpenCode, Pi, oh-my-pi and Antigravity CLI.
  - Gemini CLI appears in PRIVACY.md as a host example but not in the README install list.
  - Source: [README](https://github.com/EveryInc/compound-engineering-plugin/blob/main/README.md)
- **Setup:**
  - No runtime for native plugin installs.
  - The converter CLI uses Bun or npm.
  - Optional integrations: Context7 MCP (`https://mcp.context7.com/mcp`) and Proof (`https://www.proofeditor.ai`). Image-generation and cloud-upload skills call their own APIs "when explicitly used".
  - Source: [PRIVACY.md](https://github.com/EveryInc/compound-engineering-plugin/blob/main/PRIVACY.md)
- **Privacy and safety:**
  - **Telemetry:** none ("The plugin package does not include telemetry or analytics code"; no background upload service).
  - **Hooks:** none.
  - **Advisories:** none published.
  - Source: [PRIVACY.md](https://github.com/EveryInc/compound-engineering-plugin/blob/main/PRIVACY.md)
- **Headless:** yes. It needs a repo. The ce-test-browser and ce-test-xcode skills need a browser or Xcode.

#### 5. github/spec-kit
- **Facts:**
  - URL https://github.com/github/spec-kit, owned by GitHub (vendor).
  - Licence MIT (LICENSE read).
  - 154,671 stars and 13,887 forks on 2026-12-09.
  - Last commit 2026-12-08; release v1.4.9 on 2026-12-08; about 379 contributors.
  - Source: [repo](https://github.com/github/spec-kit)
- **Formats:**
  - A Python CLI, `specify-cli` (`uv tool install specify-cli`), whose `specify init --integration <agent>` writes per-agent skills and commands into a project.
  - Extensions, presets, workflows, bundles and catalogs (community and private).
  - AGENTS.md. Not a Claude plugin marketplace.
  - The integrations folder has 40 entries, 37 of them named agents, including `claude`, `codex`, `copilot`, `gemini`, `grok` and `agy`.
  - Sources: [README](https://github.com/github/spec-kit/blob/main/README.md); [integrations](https://github.com/github/spec-kit/tree/main/src/specify_cli/integrations)
- **What it does:** "gives AI coding agents structured processes, reusable templates, and documented outcomes". Spec-Driven Development ships in core; bug fixing and idea assessment are bundled extensions — [README](https://github.com/github/spec-kit/blob/main/README.md)
- **Commands:** `/speckit-constitution`, `/speckit-specify`, `/speckit-plan`, `/speckit-tasks`, `/speckit-implement` and `/speckit-converge` ("Repeat implement and converge until convergence reports Converged") — [README](https://github.com/github/spec-kit/blob/main/README.md)
- **Harnesses:** agent-agnostic. The README's examples use GitHub Copilot. All six target harnesses have integration keys — [integrations](https://github.com/github/spec-kit/tree/main/src/specify_cli/integrations)
- **Setup:**
  - Python 3.11+, uv and a supported agent.
  - Dependencies include typer, rich, pyyaml, pydantic, lark and the `mcp` Python SDK.
  - Air-gapped installs are documented ("Work offline or behind a firewall").
  - Sources: [pyproject.toml](https://github.com/github/spec-kit/blob/main/pyproject.toml); [README](https://github.com/github/spec-kit/blob/main/README.md)
- **Privacy and safety:**
  - **Telemetry:** none found. No telemetry module in the tree, and the README does not mention any.
  - **Update checks:** a self-upgrade command exists (`src/specify_cli/selfs/command_upgrade.py`, `docs/upgrade.md`).
  - **Hooks:** extension hooks and "extension runtime events" can react to agent lifecycle events, but only when you install extensions.
  - **Community catalogs:** "Catalog listings are not audits or endorsements, so review community source code before installing".
  - **Advisories:** none published.
  - Sources: [repo tree](https://github.com/github/spec-kit); [README](https://github.com/github/spec-kit/blob/main/README.md)
- **Headless:** yes (CLI with flags). It writes into a project directory.

#### 6. Fission-AI/OpenSpec
- **Facts:**
  - URL https://github.com/Fission-AI/OpenSpec, owned by Fission AI (org); maintainer @0xTab on X.
  - Licence MIT (LICENSE read).
  - 76,733 stars and 5,267 forks on 2026-12-09.
  - Last commit 2026-12-08; v2.3.0 on 2026-12-02; about 150 contributors.
  - Source: [repo](https://github.com/Fission-AI/OpenSpec)
- **Formats:**
  - Node CLI `@fission-ai/openspec` (bin `openspec`, engines node >=22.20.0). Also installs via a curl script from openspec.dev, Homebrew or Nix.
  - `openspec init` writes skills for "30+ tools"; 32 SKILL.md in the repo; AGENTS.md.
  - Sources: [package.json](https://github.com/Fission-AI/OpenSpec/blob/main/package.json); [README](https://github.com/Fission-AI/OpenSpec/blob/main/README.md)
- **What it does:** lightweight spec-driven development ("fluid not rigid … built for brownfield"). Each change gets a proposal, spec deltas, a design and tasks, then is applied and archived. "Stores" (beta) keep planning in a shared repo — [README](https://github.com/Fission-AI/OpenSpec/blob/main/README.md)
- **Skills:**
  - Default profile: `/openspec-explore`, `/openspec-propose`, `/openspec-apply-change` and `/openspec-archive-change`.
  - The expanded profile adds new, continue, ff, verify, bulk-archive and onboard.
  - Codex invokes them as `$openspec-propose`.
  - Source: [README](https://github.com/Fission-AI/OpenSpec/blob/main/README.md)
- **Privacy and safety:**
  - **Telemetry:** on by default ("unset means on").
    - It sends a PostHog `command_executed` event with only the command name and version to `https://edge.openspec.dev`, with `$ip: null`.
    - Opt out with `OPENSPEC_TELEMETRY=0`, `DO_NOT_TRACK=1` or `openspec config set telemetry.enabled false`. It is auto-disabled when `CI=true`.
    - It shows a first-run notice.
    - Sources: [telemetry spec](https://github.com/Fission-AI/OpenSpec/blob/main/openspec/specs/telemetry/spec.md); [src/telemetry/index.ts](https://github.com/Fission-AI/OpenSpec/blob/main/src/telemetry/index.ts); [README](https://github.com/Fission-AI/OpenSpec/blob/main/README.md)
  - **Update command:** `openspec update` exists; the latest commit is "feat(update): report whether an update would prompt" — [repo](https://github.com/Fission-AI/OpenSpec)
  - **Hooks:** none.
  - **Advisories:** none published.
- **Headless:** yes (with CI=true or the env opt-out). It needs a repo.

#### 7. garrytan/gstack
- **Facts:**
  - URL https://github.com/garrytan/gstack, owned by Garry Tan; the README says "President & CEO of Y Combinator".
  - Licence MIT (LICENSE read).
  - 142,981 stars and 21,279 forks on 2026-12-09.
  - Last commit 2026-12-09; v1.109.2.0 on 2026-12-08; about 18 contributors.
  - Sources: [repo](https://github.com/garrytan/gstack); [README](https://github.com/garrytan/gstack/blob/main/README.md)
- **Formats:**
  - 75 SKILL.md, described as "62 shipped top-level skills", organised as a default "Core-10" plus opt-in packs.
  - A Claude Code plugin (marketplace `garrytan/gstack`).
  - Its own `./setup`, a 332 KB bash script, which links skills into `~/.claude/skills/`, compiles local tools with Bun, and registers hooks.
  - `--host` targets for other agents.
  - Sources: [README](https://github.com/garrytan/gstack/blob/main/README.md); [docs/hosts.md](https://github.com/garrytan/gstack/blob/main/docs/hosts.md)
- **What it does:** "ship agent-written code you can trust". A small "engineering team" of skills: `/office-hours` pushes back on the idea, `/autoplan` reviews plans, `/review` reads diffs for production bugs, `/qa` opens a real browser, and `/gstack-ship` runs tests and a review panel and opens a PR with its evidence — [README](https://github.com/garrytan/gstack/blob/main/README.md)
- **Default skills:**
  - Core-10: `/office-hours`, `/autoplan`, `/plan-ceo-review`, `/plan-eng-review`, `/review`, `/qa`, `/gstack-ship`, `/careful`, `/freeze` and `/unfreeze`, plus `/gstack-upgrade`.
  - Opt-in packs: design, release (`/build-check`, `/land-and-deploy`), ops (`/retro`), dev-tools (`/guard`), browser (`/browse`), iOS, memory and Capy factory.
  - Source: [README](https://github.com/garrytan/gstack/blob/main/README.md)
- **Harnesses:**
  - Claude Code and OpenAI Codex CLI have "full" tier.
  - Experimental tier: OpenCode, Cursor, Factory Droid, Kiro, GitHub Copilot CLI, Antigravity CLI, Gemini CLI, OpenClaw and Hermes.
  - Grok is mentioned among "agent harnesses".
  - Outside review needs a signed-in Codex CLI.
  - Source: [docs/hosts.md](https://github.com/garrytan/gstack/blob/main/docs/hosts.md)
- **Setup:** needs Claude Code, Git and Bun v1.4.2+. Setup "auto-installs a pinned, checksum-verified" Bun if it is missing or too old. The browser pack drives a real browser — [README](https://github.com/garrytan/gstack/blob/main/README.md)
- **Privacy and safety:**
  - **Telemetry:** opt-in, asked once on first run.
    - Tiers are off, anonymous and community; community adds a stable device ID.
    - Each skill run sends skill name, outcome, duration, version, OS, host agent, model family and redacted error text to Supabase (`frugpmstpnojnhfyimgv.supabase.co`).
    - "What's never sent: code, file paths, repo names, branch names, prompts".
    - Sources: [docs/privacy.md](https://github.com/garrytan/gstack/blob/main/docs/privacy.md); [supabase/config.sh](https://github.com/garrytan/gstack/blob/main/supabase/config.sh)
  - **Update check:** "on by default, regardless of telemetry".
    - Runs a `git ls-remote` of github.com/garrytan/gstack, a GET of `VERSION` from raw.githubusercontent.com, and sometimes the api.github.com compare endpoint.
    - With telemetry on, it also posts version and OS to Supabase.
    - Turn off with `gstack-config set update_check false`.
    - Sources: [docs/privacy.md](https://github.com/garrytan/gstack/blob/main/docs/privacy.md); [bin/gstack-update-check](https://github.com/garrytan/gstack/blob/main/bin/gstack-update-check)
  - **Third parties:** "Outside reviews (on by default; the first one prints a notice)".
    - Plan reviews, `/review`, `/gstack-ship` and others send "the review prompt and the relevant code, diff or plan" to Codex (under Claude Code) or Claude Code (under Codex), using the user's own login.
    - Turn off with `gstack-config set codex_reviews disabled`.
    - Source: [docs/privacy.md](https://github.com/garrytan/gstack/blob/main/docs/privacy.md)
  - **Hooks and config writes:**
    - Setup "adds three hooks to `~/.claude/settings.json` non-interactively": a PreToolUse destructive-command guard on Bash and PowerShell, a Stop skill-contract hook, and a Stop session-cleanup hook.
    - Plan-tune AskUserQuestion hooks are optional; `--team` adds a SessionStart auto-update hook.
    - It keeps local state in `~/.gstack/`.
    - Sources: [README](https://github.com/garrytan/gstack/blob/main/README.md); [docs/privacy.md](https://github.com/garrytan/gstack/blob/main/docs/privacy.md)
  - **Advisory:** GHSA-249x-w96r-pw6c (high, published 2026-10-20). Bun read `.env` and a `bunfig.toml` `preload` from the repository gstack ran in, so a hostile repo could run code. Affects versions below 1.91.159.0; fixed by starting Bun with `--no-env-file --config=/dev/null` — [advisory](https://github.com/garrytan/gstack/security/advisories/GHSA-249x-w96r-pw6c)
  - **Untrusted web content:** `/qa` and `/browse` open real websites. The telemetry schema logs "Prompt-injection detections", which shows gstack scans pages for injection — [docs/privacy.md](https://github.com/garrytan/gstack/blob/main/docs/privacy.md)
- **Headless:** possible with Claude or Codex in a container. It needs Bun, writes global config, and needs Chromium for the browser pack. It needs a repo; review and ship work on diffs and PRs.

#### 8. affaan-m/ECC (formerly everything-claude-code)
- **Facts:**
  - URL https://github.com/affaan-m/ECC, owned by Affaan Mustafa (individual). He also sells "ECC Pro", a hosted GitHub App, "Private repos from $19/seat/mo".
  - Licence MIT (LICENSE read).
  - 319,781 stars and 46,835 forks on 2026-12-09.
  - Last commit 2026-11-20; v2.2.3 on 2026-10-01; about 547 contributors.
  - Sources: [repo](https://github.com/affaan-m/ECC); [README](https://github.com/affaan-m/ECC/blob/main/README.md)
- **Formats:**
  - The plugin manifest advertises "72 agents, 328 skills, 99 legacy command shims". The tree holds 1,089 SKILL.md (including translations and per-harness copies), 454 command files and 311 agent files.
  - Manifests for Claude (`ecc@ecc`), Codex, Grok (`.grok-plugin`), Antigravity and Qoder; adapters for Cursor, Kiro, Trae, CodeBuddy and OpenCode.
  - Rules (AGENTS.md, CLAUDE.md, `rules/`).
  - `install.sh` hands off to a Node installer; `npx ecc-universal@2.2.3 setup` is the recommended route.
  - Sources: [plugin.json](https://github.com/affaan-m/ECC/blob/main/.claude-plugin/plugin.json); [install.sh](https://github.com/affaan-m/ECC/blob/main/install.sh); [README](https://github.com/affaan-m/ECC/blob/main/README.md)
- **What it does:** "a coordinated engineering system and toolbox" that "plans before it builds, verifies changes with tests, reviews its own work from a fresh context, remembers what matters". The loop is plan, test, implement, review, verify, remember, improve, with "AgentShield" scanning of prompts, hooks and MCP config — [README](https://github.com/affaan-m/ECC/blob/main/README.md)
- **Harnesses:**
  - Claude Code is "Stable primary"; Codex is a "Supported native plugin".
  - Antigravity is an "Experimental native plugin adapter"; GitHub Copilot CLI is a "Beta project adapter" without hooks; Gemini is an "Experimental/minimal" adapter.
  - Grok has a `.grok-plugin` manifest but no row in the support table.
  - Source: [README Platform Support](https://github.com/affaan-m/ECC/blob/main/README.md#platform-support)
- **Setup:**
  - Node.js 18+; Git and Claude Code 2.1+ for plugin setup.
  - The installer runs `npm install --ignore-scripts`.
  - The repo-root `.mcp.json` lists `chrome-devtools-mcp@1.10.1` via `npx`, while the plugin manifest declares `"mcpServers": {}`.
  - Sources: [README](https://github.com/affaan-m/ECC/blob/main/README.md); [install.sh](https://github.com/affaan-m/ECC/blob/main/install.sh); [.mcp.json](https://github.com/affaan-m/ECC/blob/main/.mcp.json)
- **Privacy and safety:**
  - **Hooks:** on by default (`hooks_enabled` defaults to true; `hook_profile` defaults to "standard").
    - `hooks/hooks.json` holds 28 hooks across 8 events: PreToolUse 10, Stop 8, UserPromptSubmit 2, SessionStart 2, PostToolUse 2, PostToolUseFailure 2, PreCompact 1 and SessionEnd 1.
    - Sources: [plugin.json](https://github.com/affaan-m/ECC/blob/main/.claude-plugin/plugin.json); [hooks.json](https://github.com/affaan-m/ECC/blob/main/hooks/hooks.json)
  - **Metrics hook:** writes locally to `/tmp/ecc-metrics-{session}.json`; no network calls found — [ecc-metrics-bridge.js](https://github.com/affaan-m/ECC/blob/main/scripts/hooks/ecc-metrics-bridge.js)
  - **Third parties:** `/astra-review` "sends Claude-written code to GPT-6-Astra" through the local Codex CLI with the user's ChatGPT login, when invoked — [README](https://github.com/affaan-m/ECC/blob/main/README.md)
  - **Lookalike risk:** the README warns "Official sources only", listing only the GitHub repo and specific npm packages — [README](https://github.com/affaan-m/ECC/blob/main/README.md)
  - **Advisories:** none published.
- **Headless:** the core runs on Linux (Node). It is large and needs a repo.

#### 9. bmad-code-org/BMAD-METHOD
- **Facts:**
  - URL https://github.com/bmad-code-org/BMAD-METHOD, owned by BMad Code, LLC (org).
  - Licence: the LICENSE file is MIT plus an appended "TRADEMARK NOTICE", which is why GitHub reports NOASSERTION. The trademarks "are not licensed under the MIT License".
  - 56,393 stars and 6,242 forks on 2026-12-09.
  - Last commit and v7.2.1 on 2026-12-07; about 167 contributors.
  - Sources: [LICENSE](https://github.com/bmad-code-org/BMAD-METHOD/blob/main/LICENSE); [TRADEMARK.md](https://github.com/bmad-code-org/BMAD-METHOD/blob/main/TRADEMARK.md)
- **Formats:**
  - Agent Skills: 57 SKILL.md in modules (core-tools, method, toolsmith, founder, creative), plus TEA, Loop and GDS from other repos.
  - The installer is `npx bmad-method` (headless form: `npx bmad-method install -m method -t claude-code -y`).
  - Native plugin marketplaces at bmad-code-org/bmad-plugins for Claude Code and Codex ("only uv is required"), plus the skills CLI.
  - Source: [README](https://github.com/bmad-code-org/BMAD-METHOD/blob/main/README.md)
- **What it does:** "Agile Ai Driven Development — turn an idea or change request into working software without giving up the thinking". A "BMad Agent" acts as chief of staff over specialist persona agents. Small changes go "straight to `bmad-build`"; larger work scales into specs, UX, architecture and tickets — [README](https://github.com/bmad-code-org/BMAD-METHOD/blob/main/README.md)
- **Harnesses:** Claude Code, Codex and Cursor are named; others via the skills CLI — [README](https://github.com/bmad-code-org/BMAD-METHOD/blob/main/README.md)
- **Setup:** uv, Node.js 22+ with npm, and Git. Plugin installs need only uv — [README](https://github.com/bmad-code-org/BMAD-METHOD/blob/main/README.md)
- **Privacy and safety:**
  - **Telemetry:** none found in the tree.
  - **Hooks:** `.agents/hooks.json` is named "bmad-repo-hooks" and runs `uv run … ../tools/hooks/cli.py`. It appears to serve contributors working on the repo itself (inference).
  - **Advisories:** none published.
  - Source: [.agents/hooks.json](https://github.com/bmad-code-org/BMAD-METHOD/blob/main/.agents/hooks.json)

#### 10. wshobson/agents
- **Facts:**
  - URL https://github.com/wshobson/agents, owned by wshobson (individual). The maintainer founded Major7 Apps, which sells a paid "Verified" layer.
  - Licence MIT (LICENSE read).
  - 43,370 stars and 4,595 forks on 2026-12-09.
  - Last commit 2026-12-08; no releases or tags; about 103 contributors.
  - Source: [README](https://github.com/wshobson/agents/blob/main/README.md)
- **Formats:**
  - Claude marketplace `claude-code-workflows` with 93 plugins (91 local plus 2 external), holding "199 agents, 185 skills, and 103 commands".
  - Cursor marketplace and `.agents/plugins` (Codex).
  - Generated installs for OpenCode, Antigravity CLI, Copilot and Pi (`make install-*`).
  - Source: [README](https://github.com/wshobson/agents/blob/main/README.md)
- **What it does:** one catalog of plugins (Python, JavaScript, review, testing, infrastructure, security and more) written once in Claude plugin format and adapted per harness. Suggested starting plugins: python-development, javascript-typescript, developer-essentials and security-scanning — [README](https://github.com/wshobson/agents/blob/main/README.md)
- **Harnesses:** Claude Code, Codex CLI, Cursor, OpenCode, Antigravity CLI, GitHub Copilot and Pi. Gemini CLI and Grok are not listed — [README](https://github.com/wshobson/agents/blob/main/README.md)
- **Privacy and safety:**
  - Some plugins' hooks fetch and run npm code at run time: protect-mcp and review-agent-governance call `npx protect-mcp@0.32.5` — [sign.sh](https://github.com/wshobson/agents/blob/main/plugins/protect-mcp/hooks/sign.sh); [evaluate.sh](https://github.com/wshobson/agents/blob/main/plugins/protect-mcp/hooks/evaluate.sh)
  - No telemetry found.
  - No advisories published.

#### 11. Smaller or narrower candidates
- **OthmanAdi/planning-with-files:**
  - MIT; 28,448 stars and 2,347 forks; v3.30.0 on 2026-12-06; about 79 contributors.
  - One core skill keeps `task_plan.md`, `findings.md` and `progress.md` on disk ("Work like Manus").
  - Skill-scoped hooks fire on UserPromptSubmit, PreToolUse (Write, Edit, Bash, Read, Glob, Grep), PostToolUse, Stop and PreCompact.
  - Many harness adapters, including Codex hooks.
  - The README carries paid sponsor and affiliate ads for proxy services.
  - Sources: [SKILL.md](https://github.com/OthmanAdi/planning-with-files/blob/master/skills/planning-with-files/SKILL.md); [README](https://github.com/OthmanAdi/planning-with-files/blob/master/README.md)
- **gemini-cli-extensions/conductor:**
  - Apache-2.0; 3,865 stars; last commit 2026-09-01; 6 skills: conductor-setup, conductor-new-track, conductor-implement, conductor-review, conductor-revert and conductor-status.
  - Context, then spec and plan, then implement.
  - Installs as an Antigravity plugin (`agy plugins install`) or a Claude Code plugin. The README no longer documents Gemini CLI.
  - Source: [README](https://github.com/gemini-cli-extensions/conductor/blob/main/README.md)
- **anthropics/claude-plugins-official, Anthropic's own engineering plugins (Claude Code only):**
  - Repo licence Apache-2.0 per the GitHub API.
  - `feature-dev`: 1 command plus code-explorer, code-architect and code-reviewer agents.
  - `code-review`: one PR-review command "using multiple specialized agents with confidence-based scoring".
  - `pr-review-toolkit`: 1 command plus 6 agents.
  - `code-simplifier`: 1 agent.
  - `commit-commands`: 3 commands.
  - `ralph-loop`: 3 commands, a Stop hook and a setup script.
  - Source: [plugins folder](https://github.com/anthropics/claude-plugins-official/tree/main/plugins)
- **Published security advisories:** none for any candidate except gstack's GHSA-249x-w96r-pw6c. The GitHub Advisory Database has no entries for npm `bmad-method`, `@fission-ai/openspec`, `ecc-universal` or `@every-env/compound-plugin`, or for PyPI `specify-cli` (checked 2026-12-09) — [GitHub Advisory Database](https://github.com/advisories)
- **"Agent Plugins 1.0":** I could not confirm which file format this means. The Codex-style `.agents/plugins/marketplace.json` (with `interface` and `policy.installation` fields, the same path as OpenAI's marketplace) is present in Superpowers, ECC, addyosmani/agent-skills, wshobson/agents and Compound Engineering — [superpowers file](https://github.com/obra/superpowers/blob/main/.agents/plugins/marketplace.json); [openai/plugins](https://github.com/openai/plugins/blob/main/.agents/plugins/marketplace.json)

### Inferences

**One-tap fit and proposed defaults.** "Runs best in" is my judgment from each README's tiering. Size: small means under about 30 skills and no runtime; medium means about 30 to 80 skills or a CLI runtime; large means catalogs of 100+ components, global hooks, or a heavy runtime.

| Repo | One tap? | Runs best in (of the six) | Setup hosts | Run-time network | Needs repo | On by default | Size |
|---|---|---|---|---|---|---|---|
| obra/superpowers | **Yes** | claude (also codex and grok via official marketplaces; gemini, copilot and agy supported) | github.com | none, if the installer sets `SUPERPOWERS_DISABLE_TELEMETRY=1` (otherwise primeradiant.com, only when the visual companion is used) | yes (git) | all 15 skills plus the SessionStart hook; visual companion off in headless | small |
| mattpocock/skills | **Yes** | claude (codex and copilot via its marketplace; gemini manual) | github.com | none from the pack; GitHub or GitLab only if chosen as the issue tracker | yes for engineering skills | the 27 plugin skills (engineering plus productivity); not in-progress or misc | small |
| addyosmani/agent-skills | **Yes** | claude (codex, gemini, agy and copilot native) | github.com | none; the DevTools skill needs Chrome and Chrome DevTools MCP (leave off headless) | yes | 26 skills, 10 commands, 5 agents; hooks off as shipped | small to medium |
| EveryInc/compound-engineering-plugin | **Yes** | claude or codex (grok and agy supported) | github.com | none by default; Context7 (mcp.context7.com) and Proof (proofeditor.ai) only when invoked | yes | all 39 skills; optional integrations off | medium |
| github/spec-kit | **Partial**: needs a CLI install plus per-project init, which writes files | any of the six (all have integration keys) | PyPI (uv tool install); GitHub catalogs only when extensions are used | none for core commands (inference); catalogs on demand | yes | core SDD commands; extensions off | medium |
| Fission-AI/OpenSpec | **Partial**: CLI plus per-repo init; set `OPENSPEC_TELEMETRY=0` and `DO_NOT_TRACK=1` | any (30+ tools; codex uses `$` syntax) | registry.npmjs.org, openspec.dev or Homebrew | edge.openspec.dev unless telemetry is disabled | yes | default profile (explore, propose, apply, archive) | small to medium |
| garrytan/gstack | **No as shipped** (advanced only) | claude or codex (others experimental) | github.com plus Bun download | github.com, raw.githubusercontent.com and api.github.com (update check, default on); OpenAI via Codex (outside reviews, default on); Supabase if telemetry opted in; any site `/qa` opens | yes | Core-10 plus 3 global hooks; preset `update_check false`, `codex_reviews disabled`, telemetry off | large |
| affaan-m/ECC | **No** | claude (codex second) | npm registry, github.com | none found from hooks; `/astra-review` sends code to OpenAI on demand | yes | if offered: `hook_profile` minimal, selective install | large |
| bmad-code-org/BMAD-METHOD | **Partial**: plugin path needs uv | claude or codex | github.com, PyPI (uv) | none found | yes | core-tools plus method only | large |
| wshobson/agents | **Per plugin only** (e.g. developer-essentials) | claude | github.com | none for most plugins; npm at run time for the protect-mcp and review-agent-governance hooks | yes | one chosen plugin | small per plugin; large as a catalog |
| OthmanAdi/planning-with-files | Possible, but narrow | claude or codex | github.com | none found | optional | one skill plus 5 hook events | small |
| gemini-cli-extensions/conductor | Possible | agy or claude | github.com | none found | yes | 6 skills | small |

- Superpowers, mattpocock/skills and addyosmani/agent-skills overlap: all three do planning, TDD, debugging and review. A Featured panel could present them as alternatives ("pick one methodology"). Installing more than one stacks competing workflow instructions; mattpocock's README already warns that installing both plugin and skills.sh copies gives "every skill twice".
- Every pack except gstack and ECC can run headless in a Linux container with no browser or GPU. All of them assume a code repo, except a few productivity skills (mattpocock's grill-me, teach and handoff).

### Gaps
- I did not read Superpowers' Node version requirement for the visual companion, or which browser it opens.
- I did not confirm whether ECC's repo-root `.mcp.json` (chrome-devtools-mcp via npx) is loaded when ECC is installed as a Claude plugin.
- I did not establish which vendor or model Compound Engineering's "oracle this" / `ce-pov` contacts for "independent model opinions".
- Spec Kit's `self upgrade` behaviour (manual only, or an automatic check) is not verified. OpenSpec's `update` behaviour beyond the latest commit message is not verified.
- Which host gstack's setup downloads Bun from (it says "pinned, checksum-verified") was not checked.
- Grok CLI support is unverified for mattpocock/skills, addyosmani/agent-skills, BMAD and wshobson/agents: none of their READMEs name it.

## Key question 3: What do practitioners and evaluations say about whether these packs measurably help?

### Takeaway
The measured evidence is thin and mixed:
- **Independent benchmarks:** the only software-engineering-specific one found (SWE-Skills-Bench) shows that most individual SWE skills have no significant effect, and some hurt.
- **Maintainer-run evals:** the most rigorous pack-level evaluation, gstack's own, shows a real gain only for its heavyweight code review (+22.6 points at 8.9× session cost). It shows no measurable gain for planning skills or everyday coding.
- **Other evidence:** for Superpowers, Matt Pocock's skills, Addy Osmani's skills, Compound Engineering and the spec-driven tools, the evidence is anecdotes, small community tests or qualitative team reports (Thoughtworks on OpenSpec). All of it should be labelled weak.

### Cited Findings
- **SWE-Skills-Bench (arXiv 2603.15401; v1 2026-03-16, v2 2026-10-27):**
  - 98 public SWE skills, each paired with a pinned GitHub repo, across 4 agent-model setups, for 3,920 paired runs.
  - "92 of 98 skills have no statistically significant effect"; the average pass ratio moved "only from 76.6% to 76.9%".
  - The best skill gained up to +17.7 points; the worst lost up to −17.0.
  - Helpful skills "supply procedures the agent would otherwise skip"; harmful ones "anchor the agent on their own templates" and override task instructions.
  - Source: [arXiv abstract](https://arxiv.org/abs/2603.15401)
- **SkillsBench (arXiv 2602.12670):** 86 tasks across 11 domains, 7 agent-model setups and 7,308 trajectories.
  - Curated skills improved performance by +16.2 points on average; self-generated skills gave "negligible or negative benefit".
  - Focused skills with 2–3 modules beat comprehensive documentation, and smaller models with skills could match larger ones without.
  - These figures come from a search-result summary of the paper, not a full read.
  - Source: [arXiv](https://arxiv.org/abs/2602.12670); [NeurIPS 2026 poster listing](https://neurips.cc/virtual/2026/poster/139353)
- **SkillBuffBench (arXiv 2611.22017, November 2026):** a protocol crossing skill access (none, curated, auto-selected), memory, four harnesses and several models. It has no results yet ("results will be added once the runs are complete") — [arXiv](https://arxiv.org/abs/2611.22017)
- **gstack-evals (maintainer-run):** each row has 95% intervals and "passed a read by a model from another lab and a rerun by a separate team".
  - `/review`, full procedure, on Opus 5.5: 3.6% vs 26.2% of known blocking bugs flagged, a difference of **+22.6** [+11.0, +33.7]. But "nearly all test bugs came from reviews by gstack or its close relatives, so the test may suit gstack", and "A gstack session cost 8.9 times as much".
  - plan-ceo-review: "+0.0" on Opus 5.5 and GPT-6.1 Sol, and −9.5 on particle-1 (not confirmed).
  - On everyday SWE-bench-Live bugs and features, "Opus fixed slightly fewer with gstack than with no pack".
  - `/cso` was removed after "a plain 'audit this repo for security problems' request named more real security advisories".
  - "installed skills often don't run". A routing-hook line got a skill opened far more often than CLAUDE.md text did.
  - "No person has checked the model judges behind these results."
  - Source: [gstack-evals README](https://github.com/garrytan/gstack-evals)
- **gstack README, "Measured" section (November 2026):**
  - The `/gstack-ship` review panel caught 78.9% of planted bugs vs 42.2% for one plain read on Opus 5.5.
  - The destructive-command guard caught 930 of 948 destructive commands (98.1%) when replaying 254,322 agent Bash commands.
  - The maintainer notes these predate the December 2 defaults, which "have not been re-measured yet".
  - Source: [README](https://github.com/garrytan/gstack/blob/main/README.md)
- **Superpowers community tests:**
  - The most-cited one ran 12 sessions (6 with, 6 without) and reported 9% lower cost, 14% fewer tokens, and better quality on complex tasks only.
  - A reviewer found the value "narrower than the hype" and that it slows small tasks.
  - A separate hands-on test said "it is difficult to isolate how much of the outcome is attributable to the 'Superpowers' layer".
  - These are search-summary findings: small, self-reported samples, so weak evidence.
  - Source: [dev.to write-up](https://dev.to/mikaai/i-tested-anthropic-superpowers-for-3-weeks-here-2kmm); [mejba.me review](https://www.mejba.me/blog/superpowers-plugin-claude-code-review)
- **Thoughtworks Radar on OpenSpec (Trial, November 2026):**
  - Teams report "more predictable agent output and fewer unintended changes than bare prompting" on brownfield code. The caution: agents "generate spec Markdown files prolifically", and keeping the persistent spec current "takes discipline".
  - The April blip advised "re-evaluating the need for SDD tooling as native agent capabilities improve".
  - These are qualitative practitioner reports, not a controlled study.
  - Source: [Thoughtworks Radar](https://www.thoughtworks.com/radar/tools/openspec)
- **Spec-driven tools (Spec Kit, OpenSpec, BMAD):** a 2026 search found feature comparisons and opinion pieces, but no controlled head-to-head study. A "Spec-Driven Development Benchmark 2026" (Uvik Software) was referenced, but I could not read its figures — [dev.to comparison](https://dev.to/willtorber/spec-kit-vs-bmad-vs-openspec-choosing-an-sdd-framework-in-2026-d3j)
- **Other in-repo evals:**
  - addyosmani/agent-skills' evals are 26 routing case files (does the right skill trigger), not outcome tests — [README](https://github.com/addyosmani/agent-skills/blob/main/README.md)
  - wshobson/agents says its LLM-judge and Monte Carlo layers "are not validated against human labels" and "do not prove that a task succeeds". Its measured "Verified" workflows are a paid product — [README](https://github.com/wshobson/agents/blob/main/README.md)

### Inferences
- Where gains show up, they come from narrow procedures the model would otherwise skip, such as a thorough multi-pass review or a destructive-command guard. Whole-process frameworks show no measured gain on outcomes so far: planning ceremonies (gstack plan reviews, null) and big process packs (no controlled data).
- Gains can carry large cost multipliers: gstack's +22.6-point review cost 8.9× per session. Panel copy should not promise speed or quality.
- Whether a skill actually triggers matters as much as its content. Superpowers' SessionStart bootstrap hook and gstack's routing-hook finding both point the same way, so a one-tap install that drops a pack's bootstrap hook may lose most of its effect.
- Featured descriptions should stay modest and factual: say what the pack does, and avoid claims of measured gains, except gstack's published, caveated numbers.

### Gaps
- I found no independent controlled evaluation of Superpowers, mattpocock/skills, addyosmani/agent-skills, Compound Engineering, Spec Kit, OpenSpec, BMAD or ECC as whole packs.
- SkillsBench figures were not read from the paper itself.
- The Uvik SDD benchmark figures were not available.
- No evaluation found compares the same pack across the six harnesses (claude, codex, grok, agy, gemini, copilot).
