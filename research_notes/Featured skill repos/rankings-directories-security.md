# Skill repo rankings, directories, security record and curation practices (as of 9 December 2026)

Reading conventions used throughout:
- **skills.sh readings**: parsed from the data embedded in the skills.sh homepage (the leaderboard's first 600 skills, "All Time" view), read 2026-12-09 08:39 UTC; docs, audits and official pages read 08:42 UTC. "Top-skill installs" means the all-time install count of a repo's most-installed skill. Repos absent from the top 600 have a top skill below 81,720 installs (the count at rank 600).
- **GitHub readings**: stars, licence (SPDX as GitHub detects it), owner type and dates from the GitHub REST API (unauthenticated), read 2026-12-09 08:40–08:55 UTC.
- **Official marketplace readings**: `anthropics/claude-plugins-official` `.claude-plugin/marketplace.json` read 08:44 UTC; `openai/plugins` `.agents/plugins/marketplace.json` read 08:52 UTC.
- No skill repo was cloned, installed or run. Licence and README files were downloaded as data into isolated folders and read with `python3 -I`.

## Directories and leaderboards: which exist, how big, how they rank, what they check before listing

### Takeaway
skills.sh (Vercel) is the de facto install leaderboard, but it lists anything the CLI installs, ranks by raw anonymous install telemetry and checks nothing before listing. Its top 100 is now heavily distorted: 23 of the top 100 entries come from seven repos that have 4–57 GitHub stars and were created in Aug–Oct 2026. The official channels have moved. Anthropic now takes submissions through a reviewed directory, scanning every version and having a person review each new listing. Its GitHub marketplace file is being cut back to Anthropic's own plugins. OpenAI has deprecated `openai/skills` in favour of `openai/plugins`. Gemini CLI was replaced by Antigravity CLI on 18 June 2026. Awesome lists rely on social-proof rules, not security review.

### Cited Findings

**skills.sh (Vercel)**
- Ranking method: "The skills leaderboard ranks skills based on anonymous telemetry data collected from the skills CLI. When users install skills, aggregated usage data helps surface the most popular and useful skills" — [skills.sh docs](https://skills.sh/docs)
- Listing is automatic, with no submission and no review: "Skills appear on the leaderboard automatically through anonymous telemetry when users run npx skills add <owner/repo>." The FAQ says reported problems go to the skill's own GitHub repo — [skills.sh FAQ](https://skills.sh/docs/faq)
- Security statement: "There are routine security audits that assess skills and their contents for malicious content… we cannot guarantee the quality or security of every skill listed on skills.sh. We encourage you to review skills before installing" — [skills.sh docs](https://skills.sh/docs)
- Telemetry disclosure: the CLI collects telemetry by default, and it "includes the skill name, skill files, and a timestamp". Opt out with `DISABLE_TELEMETRY=1` — [skills.sh CLI docs](https://skills.sh/docs/cli). This conflicts with the FAQ, which says it "only tracks aggregate skill installation counts" — [skills.sh FAQ](https://skills.sh/docs/faq)
- Size on 2026-12-09: the "All Time" tab shows **1,718,658** (field `allTimeTotal`, unlabelled, probably skills tracked). The same payload has `totalSkills: 9907`, meaning not stated. The leaderboard's #1 skill is `vercel-labs/skills/find-skills` with **4,737,560** installs — [skills.sh](https://skills.sh/) (parsed embedded data)
- Coincidence warning: the 1,718,658 "All Time" figure is unrelated to the "1.7M installs" malicious campaign below — [skills.sh](https://skills.sh/)
- "Official" page: "Official skills from the companies and organizations that build the technology". Parsed on 2026-12-09: **103 creators, 538 repos, 6,936 skills** (e.g. nvidia 59 repos/1,405 skills; anthropics 18/605; microsoft 51/582; openai 8/278; vercel-labs 43/252) — [skills.sh/official](https://skills.sh/official)
- Audits page: "Combined security audit results from Gen Agent Trust Hub, Socket, and Snyk." On 2026-12-09 the three disagree often: Gen marks every audited top-50 skill "Safe" except `triage` ("Med Risk"), and Socket shows "0 alerts" for all but `media-use` (1 alert), while Snyk rates some legitimate vendor skills "Critical" (e.g. `remotion-best-practices`, `mattpocock/improve-codebase-architecture`) and anomalous repos variously (e.g. `designed-by-ai/design-mobile-apps` "High Risk"). Domain-hosted sources (`uizze.sh`, `open.feishu.cn`) show all three audits "Pending" — [skills.sh/audits](https://skills.sh/audits)
- skills.sh also accepts non-GitHub "domain" sources: `open.feishu.cn` (28 Lark skills in the top 600, most between ~940K and ~981K installs), `uizze.sh`, `proseify.xyz`, `thinkui.xyz` — [skills.sh](https://skills.sh/) (parsed)
- Install-count anomalies (skills.sh readings 2026-12-09 08:39 UTC; GitHub readings 08:43 UTC):
  - `designed-by-ai/skills`: 1,904,990 installs (#3 overall), 57 stars, created 2026-09-04 — [skills.sh](https://skills.sh/); [GitHub API](https://api.github.com/repos/designed-by-ai/skills)
  - `flowkit-labs/skills` (reddit-automation): 1,738,101 installs (#7), 54 stars, created 2026-08-12 — [skills.sh](https://skills.sh/); [GitHub API](https://api.github.com/repos/flowkit-labs/skills)
  - `101-skills/superpowers`: 1,141,364 installs, 41 stars, created 2026-08-31 — [skills.sh](https://skills.sh/); [GitHub API](https://api.github.com/repos/101-skills/superpowers)
  - `magentosh/superpowers`: 979,931 installs, 7 stars, created 2026-08-28. Its description copies inference.sh's ("inference.sh Agent skills for using our API…"), while the real `inference-sh/skills` has 835 stars — [GitHub API](https://api.github.com/repos/magentosh/superpowers); [GitHub API](https://api.github.com/repos/inference-sh/skills)
  - `qu-skills/superpowers`: 942,206 installs, 4 stars. Its four skills logged near-identical 8-week totals: 504,357 / 504,215 / 504,261 / 504,225 — [skills.sh](https://skills.sh/); [GitHub API](https://api.github.com/repos/qu-skills/superpowers)
  - `skills-shell/superpowers`: 936,383 installs, 9 stars — [skills.sh](https://skills.sh/); [GitHub API](https://api.github.com/repos/skills-shell/superpowers)
  - `gencraft-labs/skills`: 916,791 installs, 5 stars, created 2026-10-06. 88% of its installs (809,553) came in the last 8 weeks — [skills.sh](https://skills.sh/); [GitHub API](https://api.github.com/repos/gencraft-labs/skills)
  - Same skill set further down, stars not read: `bankai-skills/superpowers` (697,535), `its-a-skill-issue/superpowers` (659,865), `beltsh/superpowers` (620,692) — [skills.sh](https://skills.sh/)
  - `prime-skills/runcomfy-agent-skills`: 30 skills, top skill 458,018 installs, 73 stars; its own description reads "incremental publish test" — [GitHub API](https://api.github.com/repos/prime-skills/runcomfy-agent-skills)
- Counters are not unique users. Zenity: "These counters are not user-unique"; installs aggregate across skills that share a repo — [Zenity Labs](https://labs.zenity.io/post/attackers-target-agents-via-the-skill-supply-chain)

**Anthropic: Claude directory and `claude-plugins-official`**
- The GitHub marketplace is no longer the third-party channel: "This repository only hosts Anthropic's own plugins… submit yours at claude.ai/directory/manage. Pull requests here are not actively maintained." Also: "`.claude-plugin/marketplace.json` is being phased out for third-party plugins" — [anthropics/claude-plugins-official README](https://github.com/anthropics/claude-plugins-official)
- Disclaimer in the same README: "Anthropic does not control what MCP servers, files, or other software are included in plugins and cannot verify that they will work as intended or that they won't change" — [README](https://github.com/anthropics/claude-plugins-official)
- Size on 2026-12-09: **316 entries**: 41 Anthropic plugins in `/plugins`, 14 in `/external_plugins`, 161 `url` sources, 99 `git-subdir` sources and 1 `command` source. **All 260 git-sourced entries (`url` + `git-subdir`) pin a commit `sha`.** The other 56 are in-repo paths (55) or the single `command` source. Top named authors: Anthropic 41, Google LLC 14, SAP SE 9, AWS 7. Categories: development 123, productivity 70, database 38, monitoring 22, security 18 — [marketplace.json](https://raw.githubusercontent.com/anthropics/claude-plugins-official/HEAD/.claude-plugin/marketplace.json) (parsed)
- Immutable names: "The `name` field in a marketplace entry is an immutable slug". A `renames` map auto-migrates installs — [README](https://github.com/anthropics/claude-plugins-official)
- Who can submit: "Anyone on a paid Claude plan can submit… and Anthropic checks each submission before it's listed." For a bundle, "the first organization to submit a given repository folder holds that listing" — [Claude docs: Publish to the directory](https://claude.com/docs/directory/publish)
- Review: "Anthropic checks every submission before it's listed, and checks a plugin bundle again with each new version… every version gets automated validation and a security scan, and a person reviews a new listing before it goes live." Connectors are listed "Community" by default. "Anthropic may escalate a listing to Verified review" — [Claude docs](https://claude.com/docs/directory/publish)
- Updates: "you keep the listing current by merging to the tracked branch… The directory picks up each commit, scans it, and once it's published serves it to the people who have your plugin." Skills cannot be submitted on their own: "Skills aren't a submission type on their own. Put them in a bundle." — [Claude docs](https://claude.com/docs/directory/publish)
- Organisation verification "needs a paid plan and a proven domain, and a person at Anthropic decides it" — [Claude docs](https://claude.com/docs/directory/publish)
- Telemetry visible to publishers: "a published plugin's Usage tab shows installs, versions, how often each skill and MCP server runs, and error rates" — [Claude docs](https://claude.com/docs/directory/publish)
- Size of the claude.ai directory itself: not found (see Gaps).

**OpenAI: skills catalog and plugins**
- `openai/skills` is deprecated: "**This repository is deprecated.** For current Codex skill and plugin examples, use the OpenAI Plugins repository" — [openai/skills README](https://github.com/openai/skills)
- `openai/skills` structure on 2026-12-09: 44 `SKILL.md` (39 `.curated`, 5 `.system`; `.system` skills "are automatically installed in the latest version of Codex"). Installs go through `$skill-installer`. Each skill has its own `LICENSE.txt` — [README](https://github.com/openai/skills); [tree API](https://api.github.com/repos/openai/skills/git/trees/HEAD?recursive=1)
- `openai/plugins`: "a curated collection of Codex plugin examples". 65 marketplace entries and 541 `SKILL.md` files on 2026-12-09. Entries include superpowers, remotion, hyperframes, supabase, expo, cloudflare, vercel, stripe, higgsfield, figma and notion. Contents are kept as in-repo copies (`plugins/<name>/`), not pins to upstream — [openai/plugins README](https://github.com/openai/plugins); [marketplace.json](https://raw.githubusercontent.com/openai/plugins/HEAD/.agents/plugins/marketplace.json)
- `openai/plugins`: 8,621 stars, no repo-level licence. `openai/skills`: 29,397 stars — [GitHub API](https://api.github.com/repos/openai/plugins); [GitHub API](https://api.github.com/repos/openai/skills)
- I found no public statement of OpenAI's review criteria for third-party plugins (see Gaps).

**Gemini CLI extensions gallery (now Antigravity CLI)**
- Ranking: the gallery lists extensions "ranked by popularity by GitHub stars" (launch post, 8 Oct 2025, eight launch partners: Dynatrace, Elastic, Figma, Harness, Postman, Shopify, Snyk, Stripe) — [Google blog](https://blog.google/technology/developers/gemini-cli-extensions/)
- Listing: automatic. Requires a public GitHub repo, the `gemini-cli-extension` topic and a `gemini-extension.json` manifest. "Our system crawls tagged repositories daily." The only vetting stated: it "will appear in the gallery if it passes validation". No manual review and no security disclaimer described — [geminicli.com releasing docs](https://geminicli.com/docs/extensions/releasing/)
- Versioning: "The `HEAD` commit is always treated as the latest version". Users can pin with `--ref` — [geminicli.com](https://geminicli.com/docs/extensions/releasing/)
- Platform change: the same page says Gemini CLI was replaced by Antigravity CLI on 18 June 2026 — [geminicli.com](https://geminicli.com/docs/extensions/releasing/). Google announced the transition on 19 May 2026 (search summary; post not opened in full) — [Google Developers Blog](https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/)
- `google-gemini/gemini-cli`: 109,809 stars on 2026-12-09 — [GitHub API](https://api.github.com/repos/google-gemini/gemini-cli)
- Gallery size: the gallery page exceeded the fetch limit. Third-party counts conflict (286+ vs ~1,058) and are unverified (see Gaps).

**SkillsMP**
- skillsmp.com returned HTTP 403 to both WebFetch and curl on 2026-12-09, so no primary reading.
- Third-party estimates conflict: "2,000,000+ skills… No published review" (directory reference "verified 2026-09-04") — [agenticskills.io](https://agenticskills.io/ai-skills-directories); ~800,000 indexed GitHub repos with no filter beyond "has 2 stars" — [PromptSpace](https://www.promptspace.in/blog/best-ai-agent-skills-marketplaces-2026); "364,000+" (June 2026) — [AGI Store blog](https://agistore-beta.vercel.app/blog/ai-agent-skills-statistics-2026). These are secondary, possibly self-interested sources.

**ClawHub (OpenClaw registry)**
- Publishing is by CLI (`clawhub skill publish`) or GitHub import. The homepage advertises "signed manifests," "moderated releases," "scanners," "review-bots," "org trust" without detail — [clawhub.ai](https://clawhub.ai/)
- At the time of ClawHavoc (Feb 2026), ClawHub was "open by default". The only stated publishing restriction was a GitHub account at least one week old. Reporting rules: "Each user can have up to 20 active reports at a time" and "Skills with more than 3 unique reports are auto-hidden by default" — [The Hacker News](https://thehackernews.com/2026/02/researchers-find-341-malicious-clawhub.html)
- VirusTotal scanning (7 Feb 2026): "All skills published to ClawHub are now scanned". Benign → auto-approved; suspicious → warning, still available; malicious → "blocked from download immediately". "All active skills are re-scanned daily" — [OpenClaw blog](https://www.openclaw.ai/blog/virustotal-partnership)
- Partnership with NVIDIA on 1 June 2026 to screen skills — [Unit 42](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk/)
- Size: total registry count not shown on the homepage. `VoltAgent/awesome-openclaw-skills` describes "5,400+ skills filtered and categorized from the official OpenClaw Skills Registry" (its README says "5300+") — [GitHub search API](https://api.github.com/search/repositories?q=topic:agent-skills&sort=stars); [README](https://github.com/VoltAgent/awesome-openclaw-skills). `openclaw/clawhub`: 9,579 stars — [GitHub API](https://api.github.com/repos/openclaw/clawhub)

**GitHub awesome lists (stars on 2026-12-09; curation rules)**
- `ComposioHQ/awesome-claude-skills`: 81,294 stars, no licence. Hosts skill folders in-repo. Rules: "real use case", "Be tested", "Be safe - Confirm before destructive operations" — [GitHub search API](https://api.github.com/search/repositories?q=awesome+skills+in:name&sort=stars); [CONTRIBUTING](https://github.com/ComposioHQ/awesome-claude-skills/blob/HEAD/CONTRIBUTING.md)
- `hesreallyhim/awesome-claude-code`: 59,699 stars. Ground rules: a resource must be at least 14 days old with continued commits, OR have at least 100 stars. One recommendation at a time, via the issue form only. "Recommendations are reviewed in a best-effort way". The bot "is a mechanical form-validator, it does not review the quality". Recommendations "must be created by human beings" — [CONTRIBUTING](https://github.com/hesreallyhim/awesome-claude-code/blob/HEAD/CONTRIBUTING.md)
- `VoltAgent/awesome-agent-skills`: 37,942 stars, badge "Skills-1497+", "Hand-picked, not AI-slop generated". Requirement: "Skill must have real community usage… Brand new skills that were just created are not accepted". Links only — [CONTRIBUTING](https://github.com/VoltAgent/awesome-agent-skills/blob/HEAD/CONTRIBUTING.md); [README](https://github.com/VoltAgent/awesome-agent-skills)
- `travisvn/awesome-claude-skills`: 16,043 stars, no licence. Has added a "social proof" requirement. No "SaaS Wrappers". Asks for licence information — [CONTRIBUTING](https://github.com/travisvn/awesome-claude-skills/blob/HEAD/CONTRIBUTING.md)
- Other large lists: `VoltAgent/awesome-openclaw-skills` 54,182; `sickn33/agentic-awesome-skills` 51,197 ("3,000+ reusable AI agent skills"); `composio-community/awesome-codex-skills` 17,553 (no licence); `BehiSecc/awesome-claude-skills` 10,539 (no licence); `github/awesome-copilot` 41,961 (vendor-run, community-contributed) — [GitHub search API](https://api.github.com/search/repositories?q=topic:agent-skills&sort=stars)
- The spec repo `agentskills/agentskills` has 28,017 stars — [GitHub search API](https://api.github.com/search/repositories?q=topic:agent-skills&sort=stars)

### Inferences
- No directory has a ranking signal that cannot be gamed. skills.sh installs come from unauthenticated CLI telemetry. Stars can be faked (see the security section). Gallery rank by stars inherits the same weakness.
- A cross-signal ratio test separates the anomalies cleanly. In the top 30, top-skill installs per GitHub star run from about 1.4 (obra/superpowers) to about 500 (microsoft/azure-skills). The seven anomalous top-100 repos run from about 27,800 to 235,000 installs per star, and `prime-skills/runcomfy-agent-skills` is about 6,300. A cap of about 1,000 installs per star would drop all of them. Among vendor repos it would also drop only `prisma/skills` (about 5,700) and `neondatabase/agent-skills` (about 2,700). Those two would need the vendor-org identity check instead. Ratios are computed from the readings above.
- Only Anthropic's directory publicly commits to a human review before listing plus a scan on every version. skills.sh, the Gemini gallery, SkillsMP and the awesome lists do not vet code. ClawHub relies on automated scanning plus report-driven hiding.
- The models differ on pinning. `claude-plugins-official` pins commit SHAs (all 260 git entries) and `openai/plugins` keeps in-repo copies. Anthropic's portal, the Gemini gallery (HEAD = latest) and skills.sh follow the upstream branch. A one-tap panel should copy the pinned model.
- The skills.sh "official" flag is incomplete for vendor repos. `heygen-com/hyperframes`, `larksuite/cli`, `google/agents-cli`, `obsidianmd/obsidian-skills` and `greensock/gsap-skills` are vendor-owned but not flagged.

### Gaps
- skills.sh's meaning of `allTimeTotal` (1,718,658) and `totalSkills` (9,907) is not documented. Whether `npx skills add owner/repo` counts one install per skill (bundle inflation) is not documented either. The near-uniform per-skill counts in bundles (e.g. each Azure skill ~265K installs in 8 weeks) suggest it does.
- I found no published size for the claude.ai directory, no list of Verified plugins, and no SLA for review.
- I found no OpenAI statement of review criteria for third-party Codex plugins.
- Gemini/Antigravity gallery size not read (page exceeded 10 MB fetch limit). Whether the gallery still runs under Antigravity is not confirmed.
- SkillsMP blocked automated access. Its size, ranking and listing rules are known only from conflicting secondary sources.
- ClawHub's total size on 2026-12-09 not found.

## The top 30 most-used skill repos (signals read 2026-12-09)

### Takeaway
Combining GitHub stars with skills.sh top-skill installs, the most-used skill repos are led by `mattpocock/skills`, `anthropics/skills`, `Leonxlnx/taste-skill`, `heygen-com/hyperframes` and `obra/superpowers`. Engineering-workflow and frontend-design repos dominate. Vendor repos (Vercel, Remotion, Microsoft Azure, Lark, Google, Supabase) rank high on installs but have modest star counts. No security-tool repo reaches the top 30.

### Cited Findings

Method: pool of 51 skill-centric repos, drawn from (a) every GitHub source among skills.sh's top 600 skills, (b) GitHub topic searches (`agent-skills`, `claude-skills`, `claude-code-skills`, `codex-skills`, `agent-skill`, `claude-code-plugin`) sorted by stars, and (c) official marketplace entries. Excluded: apps or libraries where skills are incidental (e.g. `shadcn-ui/ui`, whose `shadcn` skill has 271,099 + 178,417 installs under two sources), awesome lists, anomalous repos (below), and archived or deprecated repos. Composite = mean of rank by stars and rank by top-skill installs. Repos absent from skills.sh's top 600 are tied last on installs. Sources: stars, licence, owner and dates from `https://api.github.com/repos/<owner>/<repo>` (2026-12-09 08:40–08:55 UTC); installs from [skills.sh](https://skills.sh/) (2026-12-09 08:39 UTC); listings from [claude-plugins-official marketplace.json](https://raw.githubusercontent.com/anthropics/claude-plugins-official/HEAD/.claude-plugin/marketplace.json) ("CPO"), [openai/plugins marketplace.json](https://raw.githubusercontent.com/openai/plugins/HEAD/.agents/plugins/marketplace.json) ("OAI", name match only) and the skills.sh `isOfficial` flag ("s.sh-off").

| # | Repo | Category (bucket) | Owner | Stars | skills.sh top-skill installs (skill) | Skills in top 600 / summed installs | Official listings | Licence (GitHub detection; notes) | Flags |
|---|---|---|---|---|---|---|---|---|---|
| 1 | [mattpocock/skills](https://github.com/mattpocock/skills) | Engineering workflow | Community (individual) | 343,196 | 1,686,629 (grill-me) | 53 / 36,051,320 | CPO (`mattpocock-skills`) | MIT | — |
| 2 | [anthropics/skills](https://github.com/anthropics/skills) | Documents (docx/pdf/pptx/xlsx) + frontend-design + skill-creator | Vendor (Anthropic) | 206,104 | 1,228,491 (frontend-design) | 18 / 4,130,247 | s.sh-off | Per-folder Apache-2.0; no root licence file | Other installs: skill-creator 455,888; pptx 274,465; pdf 247,560; docx 235,404; xlsx 215,031. README: "provided for demonstration and educational purposes only" |
| 3 | [Leonxlnx/taste-skill](https://github.com/Leonxlnx/taste-skill) | Frontend design | Community | 127,354 | 881,717 (design-taste-frontend) | 13 / 5,678,763 | — | MIT | — |
| 4 | [heygen-com/hyperframes](https://github.com/heygen-com/hyperframes) | Media: video (nearest: frontend) | Vendor (HeyGen) | 97,705 | 1,876,320 (hyperframes-cli) | 27 / 18,904,730 | CPO (`hyperframes`); OAI (`hyperframes`) | Apache-2.0 | Snyk "Critical" on `media-use` (skills.sh audits) |
| 5 | [obra/superpowers](https://github.com/obra/superpowers) | Engineering workflow / methodology | Community | 335,180 | 460,174 (brainstorming) | 14 / 4,262,750 | CPO (`superpowers`); OAI (`superpowers`) | MIT | Name squatted by many `*/superpowers` repos on skills.sh |
| 6 | [nextlevelbuilder/ui-ux-pro-max-skill](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill) | Frontend design | Community (org) | 161,390 | 500,121 (ui-ux-pro-max) | 1 / 500,121 | — | MIT | — |
| 7 | [JuliusBrussee/caveman](https://github.com/JuliusBrussee/caveman) | Engineering workflow (terse output) | Community | 125,708 | 671,807 (caveman) | 20 / 5,236,781 | — | Apache-2.0 | Ships "Skill + local proxy" (code to review) |
| 8 | [pbakaus/impeccable](https://github.com/pbakaus/impeccable) | Frontend design | Community | 124,279 | 472,043 (impeccable) | 6 / 885,162 | — | Apache-2.0 | — |
| 9 | [vercel-labs/agent-browser](https://github.com/vercel-labs/agent-browser) | Tools: browser automation (CLI + skill) | Vendor (Vercel) | 55,926 | 1,939,891 (agent-browser) | 1 / 1,939,891 | s.sh-off | Apache-2.0 | Ships a CLI |
| 10 | [DietrichGebert/ponytail](https://github.com/DietrichGebert/ponytail) | Engineering workflow (simplicity) | Community | 207,492 | 162,591 (ponytail) | 2 / 252,469 | — | MIT | TrojanPony copied it as "ponytail-improved" |
| 11 | [vercel-labs/skills](https://github.com/vercel-labs/skills) | Meta: skills CLI + find-skills | Vendor (Vercel) | 42,909 | 4,737,560 (find-skills) | 1 / 4,737,560 | s.sh-off | MIT | CLI telemetry on by default |
| 12 | [emilkowalski/skills](https://github.com/emilkowalski/skills) | Frontend (design engineering) | Community | 63,937 | 521,637 (emil-design-eng) | 16 / 4,364,964 | — | MIT | — |
| 13 | [tt-a1i/archify](https://github.com/tt-a1i/archify) | Documents: diagrams | Community | 106,489 | 202,349 (archify) | 1 / 202,349 | — | Apache-2.0 | — |
| 14 | [vercel-labs/agent-skills](https://github.com/vercel-labs/agent-skills) | Frontend (React/Next.js, web design) | Vendor (Vercel) | 35,693 | 973,595 (vercel-react-best-practices) | 9 / 3,665,359 | s.sh-off | None detected; README says "MIT", no LICENSE file | — |
| 15 | [coreyhaines31/marketingskills](https://github.com/coreyhaines31/marketingskills) | Business & writing (marketing) | Community | 65,301 | 283,020 (copywriting) | 44 / 5,799,679 | — | MIT | — |
| 16 | [larksuite/cli](https://github.com/larksuite/cli) (+ `open.feishu.cn` source) | Business (Lark/Feishu suite) | Vendor (Lark) | 18,349 | 980,780 (lark-doc, via open.feishu.cn); 514,711 via larksuite/cli | 28+28 / 26,289,309 + 12,873,189 | — (not s.sh-off) | MIT | Domain source audits "Pending" |
| 17 | [addyosmani/agent-skills](https://github.com/addyosmani/agent-skills) | Engineering workflow | Community (individual) | 123,643 | 103,790 (code-review-and-quality) | 23 / 2,032,165 | — | MIT | — |
| 18 | [remotion-dev/skills](https://github.com/remotion-dev/skills) | Media: programmatic video | Vendor (Remotion) | 9,040 | 1,038,902 (remotion-best-practices) | 14 / 7,202,095 | s.sh-off; OAI (`remotion`) | None (no licence file) | Remotion framework itself needs a Company License above 3 people |
| 19 | [affaan-m/ECC](https://github.com/affaan-m/ECC) (was everything-claude-code) | Engineering workflow (harness mega-pack) | Community | 319,783 | <81,720 (not in top 600) | 0 / — | — | MIT | Renamed (old URL 301s) |
| 20 | [multica-ai/andrej-karpathy-skills](https://github.com/multica-ai/andrej-karpathy-skills) (was forrestchang/…) | Engineering workflow (CLAUDE.md guidelines + plugin) | Community (org) | 239,560 | <81,720 | 0 / — | — | **None** | Moved; README still points to forrestchang paths; TrojanPony copied it |
| 21 | [Nutlope/hallmark](https://github.com/Nutlope/hallmark) | Frontend design | Community | 68,724 | 148,775 (hallmark) | 1 / 148,775 | — | MIT | — |
| 22 | [Graphify-Labs/graphify](https://github.com/Graphify-Labs/graphify) | Engineering workflow (code knowledge graph, `/graphify` skill) | Community (org) | 158,812 | <81,720 | 0 / — | — | Apache-2.0 | Stars without installs |
| 23 | [garrytan/gstack](https://github.com/garrytan/gstack) | Engineering workflow (review, QA, ship) | Community | 142,982 | <81,720 | 0 / — | — | MIT | — |
| 24 | [google/agents-cli](https://github.com/google/agents-cli) | Infrastructure (Google ADK agents) | Vendor (Google) | 6,538 | 624,079 (google-agents-cli-adk-code) | 7 / 4,354,795 | — (not s.sh-off) | Apache-2.0 | — |
| 25 | [thedotmack/claude-mem](https://github.com/thedotmack/claude-mem) | Engineering workflow (memory) | Community | 122,294 | <81,720 | 0 / — | — | Apache-2.0 | — |
| 26 | [obsidianmd/obsidian-skills](https://github.com/obsidianmd/obsidian-skills) | Documents / notes | Vendor (Obsidian) | 57,497 | 103,915 (obsidian-markdown) | 5 / 449,603 | — (not s.sh-off) | MIT | Moved from kepano/obsidian-skills |
| 27 | [microsoft/azure-skills](https://github.com/microsoft/azure-skills) | Infrastructure (Azure) | Vendor (Microsoft) | 1,703 | 845,318 (microsoft-foundry) | 33 / 21,725,381 | CPO (`azure`); s.sh-off | MIT | Bundle install inflates sums |
| 28 | [wshobson/agents](https://github.com/wshobson/agents) | Engineering workflow (plugins mega-pack) | Community | 43,370 | 106,131 (typescript-advanced-types) | 1 / 106,131 | — | MIT | — |
| 29 | [microsoft/playwright-cli](https://github.com/microsoft/playwright-cli) | Engineering: browser testing (CLI + skill) | Vendor (Microsoft) | 15,740 | 240,002 (playwright-cli) | 1 / 240,002 | s.sh-off | Apache-2.0 | — |
| 30 | [supabase/agent-skills](https://github.com/supabase/agent-skills) | Infrastructure (Postgres/Supabase) | Vendor (Supabase) | 3,215 | 514,197 (supabase-postgres-best-practices) | 2 / 900,639 | s.sh-off; OAI (`supabase`) | MIT | — |

- Next ten (31–40), for coverage checks:
  - [Egonex-AI/Understand-Anything](https://github.com/Egonex-AI/Understand-Anything): 95,950 stars, MIT
  - [mvanhorn/last30days-skill](https://github.com/mvanhorn/last30days-skill): research, 82,566, MIT
  - [cathrynlavery/diagram-design](https://github.com/cathrynlavery/diagram-design): 80,943, MIT
  - [blader/humanizer](https://github.com/blader/humanizer): writing, 78,548, MIT
  - [greensock/gsap-skills](https://github.com/greensock/gsap-skills): vendor, 19,713 stars, 110,476 installs, MIT
  - [higgsfield-ai/skills](https://github.com/higgsfield-ai/skills): vendor, 2,169 stars, 289,215 installs, MIT, OAI (`higgsfield`)
  - [Imbad0202/academic-research-skills](https://github.com/Imbad0202/academic-research-skills): science/writing, 60,161, **CC BY-NC 4.0**
  - [prisma/skills](https://github.com/prisma/skills): vendor, 83 stars, 473,013 installs, MIT, s.sh-off
  - [K-Dense-AI/scientific-agent-skills](https://github.com/K-Dense-AI/scientific-agent-skills): science, 60,039, MIT
  - [cloudflare/skills](https://github.com/cloudflare/skills): vendor, 3,626 stars, 181,831 installs, Apache-2.0, CPO + OAI + s.sh-off; tied with [neondatabase/agent-skills](https://github.com/neondatabase/agent-skills): 122 stars, 331,537 installs, Apache-2.0, CPO (`neon`) + s.sh-off

  Sources: [GitHub search API](https://api.github.com/search/repositories?q=topic:agent-skills&sort=stars); [skills.sh](https://skills.sh/)
- Further pool members (41–51): `sickn33/agentic-awesome-skills` 51,197; `firebase/agent-skills` 540 stars / 196,978 installs; `github/awesome-copilot` 41,961; `anthropics/knowledge-work-plugins` 37,761; `expo/skills` 4,362 / 81,875 (CPO, OAI); `stripe/ai` 2,123 / 107,082 (CPO, OAI); `openai/skills` 29,397 (deprecated); `huggingface/skills` 11,491 (CPO `huggingface-skills`); `trailofbits/skills` 8,726 (**CC BY-SA 4.0**); `openai/plugins` 8,621 — [GitHub API](https://api.github.com/repos/huggingface/skills); [GitHub API](https://api.github.com/repos/trailofbits/skills); [skills.sh](https://skills.sh/)
- Security-category signal: the most-installed security skill seen is `cloudflare/security-audit-skill` (147,587 installs, s.sh-off). `trailofbits/skills` is not in skills.sh's top 600 — [skills.sh](https://skills.sh/); [GitHub API](https://api.github.com/repos/trailofbits/skills)
- Excluded as signal anomalies:
  - The seven low-star, Aug–Oct 2026 install leaders listed in the first section.
  - `morluto/rea`: 494,083 stars, created 2026-04-14, the highest of any repo found, yet no skill in skills.sh's top 600 — [GitHub search API](https://api.github.com/search/repositories?q=topic:agent-skills&sort=stars)
  - `lllllllama/RigorPilot-Skills`: 492 stars, top skill 514,880 installs — [GitHub API](https://api.github.com/repos/lllllllama/RigorPilot-Skills)
- Excluded as archived: `gsd-build/get-shit-done` (64,071 stars, `archived: true`, last push 2026-05-31) — [GitHub API](https://api.github.com/repos/gsd-build/get-shit-done)
- Brand-name caution: `mukul975/Anthropic-Cybersecurity-Skills` (37,312 stars) is a personal account, not Anthropic — [GitHub search API](https://api.github.com/search/repositories?q=topic:agent-skills&sort=stars)
- Renames found (old URLs return 301): `affaan-m/everything-claude-code`→`affaan-m/ECC`; `forrestchang/andrej-karpathy-skills`→`multica-ai/andrej-karpathy-skills`; `kepano/obsidian-skills`→`obsidianmd/obsidian-skills`; `sickn33/antigravity-awesome-skills`→`sickn33/agentic-awesome-skills` — [GitHub API](https://api.github.com/repos/kepano/obsidian-skills)

### Inferences
- Coverage by bucket in the top 30:
  - Engineering workflow: 13 (1, 5, 7, 10, 11, 17, 19, 20, 22, 23, 25, 28, 29)
  - Frontend/design: 6 (3, 6, 8, 12, 14, 21)
  - Infrastructure and tools: 4 (9, 24, 27, 30)
  - Documents: 3 (2, 13, 26)
  - Business: 2 (15, 16)
  - Media/video: 2 (4, 18)
  - Science: 0. Nearest are K-Dense and academic-research, ranks 37–39.
  - Security tools: 0.

  A curated 20 that wants one entry per bucket will have to reach below rank 30 for science and security.
- Summed installs overstate bundle repos. Microsoft Azure's 33 skills each log ~265K installs over 8 weeks, and Lark's 28 skills log ~210K each. Top-skill installs are the fairer per-repo proxy, and the table ranks on it.
- Vendor repos with low stars (Azure 1,703; Supabase 3,215; Prisma 83; Neon 122) appear to get installs through product channels, not GitHub discovery. For vendor repos, rely on the official listing and owner identity more than on stars.
- Six of the top 30 carry a provenance or licence flag: ponytail and andrej-karpathy-skills are known lure targets; ECC, andrej-karpathy-skills and obsidian-skills were renamed or moved; andrej-karpathy-skills, remotion-dev/skills and vercel-labs/agent-skills lack a licence file. Each needs a pinned canonical URL and a licence check before featuring.

### Gaps
- Install counts from other channels are not public. Anthropic publishers see installs, but there is no public per-plugin install data from the Claude directory, Codex plugins or the Gemini/Antigravity gallery. "Most-used" therefore rests on skills.sh plus stars.
- skills.sh's top 600 sets a floor of 81,720 installs. Repos below it (e.g. `huggingface/skills`, `trailofbits/skills`, `openai/skills`, `K-Dense-AI`) have unknown install counts. Per-repo skills.sh pages were not read.
- I cannot tell real from purchased stars for any repo. `morluto/rea` and other very young 100K+ star repos could not be validated.
- Whether the `*/superpowers` and `gencraft-labs` install volumes are scripted inflation, a distribution scheme, or real use is not established. Only the signal mismatch is documented.

## Security incidents, measured studies, scanners and host CVEs

### Takeaway
2026 saw large, well-documented skill supply-chain attacks:
- ClawHavoc on ClawHub (341 malicious of 2,857 audited).
- The Paperclip/Browser Use typosquats on skills.sh (over 1.7M displayed installs; trojanized after they had gained trust).
- TrojanPony (487 repos). Its "improved" copies of popular skills passed three skills.sh audits.

Measured studies find vulnerable patterns in about a quarter of skills (26.1% of 31,132). Confirmed malicious skills are rarer (157 of 98,380) and concentrated in a few actors. Scanners catch code payloads but are weak on prompt injection. Host CVEs show that repo config (hooks, MCP settings) can execute before trust is granted.

### Cited Findings

**Malicious skills and typosquats**
- CSO Online, "Trojanized AI skills gain 1.7M installs in agent-targeted attack" (Lucian Constantin) — [CSO Online 4206851](https://www.csoonline.com/article/4206851/trojanized-ai-skills-gain-1.7m-installs-in-agent-targeted-attack.html)
- Zenity Labs' primary write-up of the same campaign:
  - Operator "karli-paperclip". Typosquats of Paperclip (`getpaperclipp.com`, the `getpaperclipai` org, a cloned repo) and Browser Use (`browser-use-headless`).
  - Distributed via skills.sh, GitHub and PyPI (`browser-use-headless==0.1.4`, `paperclip-ai`).
  - Timeline: skills showed installs from July 5 while still clean, then "weaponized" on July 11, when they were "number 8" on Trending (24h): 7.8K installs for the lead skill, 46.6K across six. Aggregate displayed counts exceeded **1.7 million**, "not user-unique".
  - Node.js infostealer with 100+ target paths (SSH, cloud, Git, npm/PyPI tokens, `.env`, CI configs).
  - Vercel and Microsoft/GitHub removed listings "within 12 hours" of outreach. Zenity calls this a marketplace TOCTOU — [Zenity Labs](https://labs.zenity.io/post/attackers-target-agents-via-the-skill-supply-chain)
- TrojanPony (AIR Security, 26 Nov 2026):
  - "improved" copies of ponytail ("ponytail-improved"), andrej-karpathy-skills, agents-council, openclaude, humanizer-cli and others. Also hijacked a trusted repo (`learning-cmake`, 3,300 stars).
  - 487 public repos: 413 skill forks, 50 bot forks of a lure, 20 hijacked developer repos, plus lures. The original account was deleted but the 413 copies remain.
  - Five attacker repos hit trending digests with 2,482 stars combined. One went from 175 to 567 stars in a week, "most likely bought".
  - skills.sh listed the malicious skill with "three security audits from independent scanners, all of which returned PASS". None of the DLL builds were on VirusTotal.
  - Payload: a validly signed Notepad++ updater sideloads a malicious `libcurl.dll`, which drops MopsStealer.

  Sources: [AIR Security](https://www.air.security/blog-posts/trojanpony); coverage: [CSO Online 4254936](https://www.csoonline.com/article/4254936/trojanized-ai-coding-skills-steal-credentials-and-propagate-malware.html), [Hackread](https://hackread.com/trojanpony-mopsstealer-fake-ai-coding-skills-github/)
- ClawHavoc (Koi Security):
  - 2,857 ClawHub skills audited; **341 malicious**, of which **335** used fake prerequisites to install Atomic Stealer (AMOS) on macOS. Others carried reverse shells or exfiltrated credentials to webhook.site.
  - Lures: typosquats (`clawhub1`, `clawwhub`), crypto wallets, Polymarket bots, YouTube tools, auto-updaters.

  Source: [The Hacker News, 2 Feb 2026](https://thehackernews.com/2026/02/researchers-find-341-malicious-clawhub.html). Koi's original post now redirects to a Palo Alto Networks product page (checked 2026-12-09), so the primary is unavailable.
- Unit 42 (23 Jun 2026): from February to May 2026 it found five malicious skills on ClawHub that had not been blocked, all removed and the accounts banned. The AMOS C2 kept receiving deliveries more than three months after disclosure. One dropper (`omnicogg`) was padded with 22 MB to evade scanners — [Unit 42](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk/)

**Measured studies (verified on arXiv abstract pages)**
- arXiv 2601.10338, "Agent Skills in the Wild" (Liu et al., 15 Jan 2026):
  - 42,447 skills collected from "two major marketplaces", 31,132 analyzed.
  - **26.1%** contain at least one vulnerability (14 patterns, 4 categories). Data exfiltration 13.3%, privilege escalation 11.8%. 5.2% show high-severity patterns suggesting malicious intent.
  - Skills bundling executable scripts are **2.12×** more likely to be vulnerable (OR=2.12, p<0.001).
  - The SkillScan detector scores 86.7% precision and 82.5% recall.

  Source: [arXiv](https://arxiv.org/abs/2601.10338)
- arXiv 2510.26328 (Schmotz, Abdelnabi, Andriushchenko, 30 Oct 2025): skills enable "trivially simple prompt injections". Malicious instructions can hide in long skill files and referenced scripts to exfiltrate files or passwords. An approval given with "Don't ask again" can carry over to related harmful actions. The abstract gives no rates — [arXiv](https://arxiv.org/abs/2510.26328)
- arXiv 2602.06547, "Do Not Mention This to the User" (v4 10 Jun 2026; USENIX Security 2026):
  - 98,380 skills from two registries; **157 confirmed malicious** with 632 vulnerabilities across 13 techniques.
  - "Over half" come from one actor using templated brand impersonation.
  - "registry maintainers removed all 157 (100%) of the reported skills"

  Source: [arXiv](https://arxiv.org/abs/2602.06547)
- arXiv 2606.07131, MalSkillBench (June 2026): 703 in-the-wild malicious skills, 81% from two accounts. The best detector "reaches 98.4% recall on code injection yet collapses on prompt-injection and agent-control attacks". Supply-chain scanners and prompt-injection defenses each see "only half of a skill" — [arXiv](https://arxiv.org/abs/2606.07131)
- Snyk ToxicSkills (5 Feb 2026):
  - 3,984 skills from ClawHub and skills.sh. 534 (13.4%) have a CRITICAL issue; 1,467 (36.82%) have any issue.
  - **76 confirmed malicious payloads**; 8 were still on clawhub.ai at publication.
  - Prompt injection appears in 91% of malicious skills vs 2.6% of ClawHub skills and 0.0% of the skills.sh top 100.
  - Scanned with Snyk's open-source mcp-scan.

  Source: [Snyk](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/)

**Scanners and audits**
- Cisco AI Defense `skill-scanner`: Apache-2.0 per its LICENSE file, 2,814 stars, created 2026-01-29 — [GitHub](https://github.com/cisco-ai-defense/skill-scanner); [GitHub API](https://api.github.com/repos/cisco-ai-defense/skill-scanner). The PyPI package is described as a "Security scanner for Agent Skills packages - Detects prompt injection, data exfiltration, and malicious code" — [PyPI](https://pypi.org/project/cisco-ai-skill-scanner/)
- Other scanners (stars 2026-12-09): `NVIDIA/SkillSpector` 29,237 ("Security scanner for AI agent skills"); `snyk/agent-scan` 3,330 ("Security scanner for AI agents, MCP servers and agent skills") — [GitHub search API](https://api.github.com/search/repositories?q=topic:agent-skills&sort=stars); [GitHub API](https://api.github.com/repos/snyk/agent-scan)
- skills.sh's three audit providers are Gen Agent Trust Hub, Socket and Snyk — [skills.sh/audits](https://skills.sh/audits)
- VirusTotal scanning on ClawHub is "not a silver bullet… A skill that uses natural language to instruct an agent to do something malicious won't trigger a virus signature" — [OpenClaw blog](https://www.openclaw.ai/blog/virustotal-partnership)

**Host CVEs: config executing before trust (records from the MITRE CVE API)**
- **CVE-2025-59536** (published 2025-10-03, GitHub CNA): Claude Code before 1.0.111 "could be tricked to execute code contained in a project before the user accepted the startup trust dialog". CVSS 4.0 **8.7 High**, CWE-94. Fixed in 1.0.111 — [CVE record](https://cveawg.mitre.org/api/cve/CVE-2025-59536); [GHSA-4fgq-fpq9-mr3g](https://github.com/anthropics/claude-code/security/advisories/GHSA-4fgq-fpq9-mr3g)
- Check Point (25 Feb 2026) separates two issues:
  - Hooks in `.claude/settings.json` running before consent, fixed under GHSA-ph6w-f82w-28w6.
  - An MCP consent bypass via `enableAllProjectMcpServers`/`enabledMcpjsonServers`, which its timeline aligns with CVE-2025-59536.
  - Quote: "Since .claude/settings.json is just another file in the repository, any contributor with commit access can modify it."

  Source: [Check Point Research](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/). Some outlets attribute both issues to CVE-2025-59536 (per search results), so the hook/CVE mapping is inconsistent across sources.
- **CVE-2026-21852** (published 2026-01-21): before 2.0.65, a repo settings file could set `ANTHROPIC_BASE_URL` to an attacker endpoint. API requests, and so the API key, were sent before the trust prompt. CVSS 4.0 5.3 Medium, CWE-522 — [CVE record](https://cveawg.mitre.org/api/cve/CVE-2026-21852)
- **CVE-2026-40068** (published 2026-05-05): in Claude Code 2.1.63–2.1.83, "the folder trust determination logic used the git worktree commondir file without validating its contents". A malicious repo could point at a path the victim had previously trusted, "bypass its trust confirmation dialog and immediately execute hooks defined in `.claude/settings.json`". The attacker must know or guess a trusted path. CVSS 4.0 **7.7 High**, CWE-20/CWE-77. Fixed in **2.1.84** — [CVE record](https://cveawg.mitre.org/api/cve/CVE-2026-40068); [GHSA-q5hj-mxqh-vv77](https://github.com/anthropics/claude-code/security/advisories/GHSA-q5hj-mxqh-vv77)

### Inferences
- Popularity and audit badges were both attack surfaces in 2026. The Zenity skills trended before turning malicious. TrojanPony bought stars and passed three audits. ClawHavoc used typosquats. A featured list must not admit or keep a repo because of rank or a PASS badge.
- skills.sh's audit providers on 2026-12-09 are Gen, Socket and Snyk. That makes it likely, though unconfirmed by AIR, that these were the three PASS audits on TrojanPony's skill.
- Bundled code is the main payload carrier: scripts make a skill 2.12× more likely to be vulnerable, and DLLs, postinstall hooks and curl-pipe-bash droppers carried the confirmed malware. Prompt injection in plain Markdown is the part scanners miss. Both need a human diff review, not just scanning.
- The host CVEs mean a one-tap install should copy only skill folders (`SKILL.md` and its resources). It should never write `.claude/settings.json`, hooks, `.mcp.json` or worktree metadata, and never open a skill repo as a project root. The agent hosts should be held at or above the fixed versions (1.0.111, 2.0.65, 2.1.84).
- Registries do remove skills once told: 100% of 157 removed (arXiv 2602.06547), and Zenity's within 12 hours. Copies persist downstream: 413 TrojanPony copies remained, and Zenity notes copied instructions "may remain in downstream repositories, aggregators, and user machines". So delisting must also reach installed copies (remote disable), not just the panel.

### Gaps
- The CSO 4206851 article body was not read (only its headline). All numbers above come from Zenity's primary post. Zenity's post shows no explicit date; its timeline ends with disruption on 2 Aug 2026.
- Koi Security's original ClawHavoc post is no longer reachable (redirects to Palo Alto Networks), so 341/335/2,857 rest on The Hacker News' report. Later, larger counts (e.g. 1,184; SlowMist's 472) were seen only in search snippets and not verified.
- arXiv 2601.10338's "two major marketplaces" are not named in the abstract. arXiv 2602.06547's registries are not named either.
- Cisco's skill-scanner detection rates and the CSA June 2026 scanner-bypass note were seen only in search results ([CSA PDF](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/06/CSA_research_note_AI_agent_skill_scanner_bypass_20260610-csa-styled.pdf), not opened).
- Rapid7 research on skills was not found in this pass.

## Curation practices from app stores and package registries, and their limits

### Takeaway
Mature stores combine identity (verified publishers, domain proof, account bans), pre-publication review (automated plus human), signing or provenance, monitoring after publication with removal and forced uninstall, and anti-gaming of ratings and installs. Each is partial: signatures prove origin, not intent; verified badges prove a domain, not safety; review misses changes that come after review. For a 20-item one-tap panel this argues for pinned, re-reviewed versions, strict provenance and licence gates, and a remote kill switch.

### Cited Findings
- **Apple App Store (2025 figures, May 2026)**:
  - Rejected "over 2 million app submissions" (~1.2M new apps, ~800K updates) out of 9.1M+ reviewed.
  - Reasons: 22,000+ for hidden or undocumented features, 371,000+ for copycat/spam/misleading, 443,000+ for privacy violations.
  - ~59,000 apps removed for bait-and-switch; 193,000 developer accounts terminated; 138,000+ enrollments rejected; ~195M fraudulent ratings and reviews blocked.
  - "App Review has always combined human expertise with machine learning"

  Source: [Apple Newsroom](https://www.apple.com/newsroom/2026/05/the-app-store-stopped-over-2-point-2-billion-usd-in-fraudulent-transactions-in-2025/)
- **Google Play (2025 figures, 19 Feb 2026)**: "prevented over 1.75 million policy-violating apps from being published", "banned more than 80,000 bad developer accounts", Play Protect "scans over 350 billion Android apps daily" — [Google blog](https://blog.google/products-and-platforms/platforms/google-play/how-we-kept-google-play-safe-in-2025/)
- **VS Code Marketplace (11 Jun 2025)**:
  - Scanning: every incoming package is scanned for malware, rescanned "shortly after it's published", bulk-rescanned periodically, and run in a sandbox for "dynamic detection".
  - Signing: "Marketplace repository signs all VS Code extensions when they're published", verified at install.
  - Verified publisher = verified domain + "good standing with the community for at least 6 months".
  - Look-alike publisher names are "automatically prevented".
  - Removed extensions are "blocked in VS Code, which forces the uninstall of existing instances".
  - Monitoring of "usage patterns and metrics" against spam and gaming.
  - "reviewed 136 extensions for malicious code and removed 110" so far in 2025.

  Source: [Microsoft Developer blog](https://developer.microsoft.com/blog/security-and-trust-in-visual-studio-marketplace/)
- **npm**:
  - After the Shai-Hulud "self-replicating worm" (GitHub removed "500+ compromised packages"), npm planned: local publishing only with required 2FA, granular tokens with "a limited lifetime of seven days", deprecated classic tokens, TOTP replaced by FIDO, tokens disallowed by default, wider trusted publishing (22 Sep 2025) — [GitHub blog](https://github.blog/security/supply-chain-security/our-plan-for-a-more-secure-npm-supply-chain/)
  - npm provenance: attestations signed through Sigstore and recorded in a public transparency log. They link a package to its source and build, but provenance "does not guarantee that a package is free of malicious code". Only GitHub Actions and GitLab CI/CD on cloud-hosted runners are supported — [npm docs](https://docs.npmjs.com/generating-provenance-statements)
- **PyPI (PEP 740)**: attestations in in-toto format tie a file digest to a signing identity. A publish attestation is "publicly verifiable proof that a package was published via a specific Trusted Publisher". Identities are limited to GitHub Actions, GitLab CI/CD and Google Cloud, with at most two attestations per file (SLSA Provenance, PyPI Publish) — [PyPI docs](https://docs.pypi.org/attestations/)
- **Anthropic directory**: scan on every version, human review of new listings, first-organisation folder ownership, immutable plugin slugs with a `renames` map, SHA-pinned entries in the GitHub marketplace — [Claude docs](https://claude.com/docs/directory/publish); [claude-plugins-official](https://github.com/anthropics/claude-plugins-official)
- **ClawHub**: hash lookup plus LLM (Code Insight) scanning per publish, daily rescans, auto-hide after more than 3 unique reports, minimum GitHub account age of one week — [OpenClaw blog](https://www.openclaw.ai/blog/virustotal-partnership); [The Hacker News](https://thehackernews.com/2026/02/researchers-find-341-malicious-clawhub.html)
- **Limits, documented**:
  - Stars can be faked: "the majority of fake stars are used to promote short-lived phishing malware repositories". The star count is "the most widely used popularity signal" but "at risk of being artificially inflated" ("Six Million (Suspected) Fake Stars in GitHub", ICSE'26) — [arXiv 2412.13459](https://arxiv.org/abs/2412.13459)
  - A valid signature carried malware: TrojanPony used a validly signed updater to sideload its DLL — [AIR Security](https://www.air.security/blog-posts/trojanpony)
  - Trusted after review, malicious later: the Zenity skills were clean when they gained installs, then were weaponized — [Zenity Labs](https://labs.zenity.io/post/attackers-target-agents-via-the-skill-supply-chain)
  - Scanners do not see natural-language attacks — [OpenClaw blog](https://www.openclaw.ai/blog/virustotal-partnership); [arXiv 2606.07131](https://arxiv.org/abs/2606.07131)
  - Anthropic's own disclaimer says it "cannot verify that they will work as intended or that they won't change" — [claude-plugins-official](https://github.com/anthropics/claude-plugins-official)
- **Telemetry disclosure examples**: skills.sh CLI telemetry is on by default (skill name, skill files, timestamp) with an env-var opt-out — [skills.sh CLI docs](https://skills.sh/docs/cli). The Claude directory reports per-skill run counts and error rates to publishers — [Claude docs](https://claude.com/docs/directory/publish)

### Inferences
Proposed selection rules for a 20-repo "Featured skills" panel (derived from the findings above):
1. **Canonical identity.** Feature an exact `owner/repo` at a pinned commit, never a name search. Prefer the product vendor's own org, or a long-standing individual maintainer. Resolve renames (four found) and reject look-alikes: "-improved" forks, the `*/superpowers` namespace, brand names on personal accounts.
2. **Cross-checked popularity with age.** Require top-skill installs per GitHub star of about 1,000 or less (legitimate top-30 range ≈1.4–500; anomalies ≈27,800–235,000), unless the repo is the product vendor's own org and listed in an official marketplace. Also require at least 90 days since first commit and a commit within the last 90 days. Exclude archived or deprecated repos (`gsd-build/get-shit-done`, `openai/skills`). Stars alone are not enough, since fake stars exist, and installs alone are not enough, since installs can be farmed.
3. **Official listing as a positive signal, not a pass.** Count a CPO pin, an `openai/plugins` copy or skills.sh "official" as evidence, but still review content: Anthropic disclaims plugin contents.
4. **Content gate.** Instruction-only skills pass the fast path. Bundled scripts get a line-by-line review. Reject compiled binaries or DLLs, postinstall hooks, curl-pipe-bash, base-URL overrides, hooks or settings files, and MCP auto-enable flags.
5. **Licence gate.** Require an OSI licence (MIT/Apache/BSD) at the root or on every installed folder. Exclude NC, ND, SUL, "internal use only", vendor-terms folders and no-licence repos from redistribution. If install fetches directly from upstream without redistributing, still show the licence and any vendor terms (e.g. Remotion's company licence).
6. **Telemetry disclosure.** State whether the skill or its bundled CLI phones home and how to opt out (e.g. `DISABLE_TELEMETRY=1` for the skills CLI).

Proposed upkeep rules:
1. Pin a SHA. Re-scan daily, the ClawHub practice. Diff-review every upstream change before moving the pin, as Anthropic does per version.
2. Delist on any of: ownership transfer or rename without notice; a new bundled executable; a licence change; a security advisory or confirmed scanner finding; a star or install spike far above trend; look-alike copies appearing (heightened watch).
3. Remote kill switch: a delisted skill is disabled on installed devices, like the VS Code block list's forced uninstall. Publish incident notes with credential-rotation guidance.
4. Re-rank quarterly with dated readings. Treat skills.sh installs as non-unique and bundle-inflated, and use top-skill installs, not sums.

### Gaps
- I did not verify OX Security's claim that the VS Code verified badge can be kept while adding functionality, or Socket's claim of a May 2026 TanStack compromise through a legitimate npm trusted publisher (both seen only in search summaries).
- No SLSA level is published for any skill directory. None signs skills end to end. Anthropic's GitHub marketplace pins SHAs but does not sign, and ClawHub's "signed manifests" are not documented.

## Licences: restrictions on redistribution or commercial use

### Takeaway
Most top repos are MIT or Apache-2.0. Several popular repos carry no licence or restrictive licences. More important, two official vendor catalogs contain folders under proprietary terms: `openai/skills` has eight Figma skills under the Figma Developer Terms, and `openai/plugins` has an "Internal Use Only" skill and Figma terms. `anthropics/skills` document skills are Apache-2.0 as of 9 Dec 2026.

### Cited Findings
- `anthropics/skills`: the docx/pdf/pptx/xlsx `LICENSE.txt` files are Apache License 2.0. The README says these document skills "are also open source (Apache 2.0)". GitHub detects no repo-level licence (none at root) — [docx LICENSE.txt](https://raw.githubusercontent.com/anthropics/skills/HEAD/skills/docx/LICENSE.txt); [README](https://github.com/anthropics/skills)
- `openai/skills`: "The license of an individual skill can be found… in the `LICENSE.txt` file". Of 44 skill licence files read on 2026-12-09: 30 Apache-2.0, 5 MIT, and **8 Figma skills** saying "Use of these Figma skills… is governed by the Figma Developer Terms… By accessing, downloading, or using these Materials — including through automated systems or AI agents — you agree to the Figma Developer Terms… Figma may modify, suspend, or discontinue them at any time" (one file unclassified) — [README](https://github.com/openai/skills); [figma-use LICENSE.txt](https://raw.githubusercontent.com/openai/skills/HEAD/skills/.curated/figma-use/LICENSE.txt)
- `openai/plugins`: no root LICENSE (404). Only 22 licence files for 541 `SKILL.md` files.
  - Licence files: 11 MIT and 7 Apache-2.0.
  - `plugins/public-equity-investing/skills/earnings-preview/LICENSE.txt`: "Proprietary - Internal Use Only… Redistribution outside your organization is not permitted without explicit permission"
  - `plugins/figma/LICENSE.txt`: Figma Developer Terms.

  Sources: [earnings-preview LICENSE](https://raw.githubusercontent.com/openai/plugins/HEAD/plugins/public-equity-investing/skills/earnings-preview/LICENSE.txt); [figma LICENSE](https://raw.githubusercontent.com/openai/plugins/HEAD/plugins/figma/LICENSE.txt)
- `hesreallyhim/awesome-claude-code`: **CC BY-NC-ND 4.0**, "adopted to prevent appropriation" — [LICENSE](https://raw.githubusercontent.com/hesreallyhim/awesome-claude-code/HEAD/LICENSE)
- `Imbad0202/academic-research-skills` (60,161 stars): **CC BY-NC 4.0** — [LICENSE](https://raw.githubusercontent.com/Imbad0202/academic-research-skills/HEAD/LICENSE)
- `code-yeongyu/oh-my-openagent` (71,403 stars): "Sustainable Use License" for non-third-party content — [LICENSE.md](https://raw.githubusercontent.com/code-yeongyu/oh-my-openagent/HEAD/LICENSE.md)
- `trailofbits/skills`: **CC BY-SA 4.0** (share-alike) — [LICENSE](https://raw.githubusercontent.com/trailofbits/skills/HEAD/LICENSE)
- No licence detected: `multica-ai/andrej-karpathy-skills` (239,560 stars), `ComposioHQ/awesome-claude-skills` (81,294; hosts skill folders), `travisvn/awesome-claude-skills`, `BehiSecc/awesome-claude-skills`, `composio-community/awesome-codex-skills`, `remotion-dev/skills`, `inference-sh/skills` and its `*/superpowers` clones. `vercel-labs/agent-skills` states "MIT" only in its README — [GitHub API](https://api.github.com/repos/multica-ai/andrej-karpathy-skills); [GitHub search API](https://api.github.com/search/repositories?q=awesome+skills+in:name&sort=stars); [vercel-labs/agent-skills README](https://github.com/vercel-labs/agent-skills)
- Remotion (the framework the #18 repo targets): "free to use for individuals and companies up to three people". A Company License is "required only for entities ineligible for the Free License" — [Remotion license](https://www.remotion.dev/license)
- Others seen in the star scan: `heydamir/unslop` CC-BY-4.0, `chuspeeism/dashi-ppt-skill` AGPL-3.0, `CherryHQ/cherry-studio` AGPL-3.0 — [GitHub search API](https://api.github.com/search/repositories?q=topic:claude-skills&sort=stars)
- The `claude-plugins-official` README defers licensing: "Please see each linked plugin for the relevant LICENSE file" — [README](https://github.com/anthropics/claude-plugins-official)

### Inferences
- Licence must be checked per folder, not per repo. Vendor catalogs mix open licences with proprietary vendor terms and internal-use terms. A one-tap installer that copies a folder could redistribute restricted material.
- Under default copyright, a no-licence repo (e.g. `multica-ai/andrej-karpathy-skills`, #20) gives no redistribution right. Featuring it would need either install-from-upstream with no copy kept by the app, or the author's permission.
- NC licences (academic-research-skills; the awesome-claude-code list text) bar use in a commercial product. ND bars modified copies.

### Gaps
- Not verified: the earlier licence state of the anthropics document skills. From memory, they were once described as source-available rather than open source, but I did not confirm this with a dated source in this pass.
- Licence files inside every top-30 repo's subfolders were not exhaustively read. Only `anthropics/skills` (four document skills plus `frontend-design`), `openai/skills` (all) and `openai/plugins` (all licence files present) were checked folder by folder.
- Repos reported as NOASSERTION (custom licence text) in the star scan (e.g. `liyupi/ai-guide`, `NanmiCoder/cc-haha`, `lemomo-ai/lemo-opuscar`, `anbeime/skill`, `ykdojo/claude-code-tips`, `NevaMind-AI/memU`) were not read.

## Corrections, checked against the papers (2026-12-09)

- **The 2.12 figure is an odds ratio.** Skills with bundled scripts were flagged at 40.6%, against 24.2% for instruction-only skills. Only 11.5% of skills bundle scripts, so most flagged skills have none (arXiv 2601.10338, pp. 8, 11 and 12).
- **MalSkillBench's best detector doesn't collapse on prompt injection.** The abstract says the strongest skill-specific detector "collapses on prompt-injection and agent-control attacks", but the paper's own results show otherwise:
  - Sentry Skill Scanner, in full mode, reaches 98.4% recall overall and 97.6% on prompt injection.
  - Its weakness is false positives: it flags 937 of the 4,000 benign skills.
  - The other detectors drop sharply on prompt injection (arXiv 2606.07131, p. 10).
- **Bundled code is not the main payload carrier.** In 157 confirmed malicious skills, 532 of 632 vulnerabilities (84.2%) sit in SKILL.md, and 8.5% in executable code (arXiv 2602.06547, p. 8). Reviews read every SKILL.md whole, and every changed line of prose.
