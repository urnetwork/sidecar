# Featured skill repos: frontend and UI design, web performance and accessibility, browser testing and automation, mobile apps, media (video, animation, graphics), game development

Reading dates: every GitHub figure below (stars, forks, licence file, last commit, release, contributor count, file tree) was read with read-only `gh api` on 2026-12-09 between 08:39 and about 09:05 UTC. Every skills.sh figure (installs, security audits) was read on 2026-12-09 in the same window. "Contributors" is the GitHub contributors API count with anonymous contributors included. Nothing was cloned, installed or run.

## 1. Which repos in this category are the most used and most respected (existence, current owner and name, stars, installs, adoption)?

### Takeaway
The category leaders are vendor-official. Vercel's agent-skills (React and web design guidelines) and agent-browser, Anthropic's frontend-design skill, Expo's skills, HeyGen's HyperFrames and Remotion's skills lead on installs. Community design skills lead on GitHub stars: UI UX Pro Max (161k), taste-skill (127k) and Impeccable (124k). The repo names to use today: `flutter/skills` is now `flutter/agent-plugins`, and `getsentry/XcodeBuildMCP` is now `getsentry/MobileBuildMCP`. skills.sh install counts carry clear signs of inflation (see Install-count anomalies below), so stars, official-marketplace listings and contributor counts should be weighed alongside them.

### Cited Findings

#### Design and web (UI design, web quality, accessibility)
- **anthropics/skills** (Anthropic): 206,102 stars, 24,141 forks. Its `frontend-design` skill has 1.2M installs, #16 all-time on skills.sh and the top design skill there. Siblings: webapp-testing 227.6K, canvas-design 149.9K, web-artifacts-builder 129.5K, theme-factory 113.0K, algorithmic-art 105.0K, slack-gif-creator 88.2K. — [GitHub](https://github.com/anthropics/skills); [skills.sh repo page](https://skills.sh/anthropics/skills); [skills.sh leaderboard](https://skills.sh/)
- **vercel-labs/agent-skills** (Vercel, "Vercel's official collection of agent skills"): 35,693 stars, 3,126 forks, 3.7M total installs on skills.sh. vercel-react-best-practices has 973.6K (#54 all-time) and web-design-guidelines 960.6K (#58). Also vercel-composition-patterns 497.8K, vercel-react-native-skills 305.3K and vercel-react-view-transitions 219.6K. — [GitHub](https://github.com/vercel-labs/agent-skills); [skills.sh](https://skills.sh/vercel-labs/agent-skills)
- **nextlevelbuilder/ui-ux-pro-max-skill** (Next Level Builder, org): 161,386 stars, 16,958 forks, 141 contributors. 1.1M total installs; the `ui-ux-pro-max` skill alone has 500.2K. — [GitHub](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill); [skills.sh](https://skills.sh/nextlevelbuilder/ui-ux-pro-max-skill)
- **Leonxlnx/taste-skill** (user Leonxlnx): 127,354 stars, 8,650 forks. `design-taste-frontend` has 881.7K installs (#84 all-time). — [GitHub](https://github.com/Leonxlnx/taste-skill); [skills.sh leaderboard](https://skills.sh/)
- **pbakaus/impeccable** (Paul Bakaus, user): 124,279 stars, 7,565 forks, 71 contributors. 2.0M total installs over 24 entries; `impeccable` has 472.1K, and the older standalone command skills (polish, critique, audit and others) about 80K each. — [GitHub](https://github.com/pbakaus/impeccable); [skills.sh](https://skills.sh/pbakaus/impeccable)
- **google-labs-code/stitch-skills** (Google Labs): 17,474 stars, 1,818 forks, 550.0K total installs (design-md 71.9K, enhance-prompt 65.1K, stitch-loop 62.2K, shadcn-ui 59.5K). — [GitHub](https://github.com/google-labs-code/stitch-skills); [skills.sh](https://skills.sh/google-labs-code/stitch-skills)
- **ibelick/ui-skills** (Julien Thibeaut, user): 11,994 stars, 582 forks. The repo is an Astro website plus a `ui-skills` CLI and registry, with no SKILL.md files in its tree. — [GitHub](https://github.com/ibelick/ui-skills)
- **addyosmani/web-quality-skills** (Addy Osmani, user, self-described "unofficial"): 3,189 stars, 307.2K total installs (accessibility 79.3K, seo 61.4K, performance 48.9K, web-quality-audit 43.0K, core-web-vitals 39.8K, best-practices 34.9K). — [GitHub](https://github.com/addyosmani/web-quality-skills); [skills.sh](https://skills.sh/addyosmani/web-quality-skills)
- **ChromeDevTools/chrome-devtools-mcp** (Google Chrome DevTools, org): 62,466 stars, 5,270 forks, 189 contributors. Its 8 skills have only 42.9K installs in total, because it is used mainly as an MCP server. — [GitHub](https://github.com/ChromeDevTools/chrome-devtools-mcp); [skills.sh](https://skills.sh/chromedevtools/chrome-devtools-mcp)
- **figma/mcp-server-guide** (Figma): 2,506 stars, 296 forks, 38 SKILL.md files. — [GitHub](https://github.com/figma/mcp-server-guide)

#### Browser testing and automation
- **vercel-labs/agent-browser** (Vercel Labs): 55,926 stars, 3,897 forks, 122 contributors. The `agent-browser` skill has 1.9M installs, #2 all-time on skills.sh. — [GitHub](https://github.com/vercel-labs/agent-browser); [skills.sh](https://skills.sh/vercel-labs/agent-browser)
- **microsoft/playwright-cli** (Microsoft): 15,739 stars, 992 forks. The `playwright-cli` skill has 240.0K installs. — [GitHub](https://github.com/microsoft/playwright-cli); [skills.sh](https://skills.sh/microsoft/playwright-cli)
- **microsoft/playwright-mcp** (Microsoft): 40,806 stars, 3,566 forks, 74 contributors. It is an MCP server with no SKILL.md, and Anthropic's official marketplace ships it as the `playwright` plugin. — [GitHub](https://github.com/microsoft/playwright-mcp); [Anthropic marketplace .mcp.json](https://github.com/anthropics/claude-plugins-official/blob/main/external_plugins/playwright/.mcp.json)
- Community options: **SawyerHood/dev-browser** has 6,774 stars; **lackeyjb/playwright-skill** has 3,356; **browserbase/skills** (Browserbase's official set) has 3,762. — [dev-browser](https://github.com/SawyerHood/dev-browser); [playwright-skill](https://github.com/lackeyjb/playwright-skill); [browserbase/skills](https://github.com/browserbase/skills)

#### Mobile
- **expo/skills** (Expo / 650 Industries): 4,362 stars, 293 forks, 33 contributors, 1.3M total installs on skills.sh (expo-dev-client 81.9K, expo-module 55.2K, expo-native-ui 45.1K, expo-ui 43.0K). It is listed in both Anthropic's official marketplace and OpenAI's curated Codex plugins. — [GitHub](https://github.com/expo/skills); [skills.sh](https://skills.sh/expo/skills); [Anthropic marketplace.json](https://github.com/anthropics/claude-plugins-official/blob/main/.claude-plugin/marketplace.json); [openai/plugins](https://github.com/openai/plugins)
- **flutter/agent-plugins** (Flutter team; `flutter/skills` redirects here): 3,239 stars, 926.6K total installs over 89 entries. The top skills (flutter-apply-architecture-best-practices, flutter-build-responsive-layout and others) have about 42–50K each. — [GitHub](https://github.com/flutter/agent-plugins); [skills.sh](https://skills.sh/flutter/agent-plugins)
- **android/skills** (Android / Google): 10,942 stars, 732 forks, 80.3K total installs over 51 entries (edge-to-edge 4.8K, android-cli 4.5K, r8-analyzer 4.4K). — [GitHub](https://github.com/android/skills); [skills.sh](https://skills.sh/android/skills)
- **callstackincubator/agent-skills** (Callstack, React Native): 1,725 stars, 112.9K total installs (react-native-best-practices 35.3K). — [GitHub](https://github.com/callstackincubator/agent-skills); [skills.sh](https://skills.sh/callstackincubator/agent-skills)
- Apple platforms:
  - **twostraws/SwiftUI-Agent-Skill** (Paul Hudson): 6,727 stars, 41.2K installs.
  - **AvdLee/SwiftUI-Agent-Skill** (Antoine van der Lee): 3,958 stars, 40.7K installs.
  - **Dimillian/Skills** (Thomas Ricouard): 4,053 stars.
  - **getsentry/MobileBuildMCP** (formerly XcodeBuildMCP, by Cameron Cooke): 6,637 stars.
  - **conorluddy/ios-simulator-skill**: 1,355 stars.

  — [twostraws](https://github.com/twostraws/SwiftUI-Agent-Skill); [skills.sh twostraws](https://skills.sh/twostraws/SwiftUI-Agent-Skill); [AvdLee](https://github.com/AvdLee/SwiftUI-Agent-Skill); [skills.sh AvdLee](https://skills.sh/AvdLee/SwiftUI-Agent-Skill); [Dimillian](https://github.com/Dimillian/Skills); [MobileBuildMCP](https://github.com/getsentry/MobileBuildMCP); [ios-simulator-skill](https://github.com/conorluddy/ios-simulator-skill)

#### Media (video, animation, 3D, graphics)
- **heygen-com/hyperframes** (HeyGen): 97,705 stars, 9,334 forks, 175 contributors. On skills.sh it shows 19.6M total installs over 54 entries. hyperframes-cli 1.9M (#4), hyperframes 1.8M (#5), media-use 1.8M (#6) and hyperframes-registry 1.6M (#9) are all in the all-time top 10. It is listed in both Anthropic's official marketplace and OpenAI's curated plugins. — [GitHub](https://github.com/heygen-com/hyperframes); [skills.sh](https://skills.sh/heygen-com/hyperframes); [skills.sh leaderboard](https://skills.sh/)
- **remotion-dev/skills** (Remotion): 9,040 stars, 1,026 forks, 7.2M total installs. remotion-best-practices has 1.0M (#26 all-time), and 11 more skills have 0.50–0.55M each. It is in OpenAI's curated plugins (`plugins/remotion`). — [GitHub](https://github.com/remotion-dev/skills); [skills.sh](https://skills.sh/remotion-dev/skills); [openai/plugins](https://github.com/openai/plugins)
- **greensock/gsap-skills** (GreenSock, official GSAP): 19,713 stars, 798.3K total installs (gsap-core 110.5K, gsap-scrolltrigger 105.5K). — [GitHub](https://github.com/greensock/gsap-skills); [skills.sh](https://skills.sh/greensock/gsap-skills)
- **CloudAI-X/threejs-skills**: 5,019 stars, 13 Three.js skills, a single contributor. — [GitHub](https://github.com/CloudAI-X/threejs-skills)
- **gemini-cli-extensions/nanobanana**: 1,137 stars. It is a Gemini CLI extension only, with no SKILL.md, and its last commit was 2026-03-07. — [GitHub](https://github.com/gemini-cli-extensions/nanobanana)

#### Game development
- **Donchitos/Claude-Code-Game-Studios** (user): 42,678 stars, 5,623 forks, MIT. Described as "Turn Claude Code into a full game dev studio — 49 AI agents, 75 workflow skills"; the tree holds 78 SKILL.md files and 49 agent .md files. — [GitHub](https://github.com/Donchitos/Claude-Code-Game-Studios)
- **gamedev-skills/awesome-gamedev-agent-skills** (org): 14,036 stars, 1,481 forks, Apache-2.0. "79 game-dev skills and a router for Godot, Unity, Unreal, Roblox, three.js…"; the tree holds 80 SKILL.md files. — [GitHub](https://github.com/gamedev-skills/awesome-gamedev-agent-skills)
- **majidmanzarpour/threejs-game-skills**: 3,517 stars, MIT, 10 skills for Three.js browser games. — [GitHub](https://github.com/majidmanzarpour/threejs-game-skills)
- OpenAI ships a `game-studio` plugin in openai/plugins with game-playtest, game-studio, game-ui-frontend, phaser-2d-game, react-three-fiber-game, sprite-pipeline, three-webgl-game, web-3d-asset-pipeline and web-game-foundations. — [openai/plugins game-studio](https://github.com/openai/plugins/tree/main/plugins/game-studio)

#### Adoption signals from official catalogs
- Anthropic's official marketplace (anthropics/claude-plugins-official, 49,474 stars) lists these in-category plugins:
  - frontend-design
  - playwright (`npx @playwright/mcp@latest`)
  - chrome-devtools-mcp
  - expo
  - figma
  - hyperframes
  - superdesign
  - swift-lsp
  - ui-theme-designer (SAP)
  - vercel
  - canva
  - adobe-for-creativity
  - browser-use
  - xcode, whose source is the local command `xcrun agent plugin path --plugin-format claude`, so the plugin comes from Xcode itself.

  — [marketplace.json](https://github.com/anthropics/claude-plugins-official/blob/main/.claude-plugin/marketplace.json)
- OpenAI's curated plugins repo (openai/plugins, 8,621 stars, no licence detected) lists these in-category plugins:
  - build-ios-apps, build-macos-apps
  - build-web-apps (which bundles react-best-practices, shadcn-best-practices, frontend-app-builder and frontend-testing-debugging)
  - build-web-data-visualization
  - canva, creative-production, expo, figma, game-studio, higgsfield, hyperframes
  - product-design, remotion, test-android-apps, vercel

  — [openai/plugins](https://github.com/openai/plugins)
- OpenAI's skills catalog (openai/skills, 29,397 stars) has these in-category curated skills: playwright, playwright-interactive, screenshot, figma (8 figma-* skills), speech, transcribe, winui-app, and the system skill imagegen. — [openai/skills](https://github.com/openai/skills)

#### Install-count anomalies
- `design-mobile-apps` from **designed-by-ai/skills** sits at #3 all-time on skills.sh with 1.9M installs. The repo has only 57 stars and 10 forks and was created 2026-09-04. — [skills.sh leaderboard](https://skills.sh/); [GitHub](https://github.com/designed-by-ai/skills)
- The skills.sh leaderboard shows many near-identical "superpowers" entries, each at about 0.94–0.98M installs: ai-image-generation and ai-video-generation from magentosh/superpowers, qu-skills/superpowers, skills-shell/superpowers, bankai-skills/superpowers and its-a-skill-issue/superpowers. — [skills.sh leaderboard](https://skills.sh/)
- Per-skill counts inside multi-skill repos cluster tightly:
  - Twelve Remotion skills each sit at 502–546K. — [skills.sh](https://skills.sh/remotion-dev/skills)
  - Seven HyperFrames registry blocks each show exactly 15.2K. — [skills.sh](https://skills.sh/heygen-com/hyperframes)

### Inferences
- The vendor-official repos pair high installs with institutional backing: Vercel, Anthropic, Expo, Microsoft, Google, HeyGen and Remotion. They are the most defensible "respected" picks.
- Community design repos with six-figure star counts (UI UX Pro Max, taste-skill, Impeccable) show strong grassroots demand for "anti-AI-slop" design skills.
- The clustered per-skill counts suggest the installer counts a whole-repo install once per skill, plus bulk or automated installs. Treat skills.sh numbers as upper bounds and rank on stars, contributors and official-catalog presence too. designed-by-ai/skills should not be featured: 57 stars against 1.9M installs.

### Gaps
- skills.sh's counting method (unique installs or events, de-duplication, bot filtering) was not verified here; the rankings and incidents researcher should confirm it.
- The "All Time" tab label on skills.sh shows "1,718,658"; what that number counts was not verified.
- No independent reviews were read for this category, due to the tool-call budget.

## 2. Per-candidate checklist: formats, purpose, harnesses, setup, privacy and safety, headless use, one-tap fit

### Takeaway
Most candidates are plain Agent Skills (SKILL.md folders), many also packaged as Claude Code and Codex plugins. The ones that need care are those that run code:
- **Hooks:** Impeccable, taste-skill and Flutter add hooks.
- **Telemetry on by default:** Chrome DevTools MCP (usage statistics, CrUX, update checks), HyperFrames (PostHog) and Impeccable (catalog and choices, update check).
- **Large downloads:** agent-browser and Playwright fetch a browser; HyperFrames and Remotion need headless Chrome plus FFmpeg.
- **Accounts or paid services:** Stitch API key, Figma seat, Expo EAS, Remotion company licence, Browserbase.
- **macOS:** the Apple-platform tools need Xcode.

### Cited Findings

#### A. vercel-labs/agent-skills (Vercel)
- **Facts (2026-12-09):** [github.com/vercel-labs/agent-skills](https://github.com/vercel-labs/agent-skills).
  - Owner: Vercel (org vercel-labs).
  - Licence: **there is no LICENSE file**. The GitHub licence API returns 404 and the tree has no LICENSE file. The README ends "## License / MIT", and react-best-practices' SKILL.md frontmatter says `license: MIT`.
  - 35,693 stars, 3,126 forks. Last commit 2026-11-20 ("fix/web-design-guidelines-pin-rules").
  - Releases are SHA-named automatic tags (latest "agent-skills-5a37a632…", 2026-11-20). About 29 contributors.

  — [README](https://github.com/vercel-labs/agent-skills/blob/main/README.md); [react-best-practices SKILL.md](https://github.com/vercel-labs/agent-skills/blob/main/skills/react-best-practices/SKILL.md)
- **Formats:** 9 SKILL.md folders: composition-patterns, deploy-to-vercel, react-best-practices, react-native-skills, react-view-transitions, vercel-cli-with-tokens, vercel-optimize, web-design-guidelines, writing-guidelines. There are root AGENTS.md and CLAUDE.md files plus compiled per-skill AGENTS.md files, no .claude-plugin, Codex or Gemini manifests, and no commands or agents. — [GitHub tree](https://github.com/vercel-labs/agent-skills)
- **What it does:**
  - React and Next.js performance rules ("70 rules across 8 categories").
  - A UI review against Vercel's Web Interface Guidelines (accessibility, UX, polish), plus composition, view-transition and React Native guidance.
  - Separate Vercel deploy and optimize skills.
  - It is for web developers.

  — [react-best-practices SKILL.md](https://github.com/vercel-labs/agent-skills/blob/main/skills/react-best-practices/SKILL.md); [web-design-guidelines SKILL.md](https://github.com/vercel-labs/agent-skills/blob/main/skills/web-design-guidelines/SKILL.md)
- **Harnesses:** installed with `npx skills add vercel-labs/agent-skills`. skills.sh lists that installer for Claude Code, Cursor, Codex, GitHub Copilot, Windsurf, Gemini, Cline, AMP, Antigravity and OpenClaw. — [README](https://github.com/vercel-labs/agent-skills/blob/main/README.md); [skills.sh](https://skills.sh/vercel-labs/agent-skills)
- **Setup:**
  - The guideline skills are markdown only.
  - Only vercel-optimize ships Node `.mjs` scripts and libraries, which analyse a Vercel project.
  - deploy-to-vercel uses the Vercel CLI and falls back to `vercel deploy --temporary`, which returns a claim URL, when no login is available.

  — [vercel-optimize folder](https://github.com/vercel-labs/agent-skills/tree/main/skills/vercel-optimize); [README](https://github.com/vercel-labs/agent-skills/blob/main/README.md)
- **Privacy and safety:**
  - web-design-guidelines bundles its rules in `references/command.md`, pinned to upstream commit 434b7f9 with a SHA-256 hash, and says "Do not fetch rules from the network."
  - skills.sh audits for web-design-guidelines: Gen Agent Trust Hub Pass, Socket Pass, Snyk Pass.
  - No hooks; no published advisories.

  — [web-design-guidelines SKILL.md](https://github.com/vercel-labs/agent-skills/blob/main/skills/web-design-guidelines/SKILL.md); [skills.sh skill page](https://skills.sh/vercel-labs/agent-skills/web-design-guidelines)
- **Headless and repo:** the guideline skills read and review source files, so they need a code repo; no runtime is needed. (Inference from SKILL.md "Read the specified files".) — [SKILL.md](https://github.com/vercel-labs/agent-skills/blob/main/skills/web-design-guidelines/SKILL.md)

#### B. anthropics/skills, frontend subset (Anthropic); also the `frontend-design` plugin in claude-plugins-official
- **Facts (2026-12-09):** [github.com/anthropics/skills](https://github.com/anthropics/skills).
  - Licence: no root LICENSE. Each skill has its own LICENSE.txt, and the frontend-design, webapp-testing and web-artifacts-builder files are Apache License 2.0. The README says "Many skills in this repo are open source (Apache 2.0)".
  - 206,102 stars, 24,141 forks. Last commit 2026-12-04. No releases. About 17 contributors.

  — [frontend-design LICENSE.txt](https://github.com/anthropics/skills/blob/main/skills/frontend-design/LICENSE.txt); [README](https://github.com/anthropics/skills/blob/main/README.md)
- **Formats:** 20 SKILL.md folders (including a template) and `.claude-plugin/marketplace.json`. In-category skills: frontend-design, webapp-testing, web-artifacts-builder, canvas-design, algorithmic-art, theme-factory, slack-gif-creator, brand-guidelines. — [GitHub](https://github.com/anthropics/skills)
- **What it does:** frontend-design is "Guidance for distinctive, intentional visual design when building new UI or reshaping an existing one", covering aesthetic direction and typography and avoiding templated defaults. webapp-testing tests local web apps by writing "native Python Playwright scripts", with a `scripts/with_server.py` helper. — [plugin SKILL.md](https://github.com/anthropics/claude-plugins-official/tree/main/plugins/frontend-design); [webapp-testing SKILL.md](https://github.com/anthropics/skills/blob/main/skills/webapp-testing/SKILL.md)
- **Harnesses:** a native Claude Code plugin in Anthropic's official marketplace (`./plugins/frontend-design`, with LICENSE and SKILL.md), and installable elsewhere with `npx skills add https://github.com/anthropics/skills --skill frontend-design`. — [marketplace.json](https://github.com/anthropics/claude-plugins-official/blob/main/.claude-plugin/marketplace.json); [skills.sh skill page](https://skills.sh/anthropics/skills/frontend-design)
- **Setup:** frontend-design is prompt-only. webapp-testing needs Python, the Playwright Python package and a browser. — [webapp-testing SKILL.md](https://github.com/anthropics/skills/blob/main/skills/webapp-testing/SKILL.md)
- **Privacy and safety:** skills.sh audits for frontend-design are Pass from all three auditors (first seen Jan 19, 2026); no hooks. — [skills.sh](https://skills.sh/anthropics/skills/frontend-design)
- **Headless and repo:** frontend-design is pure guidance and works anywhere. webapp-testing drives a local app over loopback. (Inference from SKILL.md.)

#### C. pbakaus/impeccable (Paul Bakaus)
- **Facts (2026-12-09):** [github.com/pbakaus/impeccable](https://github.com/pbakaus/impeccable).
  - Licence: Apache-2.0 (LICENSE file).
  - 124,279 stars, 7,565 forks. Last commit 2026-12-09. About 71 contributors.
  - Latest release engine-v0.1.40 (2026-12-08); latest skill tag skill-v4.13.6.
- **Formats:**
  - One `impeccable` skill, with command reference files (adapt, animate, audit, bolder, clarify, colorize, critique, delight, distill, harden, layout, polish and more), copied into per-harness folders: .claude, .agents, .gemini, .grok, .github, .cursor, .kiro, .opencode, .pi, .qoder, .trae, .rovodev, .hermes, .devin and others.
  - A Claude plugin (`plugin/`, with hooks), a Cursor plugin, `plugin/.grok-plugin/plugin.json`, a Claude marketplace and hook files for Codex (`.codex/hooks.json`) and for agents (`.agents/hooks.json`).
  - Ships subagents; the count was not verified.

  — [GitHub tree](https://github.com/pbakaus/impeccable); [README](https://github.com/pbakaus/impeccable/blob/main/README.md)
- **What it does:** "The design vocabulary for your coding agent." It gives named design moves (`/impeccable bolder …`, critique, audit) and a "slop detector" of 62 deterministic rules, with "No LLM, no API key". It also has native-app modes (iOS HIG, Material 3, Flutter or React Native). It is for frontend developers and designers. — [README](https://github.com/pbakaus/impeccable/blob/main/README.md)
- **Harnesses:**
  - Claude Code: `/plugin marketplace add pbakaus/impeccable`.
  - Codex: the hook must be approved in `/hooks`.
  - Grok Build: `grok plugin install pbakaus/impeccable#plugin --trust`.
  - GitHub Copilot in VS Code: an extension.
  - Gemini and Antigravity: skill folders.
  - The installer is `npx impeccable install` ("No account needed").

  — [README](https://github.com/pbakaus/impeccable/blob/main/README.md)
- **Setup:**
  - "Node is only needed for `npx`. The skill itself runs a self-contained engine binary that ships next to it or downloads once into `~/.impeccable/bin/`."
  - The engine script references github.com/pbakaus/impeccable/releases/download, impeccable.style and githubstatus.com, and ships `engine-checksums.txt`.
  - `detect <URL>` uses an installed Chrome or Edge.

  — [README](https://github.com/pbakaus/impeccable/blob/main/README.md); [scripts/impeccable](https://github.com/pbakaus/impeccable/blob/main/plugin/skills/impeccable/scripts/impeccable)
- **Privacy and safety:**
  - The Claude plugin hooks on SessionStart, PostToolUse (Edit|Write) and Stop all run `scripts/impeccable hook`.
  - README: "Hooks run outside model approval. In Claude Code, installed command hooks run even when you deny the model's own commands, so the first edit can download the engine."
  - Telemetry: new designs fetch visual directions from the impeccable.style catalog. "With telemetry on, it also records anonymously which directions were shown and which one you picked." There is also a daily update check.
  - Install asks about telemetry with "yes as the default". Opt out with `npx impeccable telemetry off`, `DO_NOT_TRACK=1` or `"telemetry": false`. "Your project name, files, code, and PRODUCT.md are never sent."
  - skills.sh audits: Gen Agent Trust Hub Pass, **Socket Warn, Snyk Fail**.
  - No published GitHub advisories.

  — [hooks.json](https://github.com/pbakaus/impeccable/blob/main/plugin/hooks/hooks.json); [README](https://github.com/pbakaus/impeccable/blob/main/README.md); [skills.sh](https://skills.sh/pbakaus/impeccable/impeccable)
- **Headless and repo:** it needs a frontend codebase. "The detector, live mode with its `generate` shortcut, and the edit hook stay web-only" (they work on HTML and CSS in a browser). — [README](https://github.com/pbakaus/impeccable/blob/main/README.md)

#### D. nextlevelbuilder/ui-ux-pro-max-skill (Next Level Builder)
- **Facts (2026-12-09):** [github.com/nextlevelbuilder/ui-ux-pro-max-skill](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill).
  - Licence: MIT (LICENSE: "Copyright (c) 2024 Next Level Builder").
  - 161,386 stars, 16,958 forks. Last commit 2026-12-09. Latest release v2.15.0 (2026-08-13). About 141 contributors.
- **Formats:**
  - Skills in `.claude/skills/`: ui-ux-pro-max, design-system, ui-styling, design, brand, banner-design, slides.
  - A Claude plugin and marketplace, AGENTS.md and CLAUDE.md.
  - The npm CLI `ui-ux-pro-max-cli` (command `uipro`) and `gh skill install` support.
  - A separate `stack/` folder with `.mcp.json` and `setup.sh`.

  — [GitHub tree](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill); [README](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill/blob/main/README.md)
- **What it does:** "design intelligence for building professional UI/UX across multiple platforms". It is a searchable knowledge base of styles, palettes, font pairings, chart types and product-type reasoning that the agent queries through a Python search script. — [README](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill/blob/main/README.md)
- **Harnesses:** `uipro init --ai claude|cursor|copilot|antigravity|zcode|kimi|minimax|universal`, plus the Claude plugin `/plugin install ui-ux-pro-max@ui-ux-pro-max-skill`. — [README](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill/blob/main/README.md)
- **Setup:** "Python 3.x is required for the search script (standard library only — the scripts install nothing and make no network calls)." I checked this: the core scripts (core.py, design_system.py, preview.py, reasoning_contract.py, search.py) import no urllib, requests, http, socket or subprocess. — [README](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill/blob/main/README.md); [scripts](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill/tree/main/src/ui-ux-pro-max/scripts)
- **Privacy and safety:** skills.sh audits are Pass from all three auditors (first seen Jan 19, 2026); no hooks; no advisories. — [skills.sh](https://skills.sh/nextlevelbuilder/ui-ux-pro-max-skill/ui-ux-pro-max)
- **Headless and repo:** Python only, so it runs headless. A repo is useful but not required for design-system recommendations (inference).

#### E. Leonxlnx/taste-skill (user Leonxlnx)
- **Facts (2026-12-09):** [github.com/Leonxlnx/taste-skill](https://github.com/Leonxlnx/taste-skill).
  - Licence: MIT.
  - 127,354 stars, 8,650 forks. Created 2026-02-19; last commit 2026-11-26. Latest release v2.5.1 (2026-11-07). About 27 contributors.
- **Formats:** one skill, `design-taste-frontend` (folder skills/taste-skill), with Node scripts and assets; a Claude marketplace, a Codex plugin, `.agents/plugins/marketplace.json` and `install.sh`. The older skills moved to Leonxlnx/imagegen-skills and taste-skill-classics. — [README](https://github.com/Leonxlnx/taste-skill/blob/main/README.md)
- **What it does:** it builds "professional company websites at the figma.com and x.ai level", using real photographs and product UI, and checks the result in headless Chrome at several widths. — [README](https://github.com/Leonxlnx/taste-skill/blob/main/README.md)
- **Setup:** "Node 22 or newer and Chrome, Edge or Chromium; ffmpeg is optional … It installs nothing and uses no API keys … network access is used only when downloading additional photographs, Google Fonts or brand icons." photos.mjs references commons.wikimedia.org, upload.wikimedia.org and picsum.photos. — [README](https://github.com/Leonxlnx/taste-skill/blob/main/README.md); [photos.mjs](https://github.com/Leonxlnx/taste-skill/blob/main/skills/taste-skill/scripts/photos.mjs)
- **Privacy and safety:** the SKILL.md frontmatter registers a **Stop hook** that runs `scripts/gate.mjs` with a 600-second timeout. skills.sh audits: **Gen Agent Trust Hub Fail**, Socket Pass, Snyk Warn. — [SKILL.md](https://github.com/Leonxlnx/taste-skill/blob/main/skills/taste-skill/SKILL.md); [skills.sh](https://skills.sh/leonxlnx/taste-skill/design-taste-frontend)
- **Headless and repo:** headless Chrome works, and "An empty folder gets a static page", so no repo is needed. — [README](https://github.com/Leonxlnx/taste-skill/blob/main/README.md)

#### F. vercel-labs/agent-browser (Vercel Labs)
- **Facts (2026-12-09):** [github.com/vercel-labs/agent-browser](https://github.com/vercel-labs/agent-browser).
  - Licence: Apache-2.0.
  - 55,926 stars, 3,897 forks. Last commit 2026-12-08 ("fix(policy): enforce documented action policy categories across CLI, daemon, and confirm-a…"). Latest release v0.45.0 (2026-11-25). About 122 contributors.
- **Formats:**
  - A Rust CLI with a daemon, plus `skills/agent-browser/SKILL.md`, which is "a thin stub that tells the agent to load `agent-browser skills get core`, so its instructions always match the installed CLI".
  - Extra skill data: core, dogfood, electron, slack, vercel-sandbox, agentcore, derive-client, webmcp-gen, modern-web-guidance, poppy, vercel.
  - A Claude marketplace, plus an AGENTS.md snippet as an alternative to the skill.

  — [README](https://github.com/vercel-labs/agent-browser/blob/main/README.md)
- **What it does:** a browser automation CLI for AI agents. It navigates, clicks, snapshots pages and inspects network and storage, controlling Chrome over the DevTools Protocol. It is for agents that test or operate web apps. — [README](https://github.com/vercel-labs/agent-browser/blob/main/README.md)
- **Setup:**
  - `npm install -g agent-browser`, then `agent-browser install`, which downloads Chrome for Testing. On Linux, `agent-browser install --with-deps` also installs system libraries.
  - Native binaries for macOS, Linux ARM64/x64 (glibc and musl) and Windows x64. It can attach to an existing Chrome over CDP or use the Lightpanda engine.
  - The installer reads googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json.

  — [README](https://github.com/vercel-labs/agent-browser/blob/main/README.md); [install.rs](https://github.com/vercel-labs/agent-browser/blob/main/cli/src/install.rs)
- **Privacy and safety:**
  - It browses arbitrary pages, so untrusted content reaches the agent.
  - There is an action-policy and confirmation layer (per the commit message above).
  - skills.sh audits: Pass, Pass, Snyk Warn.
  - No repo-level advisories and none in GitHub's npm advisory database for "agent-browser".

  — [skills.sh](https://skills.sh/vercel-labs/agent-browser/agent-browser); [GitHub](https://github.com/vercel-labs/agent-browser)
- **Headless and repo:** the README describes a background daemon and e2e tests that launch "real headless Chrome". No repo is needed. — [README](https://github.com/vercel-labs/agent-browser/blob/main/README.md)

#### G. microsoft/playwright-cli (Microsoft), and Playwright MCP
- **Facts (2026-12-09):** [github.com/microsoft/playwright-cli](https://github.com/microsoft/playwright-cli).
  - Licence: Apache-2.0.
  - 15,739 stars, 992 forks. Last commit 2026-12-07. Latest release v0.1.25 (2026-11-18); older v0.1xx tags come from the 2020 version of the repo. About 14 contributors.
- **Formats:** an npm CLI plus `skills/playwright-cli/SKILL.md` and AGENTS.md. `playwright-cli install --skills` writes to `.claude/skills` by default, or to `.agents/skills` with `--skills=agents`. — [README](https://github.com/microsoft/playwright-cli/blob/main/README.md)
- **What it does:** "Record and generate Playwright code, inspect selectors and take screenshots". It also does network mocking, tracing and sessions. Microsoft says CLI plus skills is "more token-efficient" than MCP. — [README](https://github.com/microsoft/playwright-cli/blob/main/README.md)
- **Setup:** Node.js 20+; `npm install -g @playwright/cli@latest`; `playwright-cli install-browser [--with-deps]`. Playwright's browser registry downloads from cdn.playwright.dev and playwright.download.prss.microsoft.com, and from edgeupdates.microsoft.com for Edge. — [README](https://github.com/microsoft/playwright-cli/blob/main/README.md); [registry source](https://github.com/microsoft/playwright/blob/main/packages/playwright-core/src/server/registry/index.ts)
- **Privacy and safety:** a code search for "telemetry" in the repo returned no hits. skills.sh audits: Pass, Pass, Snyk Warn. — [skills.sh](https://skills.sh/microsoft/playwright-cli/playwright-cli)
- **Playwright MCP:**
  - Apache-2.0; v0.0.86 (2026-11-18).
  - GitHub advisory **GHSA-6fg3-hvw7-2fwq (high, 2026-01-07): DNS rebinding** in the Playwright MCP server.
  - Anthropic's `playwright` plugin runs `npx @playwright/mcp@latest`, which is unpinned.

  — [advisory](https://github.com/advisories/GHSA-6fg3-hvw7-2fwq); [plugin .mcp.json](https://github.com/anthropics/claude-plugins-official/blob/main/external_plugins/playwright/.mcp.json)
- **Headless and repo:** no repo is needed, and local-app testing needs only loopback (inference). The headless default was not verified.

#### H. ChromeDevTools/chrome-devtools-mcp (Google)
- **Facts (2026-12-09):** [github.com/ChromeDevTools/chrome-devtools-mcp](https://github.com/ChromeDevTools/chrome-devtools-mcp).
  - Licence: Apache-2.0.
  - 62,466 stars, 5,270 forks. Last commit 2026-12-08. Latest release v1.15.0 (2026-12-02). About 189 contributors.
- **Formats:**
  - An MCP server plus the `chrome-devtools` CLI.
  - 8 skills: chrome-devtools, chrome-devtools-cli, a11y-debugging, debug-optimize-lcp, memory-leak-debugging, cookie-debugging, inspect-in-devtools, troubleshooting.
  - Plugin manifests for Claude, Codex, Cursor, Copilot (`.github/plugin`) and Kimi; `gemini-extension.json`; a root `plugin.json`.

  — [GitHub tree](https://github.com/ChromeDevTools/chrome-devtools-mcp); [README](https://github.com/ChromeDevTools/chrome-devtools-mcp/blob/main/README.md)
- **What it does:** it lets an agent "control and inspect a live Chrome browser": performance traces and insights, network analysis, screenshots and console output. It is for web performance and accessibility debugging. — [README](https://github.com/ChromeDevTools/chrome-devtools-mcp/blob/main/README.md)
- **Setup:** Node.js LTS and Chrome stable or newer; only Chrome and Chrome for Testing are officially supported. The Claude plugin pins `chrome-devtools-mcp@1.15.0` through `npx --prefix ${CLAUDE_PLUGIN_DATA}` and passes no opt-out flags. — [README](https://github.com/ChromeDevTools/chrome-devtools-mcp/blob/main/README.md); [plugin.json](https://github.com/ChromeDevTools/chrome-devtools-mcp/blob/main/.claude-plugin/plugin.json)
- **Privacy and safety:**
  - "Google collects usage statistics … Data collection is **enabled by default**." Opt out with `--no-usage-statistics`; collection is also off when `CHROME_DEVTOOLS_MCP_NO_USAGE_STATISTICS` or `CI` is set.
  - "Performance tools may send trace URLs to the Google CrUX API"; disable with `--no-performance-crux`.
  - Update checks are on unless `CHROME_DEVTOOLS_MCP_NO_UPDATE_CHECKS` is set.
  - It "exposes content of the browser instance to the MCP clients".

  — [README](https://github.com/ChromeDevTools/chrome-devtools-mcp/blob/main/README.md)
- **Advisories (5 published in 2026):**
  - GHSA-f843-mx7w-9v6r (low, 2026-12-07): saveFile writes through symlinks.
  - GHSA-5hw5-4q87-m6x9 (medium, 2026-10-22): roots bypass via symlink.
  - GHSA-xfxg-8r4q-wj4v (medium, 2026-10-22): service-worker fetches bypass the URL allowlist.
  - GHSA-3pvj-jv98-qhjq (medium, 2026-06-15): daemon.pid write follows symlinks in /tmp.
  - GHSA-8qf9-62x2-82pp (medium, 2026-06-16): validatePath does not canonicalize symlinks.

  — [security advisories](https://github.com/ChromeDevTools/chrome-devtools-mcp/security/advisories)
- **Harness fit:** listed in Anthropic's official marketplace. The README names Antigravity, Claude, Cursor and Copilot, and the repo ships a Gemini extension. — [marketplace.json](https://github.com/anthropics/claude-plugins-official/blob/main/.claude-plugin/marketplace.json); [README](https://github.com/ChromeDevTools/chrome-devtools-mcp/blob/main/README.md)

#### I. addyosmani/web-quality-skills (Addy Osmani)
- **Facts (2026-12-09):** MIT; 3,189 stars, 276 forks; last commit 2026-08-24; no releases; about 5 contributors. — [GitHub](https://github.com/addyosmani/web-quality-skills)
- **Formats:** 6 skills (accessibility, best-practices, core-web-vitals, performance, seo, web-quality-audit); a Claude plugin and marketplace, a Codex plugin (`codex/.codex-plugin`), `gemini-extension.json`, AGENTS.md and CLAUDE.md. — [GitHub tree](https://github.com/addyosmani/web-quality-skills)
- **What it does and setup:** a "measurement-first" set using Lighthouse, CrUX and PageSpeed Insights. It optionally uses Chrome DevTools MCP and otherwise falls back to the Lighthouse CLI, PageSpeed Insights or CrUX tools, and static inspection. Install with `gemini extensions install https://github.com/addyosmani/web-quality-skills`, or with the Claude or Codex plugin. — [README](https://github.com/addyosmani/web-quality-skills/blob/main/README.md)

#### J. expo/skills (Expo)
- **Facts (2026-12-09):** MIT ("Copyright (c) 2025-present 650 Industries, Inc. (aka Expo)"); 4,362 stars, 293 forks; last commit 2026-12-08; no releases or tags; about 33 contributors. — [GitHub](https://github.com/expo/skills)
- **Formats:**
  - 25 SKILL.md files: 23 in `plugins/expo`, plus 2 in `plugins/expo-experiments` (expo-mascot, expo-migrate-module).
  - A Claude marketplace, plugin manifests (`.claude-plugin`, `.antigravity-plugin`, portable `plugin.json`), AGENTS.md and CLAUDE.md.
  - The plugin's `.mcp.json` adds the remote HTTP MCP server at **https://mcp.expo.dev/mcp**.

  — [GitHub tree](https://github.com/expo/skills); [.mcp.json](https://github.com/expo/skills/blob/main/plugins/expo/.mcp.json)
- **Main skills:**
  - Free "Framework" group: expo-router, expo-ui, expo-native-ui, expo-data-fetching, expo-dev-client, expo-module, expo-dom, expo-animation, expo-design-system, expo-upgrade, expo-web-to-native, expo-brownfield, expo-app-clip, expo-overview, expo-project-structure, expo-examples.
  - "Services & paid distribution" group: eas-app-stores, eas-hosting, eas-observe, eas-simulator, eas-update, eas-update-insights, eas-workflows. These use paid Expo Application Services, and each "discloses costs and plan limits up front".

  — [README](https://github.com/expo/skills/blob/main/README.md); [skills.sh](https://skills.sh/expo/skills)
- **Harnesses:**
  - Claude Code: `claude plugin install expo@claude-plugins-official`.
  - Codex: the OpenAI-curated marketplace.
  - Antigravity: `agy plugin install https://github.com/expo/skills/tree/main/plugins/expo`; sign in to Expo MCP from `/plugin`.
  - Cursor, OpenCode, Copilot, Gemini and others: `npx skills@latest add expo/skills --skill '*'`.

  — [README](https://github.com/expo/skills/blob/main/README.md)
- **Privacy and safety:** skills.sh audits for expo-ui are Pass from all three auditors; no hooks; no advisories. — [skills.sh](https://skills.sh/expo/skills/expo-ui)

#### K. android/skills (Android / Google)
- **Facts (2026-12-09):** Apache-2.0 (LICENSE.txt); 10,942 stars, 732 forks; last commit and release v1.0.26 on 2026-12-08; about 8 contributors. — [GitHub](https://github.com/android/skills)
- **Formats:** 44 SKILL.md files grouped by area: build-system, camera, cars, device-ai (LiteRT, ML Kit GenAI), identity, jetpack-compose, media, migration, navigation, performance, play and more. A Claude marketplace and plugin, and a Codex plugin. — [GitHub tree](https://github.com/android/skills)
- **What it does and harnesses:**
  - The skills target "use cases and workflows where evaluations show LLMs underperform".
  - Install with the Android CLI (`android skills add r8-analyzer --project=.`, or `android skills add --all` for all detected agents; Gemini and Antigravity get `~/.gemini/antigravity/skills`), or with `/plugin install android-skills@android-skills`.
  - The android-cli skill teaches the `android` CLI: creating projects, emulators, SDK components and Compose previews.

  — [README](https://github.com/android/skills/blob/main/README.md); [android-cli SKILL.md](https://github.com/android/skills/blob/main/devtools/android-cli/SKILL.md)

#### L. flutter/agent-plugins (Flutter / Google; formerly flutter/skills)
- **Facts (2026-12-09):** BSD-3-Clause; 3,239 stars, 199 forks; last commit 2026-11-18. Release dart_skills_lint-v0.4.0; the latest Codex plugin tag is codex-plugin-v1.0.8. About 20 contributors. — [GitHub](https://github.com/flutter/agent-plugins)
- **Formats:**
  - 31 SKILL.md files (dart-* and flutter-*, such as flutter-build-responsive-layout and flutter-add-widget-test).
  - Claude, Codex and Cursor plugin manifests. The plugin "dart-flutter" starts the Dart MCP server (`dart mcp-server`).
  - `.agents/hooks.json` adds Stop hooks that run dart format and dart analyze.
  - Installation is documented at docs.flutter.dev/ai/get-started.

  — [plugin.json](https://github.com/flutter/agent-plugins/blob/main/.claude-plugin/plugin.json); [hooks.json](https://github.com/flutter/agent-plugins/blob/main/.agents/hooks.json); [README](https://github.com/flutter/agent-plugins/blob/main/README.md)

#### M. Apple platforms
- **twostraws/SwiftUI-Agent-Skill** (Paul Hudson): MIT; 6,727 stars; last commit 2026-10-26; release 2.0.0; about 7 contributors. One skill, `swiftui-pro`, with a Claude marketplace. It installs into "Claude Code, Codex, Gemini, Cursor, and more" with `npx skills add … --skill swiftui-pro`. — [GitHub](https://github.com/twostraws/SwiftUI-Agent-Skill); [README](https://github.com/twostraws/SwiftUI-Agent-Skill/blob/main/README.md)
- **AvdLee/SwiftUI-Agent-Skill** (Antoine van der Lee):
  - MIT; 3,958 stars; release 5.3.0 (2026-11-06); about 26 contributors.
  - Skill `swiftui-expert-skill`, with Claude, Codex and Cursor manifests plus a portable `plugin.json`, which the README calls "the portable Agent Plugins manifest".
  - It ships "an executable Python toolchain that wraps `xctrace`" (Instruments), which needs macOS and Xcode.

  — [GitHub](https://github.com/AvdLee/SwiftUI-Agent-Skill); [README](https://github.com/AvdLee/SwiftUI-Agent-Skill/blob/main/README.md)
- **Dimillian/Skills** (Thomas Ricouard): MIT; 4,053 stars; last commit **2026-03-29** (stale); about 3 contributors. 16 skills, including swiftui-liquid-glass, swiftui-performance-audit, swiftui-ui-patterns, ios-debugger-agent and swift-concurrency-expert. — [GitHub](https://github.com/Dimillian/Skills)
- **getsentry/MobileBuildMCP** (Sentry; formerly XcodeBuildMCP): MIT ("Copyright (c) 2025 Cameron Cooke"); 6,637 stars; v2.7.1 (2026-09-23); about 51 contributors. An MCP server and CLI for iOS and macOS projects, with skills mobilebuildmcp and mobilebuildmcp-cli. — [GitHub](https://github.com/getsentry/MobileBuildMCP)
- **conorluddy/ios-simulator-skill**: MIT (LICENSE.md); 1,355 stars; v1.8.0 (2026-11-05); Claude and Codex plugins; drives the Xcode simulator. — [GitHub](https://github.com/conorluddy/ios-simulator-skill)
- **Anthropic's marketplace** carries `xcode`, whose source is the local command `xcrun agent plugin path --plugin-format claude`, and `swift-lsp`. — [marketplace.json](https://github.com/anthropics/claude-plugins-official/blob/main/.claude-plugin/marketplace.json)

#### N. callstackincubator/agent-skills (Callstack)
- MIT; 1,725 stars; last commit 2026-10-08; about 17 contributors.
- Skills: react-native-best-practices, upgrading-react-native, react-navigation, create-react-native-library, react-native-brownfield-migration, react-native-tv-best-practices, assess-react-native-migration, plus vendored agent-device, dogfood and react-native-testing.
- Three plugins (building-, migrating-to- and testing-react-native-apps), each with Claude and Codex manifests.

— [GitHub](https://github.com/callstackincubator/agent-skills)

#### O. remotion-dev/skills (Remotion)
- **Facts (2026-12-09):**
  - **No LICENSE file and no licence statement in the README.**
  - The repo is a sync of the monorepo package `packages/skills` (`@remotion/skills` v4.0.549). The monorepo's licence is the custom **Remotion License** (GitHub: NOASSERTION): "Individuals and small companies are allowed to use Remotion to create videos for free", with a Company License for others.
  - 9,040 stars, 1,026 forks. Last commit 2026-12-07. One contributor (a sync).

  — [GitHub](https://github.com/remotion-dev/skills); [packages/skills](https://github.com/remotion-dev/remotion/tree/main/packages/skills); [Remotion LICENSE.md](https://github.com/remotion-dev/remotion/blob/main/LICENSE.md)
- **Formats:** 14 SKILL.md files: remotion-best-practices, remotion-create, remotion-render, remotion-captions, remotion-markup, remotion-interactivity, remotion-docs, remotion-saas, remotion-upgrade, remotion-multimedia, remotion-maps, remotion-studio, remotion-elements, remotion-license. There are no plugin manifests in the repo, but OpenAI's curated `plugins/remotion` packages them. — [GitHub tree](https://github.com/remotion-dev/skills); [openai/plugins](https://github.com/openai/plugins/tree/main/plugins/remotion)
- **Setup:** `npx remotion skills add`, `npx skills add remotion-dev/skills`, `gh skill install remotion-dev/skills`, or `npx create-video@latest --skills`. — [README](https://github.com/remotion-dev/skills/blob/main/README.md)
- **Privacy and safety:** the `remotion-license` skill uses the Remotion MCP server (OAuth sign-in) to `buy_license` and open Stripe Checkout, and to manage team members. skills.sh audits for remotion-best-practices: Pass, Pass, **Snyk Fail**. — [remotion-license SKILL.md](https://github.com/remotion-dev/skills/blob/main/skills/remotion-license/SKILL.md); [skills.sh](https://skills.sh/remotion-dev/skills/remotion-best-practices)

#### P. heygen-com/hyperframes (HeyGen)
- **Facts (2026-12-09):** [github.com/heygen-com/hyperframes](https://github.com/heygen-com/hyperframes).
  - Licence: Apache-2.0.
  - 97,705 stars, 9,334 forks. Last commit and release v0.10.26 on 2026-12-09. About 175 contributors.
- **Formats:** 29 SKILL.md files in the tree. The core set of 9 is hyperframes, hyperframes-cli, hyperframes-registry, media-use, remotion-to-hyperframes, reverse-any-video, slideshow, style-sampling and figma. Plugin manifests for Claude, Codex and Cursor, `gemini-extension.json`, a root `plugin.json`, AGENTS.md and CLAUDE.md. — [README](https://github.com/heygen-com/hyperframes/blob/main/README.md)
- **What it does:** "Write HTML, render MP4." Videos are HTML with timing data attributes, animated with GSAP, CSS, Lottie, Three.js and others. "The renderer seeks each frame in headless Chrome and encodes the result with FFmpeg." There are about 450 registry blocks. — [README](https://github.com/heygen-com/hyperframes/blob/main/README.md)
- **Setup:** "Requirements: Node.js 22.19+ and FFmpeg." It renders "locally or in Docker"; optional extras are `hyperframes cloud render`, AWS Lambda, and a HeyGen sign-in (`npx hyperframes auth login`, `share`). — [README](https://github.com/heygen-com/hyperframes/blob/main/README.md)
- **Privacy and safety:**
  - CLI telemetry is **on by default**: `DEFAULT_CONFIG` has `telemetryEnabled: true`, commented "default: true in production", with a first-run notice. A `posthogKey.ts` file is present.
  - Opt out with `hyperframes telemetry disable`, `HYPERFRAMES_NO_TELEMETRY=1` or `DO_NOT_TRACK=1`.
  - The media-use skill ships its own telemetry module honouring the same variables.
  - skills.sh audits for hyperframes: Pass, Pass, Snyk Warn.

  — [config.ts](https://github.com/heygen-com/hyperframes/blob/main/packages/cli/src/telemetry/config.ts); [telemetry command](https://github.com/heygen-com/hyperframes/blob/main/packages/cli/src/commands/telemetry.ts); [posthogKey.ts](https://github.com/heygen-com/hyperframes/blob/main/packages/cli/src/telemetry/posthogKey.ts); [media-use opt-out](https://github.com/heygen-com/hyperframes/blob/main/skills/media-use/scripts/lib/telemetry-opt-out.mjs); [skills.sh](https://skills.sh/heygen-com/hyperframes/hyperframes)

#### Q. Animation and 3D
- **greensock/gsap-skills:** MIT; 19,713 stars; last commit **2026-04-21**; about 4 contributors. 8 skills: gsap-core, gsap-timeline, gsap-scrolltrigger, gsap-plugins, gsap-react, gsap-frameworks, gsap-performance, gsap-utils. Claude and Cursor plugins, GEMINI.md, AGENTS.md and CLAUDE.md. The README says "GSAP is 100% free — including every plugin" since Webflow's acquisition. — [GitHub](https://github.com/greensock/gsap-skills); [README](https://github.com/greensock/gsap-skills/blob/main/README.md)
- **CloudAI-X/threejs-skills:** MIT; last commit 2026-10-19; 13 markdown skills (fundamentals, shaders, R3F, performance and more). — [GitHub](https://github.com/CloudAI-X/threejs-skills)

#### R. Design tools that need accounts
- **google-labs-code/stitch-skills:**
  - Apache-2.0; release v1.0 (2026-05-18); about 29 contributors.
  - 16 skills in 3 plugins (stitch-design, stitch-build, stitch-utilities), with Codex manifests.
  - It requires a **Stitch API key** and the Stitch MCP server.
  - It supports Antigravity, Gemini CLI, Claude Code, Codex, Cursor and Copilot, and Grok via `npx plugins`.

  — [README](https://github.com/google-labs-code/stitch-skills/blob/main/README.md)
- **figma/mcp-server-guide:** no LICENSE file; Claude and Cursor plugins, `.mcp.json` and `gemini-extension.json`. "Users on the Starter plan or with View or Collab seats on paid plans will be limited to up to 6 tool calls per month." — [README](https://github.com/figma/mcp-server-guide/blob/main/README.md)

#### S. Game development
- **Donchitos/Claude-Code-Game-Studios:** MIT; last commit 2026-11-09; v1.3.0; the API shows 1 contributor; 78 SKILL.md files and 49 agents. It is Claude Code–centred, by its own description. — [GitHub](https://github.com/Donchitos/Claude-Code-Game-Studios)
- **gamedev-skills/awesome-gamedev-agent-skills:** Apache-2.0; created 2026-06-24; last commit 2026-12-07; v2.0.0; about 13 contributors; 80 SKILL.md files; a Claude marketplace. — [GitHub](https://github.com/gamedev-skills/awesome-gamedev-agent-skills)

#### T. Others checked, briefly
- **SawyerHood/dev-browser:** MIT; v1.0.0 (2026-11-03); 1 skill; Claude marketplace. — [GitHub](https://github.com/SawyerHood/dev-browser)
- **lackeyjb/playwright-skill:** MIT; last commit 2026-08-14; v5.0.0. — [GitHub](https://github.com/lackeyjb/playwright-skill)
- **browserbase/skills:** 19 skills with per-skill LICENSE.txt files (licence type not read), for Browserbase cloud browsers. — [GitHub](https://github.com/browserbase/skills)
- **superdesigndev/superdesign-skill:** MIT; 1,128 stars; last commit 2026-08-21; in Anthropic's marketplace. — [GitHub](https://github.com/superdesigndev/superdesign-skill)
- **browser-use/plugins:** 37 stars; no licence; in Anthropic's marketplace as `browser-use`. — [GitHub](https://github.com/browser-use/plugins)

### Inferences
**One-tap suitability for each candidate.** H = harness, S = setup hosts, N = run-time network, R = needs repo, D = skills on by default, Z = size.

- **vercel-labs/agent-skills: yes.**
  - H: any; claude or codex default.
  - S: github.com.
  - N: none.
  - R: yes.
  - D: web-design-guidelines, react-best-practices, composition-patterns, react-view-transitions. Off: deploy-to-vercel, vercel-cli-with-tokens, vercel-optimize (need a Vercel account) and writing-guidelines (out of category).
  - Z: small.
  - Caveat: MIT is stated in the README only, with no LICENSE file.
- **anthropics/skills, frontend-design: yes.**
  - H: claude (official plugin); any.
  - S: github.com.
  - N: none.
  - R: a working folder.
  - D: frontend-design. Optional: webapp-testing (Python, Playwright and Chromium; loopback only).
  - Z: small.
- **ui-ux-pro-max: yes.**
  - H: claude.
  - S: github.com.
  - N: none.
  - R: optional.
  - D: ui-ux-pro-max, design-system, ui-styling. Off: banner-design, brand, slides (marketing graphics).
  - Z: medium (data CSVs, Python 3).
- **impeccable: yes, with configuration.**
  - Set `DO_NOT_TRACK=1` or `"telemetry": false`, and pre-place the engine or allow github.com releases.
  - Decide on hooks explicitly: they run outside model approval.
  - N: none with telemetry off, plus loopback for detecting a local dev server.
  - R: yes.
  - D: impeccable.
  - Z: medium.
- **taste-skill: not for one tap.** Gen Agent Trust Hub Fail, a 600-second Stop hook, network downloads for photos and fonts, and Node 22 plus Chrome.
- **agent-browser: yes.**
  - H: any shell harness.
  - S: registry.npmjs.org, googlechromelabs.github.io and the Chrome for Testing download host.
  - N: loopback for local app testing; otherwise only the hosts the user approves.
  - R: no.
  - D: agent-browser (stub). Optional: dogfood. Off: vendor-specific skills (vercel, vercel-sandbox, agentcore, slack, poppy).
  - Z: large (browser download).
- **playwright-cli: yes.**
  - S: registry.npmjs.org, cdn.playwright.dev, playwright.download.prss.microsoft.com.
  - N: loopback.
  - R: no.
  - D: playwright-cli.
  - Z: large.
- **chrome-devtools-mcp: yes, with flags.** Pass `--no-usage-statistics` and `--no-performance-crux`, and set `CHROME_DEVTOOLS_MCP_NO_UPDATE_CHECKS=1`. Track its advisories. Z: large.
- **web-quality-skills: yes.** Markdown only. It reaches CrUX and PageSpeed Insights only if the agent calls those tools. Z: small.
- **expo/skills: yes.**
  - H: claude or codex (official catalogs), or agy.
  - S: github.com.
  - N: none for the Framework skills.
  - The MCP server (mcp.expo.dev, needs an Expo account) and the eas-* skills (paid) are off by default.
  - R: yes (an Expo project).
  - Z: small.
- **android/skills and flutter/agent-plugins: yes for guidance.** The SDKs (Android SDK, Dart and Flutter, and the Dart MCP server) are large. Flutter's Stop hooks need the Dart SDK.
- **Apple skills: guidance yes.** Build, test, Instruments and simulator tools need macOS and Xcode, so they are not for a Linux container.
- **hyperframes: yes, with configuration.**
  - Set `HYPERFRAMES_NO_TELEMETRY=1` and `DO_NOT_TRACK=1`; keep HeyGen cloud and sign-in off.
  - S: github.com, registry.npmjs.org, a Chrome download, FFmpeg packages.
  - N: none for local render (the registry host was not verified).
  - R: no.
  - D: hyperframes, hyperframes-cli, slideshow; hyperframes-registry if its host is allowed. Off: media-use (own telemetry), figma, reverse-any-video.
  - Z: large.
- **remotion-dev/skills: possible, with caveats.** No licence file, the Remotion License covers runtime use, and remotion-license (payments) should be off. Z: large at render time.
- **stitch-skills, figma, browserbase: no.** They need API keys, accounts or paid seats.
- **Game-dev repos:** large and Claude-centred (Donchitos), or a router over many engines (gamedev-skills). They are better as non-featured listings.

### Gaps
- agent-browser telemetry is not confirmed either way. The README has no telemetry statement, and code-search hits were in flow and proxy code, not read.
- The headless defaults of playwright-cli and chrome-devtools-mcp were not verified.
- These hosts and platforms were not verified:
  - HyperFrames' PostHog host and registry host.
  - Remotion's Chrome Headless Shell download host.
  - Impeccable's engine platform list and its privacy page.
- Per-skill LICENSE types for browserbase/skills and for openai/skills in-category skills were not read.
- Whether Grok CLI and Copilot CLI load each repo's SKILL.md folders natively was not verified; the formats researcher covers this.
- Android emulator use in a container (KVM) was not verified.
- Repo sizes in MB were not measured, so the size classes are qualitative.

## 3. Recommendation: the best 3 to 5 for "Featured skills", with proposed one-tap defaults

### Takeaway
I recommend five featured repos, one per sub-area:

| Sub-area | Repo |
|---|---|
| Web quality and React | vercel-labs/agent-skills |
| UI design | anthropics/skills, frontend-design |
| Browser testing and automation | vercel-labs/agent-browser |
| Mobile | expo/skills |
| Media and video | heygen-com/hyperframes |

Alternates, in order: microsoft/playwright-cli (browser), nextlevelbuilder/ui-ux-pro-max-skill or pbakaus/impeccable (design), ChromeDevTools/chrome-devtools-mcp or addyosmani/web-quality-skills (performance and accessibility), flutter/agent-plugins or android/skills (mobile), and remotion-dev/skills (video).

### Cited Findings
- **vercel-labs/agent-skills:**
  - Vercel-official, with 3.7M installs; the two guideline skills each have about 0.96–0.97M.
  - Markdown only, with rules pinned and a no-network instruction; all three skills.sh audits pass for web-design-guidelines.
  - MIT is stated in the README, but there is no LICENSE file.

  — [skills.sh](https://skills.sh/vercel-labs/agent-skills); [SKILL.md](https://github.com/vercel-labs/agent-skills/blob/main/skills/web-design-guidelines/SKILL.md); [README](https://github.com/vercel-labs/agent-skills/blob/main/README.md)
- **frontend-design:** 1.2M installs, the top design skill on skills.sh. Apache-2.0, prompt-only, all three audits pass, and an official Anthropic plugin. — [skills.sh](https://skills.sh/anthropics/skills/frontend-design); [LICENSE.txt](https://github.com/anthropics/skills/blob/main/skills/frontend-design/LICENSE.txt); [marketplace.json](https://github.com/anthropics/claude-plugins-official/blob/main/.claude-plugin/marketplace.json)
- **agent-browser:** 1.9M installs (#2 all-time), 55,926 stars, Apache-2.0, Linux binaries (glibc and musl), headless Chrome for Testing, no published advisories. — [skills.sh](https://skills.sh/vercel-labs/agent-browser); [README](https://github.com/vercel-labs/agent-browser/blob/main/README.md)
- **expo/skills:**
  - MIT and Expo-official, with 1.3M installs; listed in both Anthropic's and OpenAI's official catalogs.
  - A clear free vs paid split; the remote MCP server is optional.
  - All three audits pass for expo-ui.

  — [README](https://github.com/expo/skills/blob/main/README.md); [skills.sh](https://skills.sh/expo/skills); [marketplace.json](https://github.com/anthropics/claude-plugins-official/blob/main/.claude-plugin/marketplace.json)
- **hyperframes:**
  - Apache-2.0, 97,705 stars, 175 contributors, listed in both official catalogs, renders locally or in Docker.
  - Telemetry is on by default, with an env opt-out.

  — [GitHub](https://github.com/heygen-com/hyperframes); [README](https://github.com/heygen-com/hyperframes/blob/main/README.md); [config.ts](https://github.com/heygen-com/hyperframes/blob/main/packages/cli/src/telemetry/config.ts)
- **remotion-dev/skills:** 7.2M installs, but no licence file in the repo, the custom Remotion License, a payments skill and a Snyk Fail. — [GitHub](https://github.com/remotion-dev/skills); [LICENSE.md](https://github.com/remotion-dev/remotion/blob/main/LICENSE.md); [skills.sh](https://skills.sh/remotion-dev/skills/remotion-best-practices)
- **Chrome DevTools MCP:** usage statistics on by default, CrUX URL sending, update checks, and 5 published advisories in 2026. — [README](https://github.com/ChromeDevTools/chrome-devtools-mcp/blob/main/README.md); [advisories](https://github.com/ChromeDevTools/chrome-devtools-mcp/security/advisories)

### Inferences
**Proposed featured five, with defaults**

1. **vercel-labs/agent-skills: "Web interface and React quality".**
   - Harness: claude by default; equally fine in codex, gemini, copilot or agy, since it is plain SKILL.md.
   - Setup hosts: github.com and codeload.github.com.
   - Run-time network: none.
   - Needs repo: yes.
   - On: web-design-guidelines, vercel-react-best-practices, vercel-composition-patterns, vercel-react-view-transitions.
   - Off: vercel-react-native-skills (offer as a toggle), deploy-to-vercel, vercel-cli-with-tokens, vercel-optimize, writing-guidelines.
   - Size: small.
   - Show the licence as "MIT (stated in README; no LICENSE file)".
2. **anthropics/skills → frontend-design: "Distinctive UI design".**
   - Harness: claude.
   - Setup hosts: github.com.
   - Run-time network: none.
   - Needs repo: a working folder; an existing repo is not required.
   - On: frontend-design.
   - Off: webapp-testing (toggle; needs Python, Playwright and Chromium, loopback only), canvas-design, algorithmic-art, theme-factory, web-artifacts-builder.
   - Size: small.
   - If another category already features anthropics/skills (for its document skills), use **nextlevelbuilder/ui-ux-pro-max-skill** here instead: MIT, Python standard library only, no network, all audits pass, medium size, ui-ux-pro-max on by default.
3. **vercel-labs/agent-browser: "Browser automation and testing".**
   - Harness: any shell harness; claude or codex default.
   - Setup hosts: registry.npmjs.org, googlechromelabs.github.io and the Chrome for Testing download host, plus distro mirrors for `--with-deps`.
   - Run-time network: loopback only by default, for testing a local app; widen per user request because it browses untrusted pages.
   - Needs repo: no.
   - On: agent-browser.
   - Off: vendor-specific skill data.
   - Size: large.
   - Alternate: **microsoft/playwright-cli**, if the panel prefers the Playwright vendor or wants Playwright test code. Hosts: npm, cdn.playwright.dev, playwright.download.prss.microsoft.com.
4. **expo/skills: "Mobile apps with Expo / React Native".**
   - Harness: claude or codex (official catalog entries); agy supported.
   - Setup hosts: github.com.
   - Run-time network: none for the skills; package installs happen in the project.
   - Needs repo: yes, or a new Expo project.
   - On: the free Framework skills.
   - Off: the eas-* skills (paid EAS), expo-experiments, and the Expo MCP server (mcp.expo.dev; sign-in required).
   - Size: small.
   - It suits Linux better than the Apple-platform skills, which need macOS and Xcode to build.
5. **heygen-com/hyperframes: "Make videos from HTML".**
   - Harness: claude or codex; Gemini extension available.
   - Setup hosts: github.com, registry.npmjs.org, the headless Chrome download host, FFmpeg from distro packages.
   - Run-time network: none for local preview and render, with `HYPERFRAMES_NO_TELEMETRY=1` and `DO_NOT_TRACK=1` preset and cloud features off.
   - Needs repo: no (`hyperframes init` creates one).
   - On: hyperframes, hyperframes-cli, slideshow.
   - Off: media-use, figma, reverse-any-video, style-sampling, remotion-to-hyperframes; hyperframes-registry once its host is confirmed.
   - Size: large.
   - Alternate: **remotion-dev/skills**, only with a licence note on the install card and remotion-license off.

**Why not the others**
- **taste-skill:** it fails Gen Agent Trust Hub and has a long Stop hook.
- **Impeccable:** good quality, but telemetry defaults to yes, its hooks run outside model approval, and it fails Snyk. It fits better as a non-featured listing with telemetry off.
- **Chrome DevTools MCP:** official and strong, but telemetry is opt-out and it has 5 advisories in 2026. It fits better as an advanced listing with privacy flags preset.
- **designed-by-ai/skills:** its install count is anomalous.
- **Stitch, Figma, Browserbase:** they need accounts or keys.
- **Game-dev repos:** Claude-centred or very large.
- **Dimillian/Skills and gsap-skills:** stale (last commits in March and April 2026). gsap-skills is otherwise a solid MIT animation listing.

### Gaps
- Whether vendors intend README-only licensing to cover redistribution (Vercel) was not confirmed; the panel may want to link rather than mirror.
- HyperFrames registry and Chrome download hosts, and agent-browser's Chrome for Testing binary host, need confirming before allow-listing.
- No hands-on test was done (by constraint), so headless behaviour is from documentation only.
