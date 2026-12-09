# Agent skill repo formats, and how six coding-agent CLIs discover, install, pin and trust them (state on 2026-12-09)

Method: official docs, specs, source code on GitHub and release notes, read on 2026-12-09. Nothing was cloned, installed or run. Sub-reports by parallel researchers fed these notes; their findings are cited to the primary pages they read. "Secondary" marks third-party sources, and "code reading" marks claims taken from source rather than docs. Versions current on 2026-12-09: Claude Code 2.1.340 (2026-12-08), Codex CLI 0.175.0 (2026-12-09), Grok Build 2.0.13 (changelog, 2026-12-05; installer pointer 2.0.15), Antigravity CLI 1.5.27 (2026-12-09), Gemini CLI 0.73.0 (2026-12-08), Copilot CLI 1.0.123 (2026-12-08).

## 1. Formats: exact files and fields, spec URLs and versions, and how to detect each

### Takeaway
SKILL.md (Agent Skills) is the one format all six CLIs read, but each reads it from different directories and honours different front matter. Packaging has split three ways:
- **Claude-style plugins:** `.claude-plugin/plugin.json` plus `marketplace.json`, copied as `.grok-plugin`, `.cursor-plugin` and `.codex-plugin`, and read by Copilot, Codex and Grok.
- **The vendor-neutral Agent Plugins 1.0.0 standard:** a root `plugin.json` with `$schema`, `skills/` and `mcp.json`. Read natively by Codex and Copilot, and adopted by Kiro powers.
- **Google's formats:** `gemini-extension.json` for Gemini CLI and `plugin.json` / `mcp_config.json` for Antigravity.

Two big changes since mid-2026: Cursor became "Grok Build" on 2026-11-30, and Antigravity CLI replaced Gemini CLI for individual users on 2026-06-18.

### Cited Findings

#### Agent Skills (SKILL.md)
- **Spec and version:** https://agentskills.io/specification. It carries no version number or changelog, and the `agentskills/agentskills` repo has no releases or tags. Anthropic developed the format and released it as an open standard. — [Spec](https://agentskills.io/specification); [Repo](https://github.com/agentskills/agentskills)
- **Layout:** `skill-name/SKILL.md` is required. Optional `scripts/`, `references/` and `assets/`, plus any other files. — [Spec](https://agentskills.io/specification)
- **Front matter (YAML, required):**
  - `name`: required. 1–64 characters, lowercase `a-z`, `0-9` and `-`, no leading or trailing `-`, no `--`, and must match the parent directory.
  - `description`: required, 1–1024 characters, saying what the skill does and when to use it.
  - Optional: `license`; `compatibility` (1–500 characters); `metadata` (string-to-string map); `allowed-tools` (space-separated, "Experimental", e.g. `Bash(git:*) Bash(jq:*) Read`).
  - — [Spec](https://agentskills.io/specification)
- **Size guidance:** the metadata costs about 100 tokens at startup. The body should stay under 5,000 tokens and under 500 lines. Keep file references one level deep. Validate with `skills-ref validate ./my-skill`. — [Spec](https://agentskills.io/specification)
- **Client implementation guide:**
  - Scan `<project>/.<client>/skills/`, `<project>/.agents/skills/`, `~/.<client>/skills/` and `~/.agents/skills/`.
  - ".agents/skills/ paths have emerged as a widely-adopted convention". Some clients also scan `.claude/skills/` "for pragmatic compatibility".
  - Project-level skills override user-level ones, and project skills should be gated on folder trust.
  - Validate leniently: a name that doesn't match the folder or runs over 64 characters gets a warning but still loads. A missing description, or unparseable YAML, skips the skill.
  - Retry unquoted-colon YAML. Bound the scan (depth 4–6, at most 2,000 directories).
  - — [agentskills.io guide](https://agentskills.io/client-implementation/adding-skills-support.md)
- **Strict validators exist.** claude.ai uploads, the Skills API and `package_skill.py` reject any key outside the six spec fields: "Unexpected key(s) in SKILL.md frontmatter: argument-hint...". Claude Code itself ignores unknown keys. — [Claude Code skills](https://code.claude.com/docs/en/skills)
- **Detection:** any `SKILL.md` that starts with `---` YAML front matter. It may sit under `skills/<name>/`, `.claude/skills/`, `.agents/skills/`, `.github/skills/`, `.grok/skills/`, `.gemini/skills/`, `.kiro/skills/` or `.opencode/skills/`, or alone at the repo root (a single-skill repo). Claude Code loads a plugin root that has `SKILL.md`, no `skills/` and no `skills` key as one skill. — [Claude plugin manifest reference](https://code.claude.com/docs/en/plugins-reference)

#### Claude Code plugins and marketplaces (Claude Code 2.1.340, 2026-12-08)

**Manifest**
- `.claude-plugin/plugin.json` is optional. Without it, components load from the standard layout and the name comes from the marketplace entry or the directory. Only `name` is required: kebab-case, with no spaces, `@`, `:` or path separators. — [Plugin manifest reference](https://code.claude.com/docs/en/plugins-reference)
- **Fields:** `$schema`, `name`, `displayName`, `version`, `description`, `author{name,email,url}`, `homepage`, `repository`, `license`, `keywords`, `metadata`, the directory-listing fields (`icon`, `documentationUrl`, `supportUrl`, `privacyPolicyUrl`, `termsOfServiceUrl`), `defaultEnabled`, `engines{"claude-code": "<semver range>"}` (v2.1.323+), `dependencies`, `network{hosts}` (v2.1.328+), `userConfig`, `types`, `channels`, `skills`, `commands`, `agents`, `hooks`, `mcpServers`, `lspServers`, `outputStyles`, `workflows`, `experimental{themes,monitors,evals}`.
  - Unknown top-level keys are stripped with a warning.
  - Versions v2.0.15–2.1.75 reject a manifest that contains `engines`.
  - — [Plugin manifest reference](https://code.claude.com/docs/en/plugins-reference)
- **Default layout:**
  - `skills/<name>/SKILL.md`, `commands/*.md` (legacy), `agents/*.md`
  - `hooks/hooks.json` (wrapped in a top-level `"hooks"` key), `.mcp.json`, `.lsp.json`
  - `output-styles/`, `workflows/`, `themes/`, `monitors/monitors.json`
  - `bin/` (added to the Bash tool's PATH)
  - A `CLAUDE.md` at the plugin root is not loaded.
  - — [Plugin manifest reference](https://code.claude.com/docs/en/plugins-reference)
- **Paths** must start with `./` and stay inside the plugin root; `..` is rejected. `commands`, `agents` and `outputStyles` replace their default folder, `skills` adds to it, and `hooks`, `mcpServers` and `lspServers` merge with theirs. — [Plugin manifest reference](https://code.claude.com/docs/en/plugins-reference)
- **Variables:**
  - `${CLAUDE_PLUGIN_ROOT}`: the installed version directory.
  - `${CLAUDE_PLUGIN_DATA}`: `~/.claude/plugins/data/<id>/`, kept across updates.
  - `${CLAUDE_PROJECT_DIR}`.
  - `${user_config.KEY}`, and `CLAUDE_PLUGIN_OPTION_<KEY>` in hook environments.
  - — [Plugin manifest reference](https://code.claude.com/docs/en/plugins-reference)
- **Validation:** `claude plugin validate <path> [--strict] [--json]`. — [Plugin manifest reference](https://code.claude.com/docs/en/plugins-reference)

**Marketplace file**
- **`.claude-plugin/marketplace.json`:** requires `name`, `owner{name}` and `plugins[]`; each entry needs `name` and `source`.
  - Entry options: `description`, `version` (plugin.json wins), `category`, `tags`, `strict` (default true), `dependencies`, `engines`, `defaultEnabled`, `displayName`, `metadata`.
  - Top-level options: `metadata.pluginRoot`, `renames`, `allowCrossMarketplaceDependenciesOn`, `forceRemoveDeletedPlugins`.
  - — [Create a marketplace](https://code.claude.com/docs/en/plugin-marketplaces); [Marketplace reference](https://code.claude.com/docs/en/plugins/marketplace-reference)
- **Plugin `source` types:**
  - relative `"./path"`
  - `github{repo,ref?,sha?}`
  - `url{url,ref?,sha?}`: a full git URL
  - `git-subdir{url,path,ref?,sha?}`: sparse checkout
  - `npm{package,version?,registry?}`: install scripts never run
  - `archive{url,sha256}`: a mismatch is refused
  - `command{command,timeout?,mode?}` (v2.1.229+): the user must accept the exact command
  - `sha` is a full 40-character commit and wins over `ref`.
  - — [Marketplace reference](https://code.claude.com/docs/en/plugins/marketplace-reference)

**Skills, subagents and commands**
- **SKILL.md keys Claude Code adds beyond the spec:** `when_to_use`, `argument-hint`, `arguments`, `disable-model-invocation`, `user-invocable`, `disallowed-tools`, `model`, `effort`, `context: fork`, `agent`, `background`, `hooks`, `paths`, `shell`. Substitutions include `$ARGUMENTS`, `$N`, `${CLAUDE_SKILL_DIR}` and `${CLAUDE_PLUGIN_ROOT}`, plus `` !`cmd` `` shell injection. — [Claude Code skills](https://code.claude.com/docs/en/skills)
- **Subagents (`.claude/agents/*.md`):** `name` and `description` are required. Optional: `tools`, `disallowedTools`, `model`, `permissionMode`, `maxTurns`, `skills`, `mcpServers`, `hooks`, `memory`, `background`, `effort`, `isolation`, `color`, `initialPrompt`. Plugin agents ignore `hooks`, `mcpServers`, `permissionMode` and `initialPrompt`. — [Subagents](https://code.claude.com/docs/en/sub-agents)
- **`.claude/commands/*.md`** are the older form of skills. A subfolder maps to `:`, so `frontend/component.md` runs as `/frontend:component`. — [Claude Code skills](https://code.claude.com/docs/en/skills)

**Detection:** `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, or the default component folders. — [Plugin manifest reference](https://code.claude.com/docs/en/plugins-reference)

#### Codex skills and plugins (Codex CLI 0.175.0, 2026-12-09)
- **Docs location:** `developers.openai.com/codex/*` now 308-redirects to `learn.chatgpt.com/docs/*`. — [Codex skills](https://learn.chatgpt.com/docs/build-skills)
- **SKILL.md fields Codex reads (code reading):** only `name` (at most 64 characters, not pattern-checked), `description` (must not be empty) and `metadata.short-description`. Other keys are ignored. — [parser.rs](https://github.com/openai/codex/blob/main/codex-rs/skills/src/parser.rs)
- **`agents/openai.yaml`**, an optional sidecar inside the skill:
  - `interface{display_name, short_description, icon_small, icon_large, brand_color, default_prompt}`
  - `policy.allow_implicit_invocation`, default true; false means only `$skill` mentions trigger it
  - `policy.products`
  - `dependencies.tools[]`, with `type` "mcp", `transport`, `url` and `command`
  - — [Codex skills](https://learn.chatgpt.com/docs/build-skills); [metadata.rs](https://github.com/openai/codex/blob/main/codex-rs/skills/src/metadata.rs)
- **Plugin manifest lookup (code reading):**
  1. A root `plugin.json`, but only if its Agent Plugins `$schema` is recognized. Only the 1.0.0 URI is.
  2. Otherwise the first of `.codex-plugin/plugin.json`, `.claude-plugin/plugin.json`, `.cursor-plugin/plugin.json`, parsed as "Legacy" manifests.
  - — [plugin_namespace.rs](https://github.com/openai/codex/blob/main/codex-rs/utils/plugins/src/plugin_namespace.rs); [manifest.rs](https://github.com/openai/codex/blob/main/codex-rs/core-plugins/src/manifest.rs)
- **Portable format:**
  - root `plugin.json`
  - `mcp.json` with `$schema` and a `type` on every server ("Don't just rename `.mcp.json` to `mcp.json`")
  - `skills/<name>/SKILL.md`, direct children only
  - OpenAI-specific keys under `extensions."com.openai"`: `apps` (`./.app.json`), `hooks`, `onboardingSkill`, `interface`
  - — [Build plugins](https://developers.openai.com/plugins/build/plugins)
- **Legacy manifests:**
  - Read: `name`, `version`, `description`, `keywords`, `skills`, `mcpServers`, `apps`, `hooks`, `interface`, `commands`.
  - Not read: `author`, `homepage`, `repository`, `license`, `agents`.
  - Defaults: `skills/` (recursive), `.mcp.json`, `.app.json`, `hooks/hooks.json`.
  - — [manifest.rs](https://github.com/openai/codex/blob/main/codex-rs/core-plugins/src/manifest.rs); [loader.rs](https://github.com/openai/codex/blob/main/codex-rs/core-plugins/src/loader.rs)
- **Marketplace files, first match wins:**
  1. `.agents/plugins/marketplace.json`
  2. `.agents/plugins/api_marketplace.json`
  3. `.claude-plugin/marketplace.json`
  4. `.cursor-plugin/marketplace.json`
  - Fields: `name`, `interface.displayName`, `plugins[]{name, source, policy{installation, authentication, products}, category}`.
  - `source` is `"./path"`, `local`, `url{url,path?,ref?,sha?}`, `git-subdir` or `npm`. There is **no `github` type**.
  - — [marketplace.rs](https://github.com/openai/codex/blob/main/codex-rs/core-plugins/src/marketplace.rs)
- **Detection:** `.codex-plugin/plugin.json`, `.agents/plugins/marketplace.json`, or `agents/openai.yaml` inside a skill folder. — [Build plugins](https://developers.openai.com/plugins/build/plugins)

#### Gemini CLI extensions (Gemini CLI 0.73.0, 2026-12-08)
- **`gemini-extension.json` at the repo root:**
  - Required: `name` (matching the directory) and `version`.
  - Optional: `mcpServers`, `contextFileName` (a string or array), `excludeTools`, `settings[]{name,description,envVar,sensitive}`, `themes[]`, `plan.directory`, `migratedTo`.
  - `description` is documented but missing from the `ExtensionConfig` interface.
  - — [Extension reference](https://geminicli.com/docs/extensions/reference/); [extension.ts](https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/config/extension.ts)
- **Layout:**
  - `commands/*.toml`: `commands/gcs/sync.toml` runs as `/gcs:sync`
  - `GEMINI.md`, or the file named in `contextFileName`
  - `skills/<name>/SKILL.md`, `agents/*.md` (preview)
  - `hooks/hooks.json`: needs a top-level `"hooks"`; hooks can't go in the manifest
  - `policies/*.toml`
  - Variables: `${extensionPath}`, `${workspacePath}`, `${/}`.
  - — [Extension reference](https://geminicli.com/docs/extensions/reference/)
- **TOML commands:**
  - Fields: `prompt` (required) and `description`.
  - `{{args}}` is shell-escaped inside `!{...}`. `!{cmd}` runs a shell command after confirmation. `@{path}` injects files.
  - Locations: `~/.gemini/commands/` and `.gemini/commands/`.
  - — [Custom commands](https://geminicli.com/docs/cli/custom-commands/)
- **One extension per repo.** Subdirectory and marketplace installs are not supported (issue #28428, closed not planned 2026-09-30). — [Issue #28428](https://github.com/google-gemini/gemini-cli/issues/28428)
- **Gallery:** geminicli.com/extensions indexes public GitHub repos that have the topic `gemini-cli-extension`, a root manifest and at least one tag. — [Releasing](https://geminicli.com/docs/extensions/releasing/)
- **Detection:** a root `gemini-extension.json`, `.gemini/commands/*.toml`, or `GEMINI.md`. — [Extension reference](https://geminicli.com/docs/extensions/reference/)

#### Agent Plugins 1.0.0 (and the 1.1.0 draft)
- **Spec and versions:**
  - Repo: https://github.com/agentplugins/agent-plugins-spec.
  - `spec/1.0.0.md` is "Status: Published" (commit dated 2026-07-24; tag v1.0.0).
  - `spec/1.1.0.md` is a "Working Draft": portable hooks merged 2026-11-13, last changed 2026-12-04.
  - Text is CC-BY-4.0; schemas are Apache-2.0.
  - — [Spec repo](https://github.com/agentplugins/agent-plugins-spec); [spec dir](https://github.com/agentplugins/agent-plugins-spec/tree/main/spec)
- **Launch and governance:**
  - Announced 2026-08-06, co-developed with Amazon, Cursor, Microsoft, OpenAI and Vercel.
  - It "is not an AAIF project and has not submitted a proposal to become one". Distribution, permissions and trust stay with each client.
  - MAINTAINERS.md also lists Google DeepMind.
  - — [AAIF blog](https://aaif.io/blog/from-skills-and-tools-to-portable-agent-plugins); [MAINTAINERS.md](https://github.com/agentplugins/agent-plugins-spec/blob/main/MAINTAINERS.md)
- **Manifest:** `plugin.json` at the plugin root, a closed schema.
  - `$schema`: required, `https://agent-plugins.org/schemas/1.0.0/plugin.schema.json`. Clients MUST NOT fetch it.
  - `name`: required, 1–64 characters from `a-z0-9.-`, alphanumeric at both ends, no `--` or `..`.
  - Optional: `version` (SemVer recommended), `description`, `author{name,email,url}`, `homepage`, `repository`, `license`, `keywords`, `extensions`.
  - Unknown top-level fields are reported and ignored. Any other violation rejects the plugin.
  - — [Spec 1.0.0](https://raw.githubusercontent.com/agentplugins/agent-plugins-spec/main/spec/1.0.0.md)
- **Components (1.0.0 has two):**
  - `skills/`: only immediate child folders that contain `SKILL.md`; no recursive search.
  - `mcp.json`: `$schema` `https://agent-plugins.org/schemas/1.0.0/mcp.schema.json` plus `mcpServers`.
    - Each entry needs `type`: `stdio{command,args,env,cwd}`, or `streamable-http` / `sse` `{url,headers}`.
    - `command` is a single token, either a bare name or a `./` path.
    - HTTPS is required except on loopback. No secrets in `headers` or `env`.
  - — [Spec 1.0.0](https://raw.githubusercontent.com/agentplugins/agent-plugins-spec/main/spec/1.0.0.md)
- **Variables:** only `${PLUGIN_ROOT}` and `${PLUGIN_DATA}`, in `args`, `env` values and `cwd`. The client sets the env vars `PLUGIN_ROOT` and `PLUGIN_DATA`, and `PLUGIN_DATA` persists across updates. — [Spec 1.0.0](https://raw.githubusercontent.com/agentplugins/agent-plugins-spec/main/spec/1.0.0.md)
- **Client extensions:** an `extensions` object keyed by reverse-domain namespace, plus top-level folders named exactly after the namespace (e.g. `com.example.client/hooks/hooks.json`). Clients ignore namespaces they don't implement. — [Client extensions](https://agent-plugins.org/plugin-authors/client-extensions)
- **1.1.0 draft hooks:**
  - `hooks.json` with `$schema` `.../1.1.0/hooks.schema.json`.
  - Events: `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `Stop`.
  - Handlers are `{command (single token), args, extensions}`, with no matcher. Tool-specific logic keys off `tool_profile.name` (`mcp`, `shell`, `file.read`, `file.modify`, `web.fetch`, `web.search`).
  - There is no trust or consent requirement.
  - 1.1.0 also adds `displayName`, `privacyPolicyUrl`, `termsOfServiceUrl` and `assets/icon.png`.
  - — [Spec 1.1.0](https://raw.githubusercontent.com/agentplugins/agent-plugins-spec/main/spec/1.1.0.md)
- **Not in the spec:**
  - commands, agents, rules, LSP and UI;
  - installation, registries and marketplaces, updates, trust, and signatures;
  - any reference installer or lockfile.
  - — [FUTURE_CONSIDERATIONS](https://github.com/agentplugins/agent-plugins-spec/blob/main/FUTURE_CONSIDERATIONS.md); [Loading and discovery](https://agent-plugins.org/client-implementers/loading-and-discovery)
- **Compatible-clients list** (site, changed 2026-12-08): VS Code, Cursor, GitHub Copilot, ChatGPT & Codex, Kiro, Hermes Agent, OpenClaw, Grok Bot (not Grok Build), NanoClaw, OpenHands, Perplexity Computer, Google Antigravity (added 2026-11-11), Devin, Command Code. **Claude Code and Gemini CLI are not listed.** — [compatible-clients.ts](https://github.com/agentplugins/agent-plugins-site/blob/main/lib/compatible-clients.ts)
- **Detection:** a root `plugin.json` whose `$schema` starts with `https://agent-plugins.org/schemas/`, and/or a root `mcp.json` that has `$schema`. — [Spec 1.0.0](https://raw.githubusercontent.com/agentplugins/agent-plugins-spec/main/spec/1.0.0.md)

#### /.well-known/agent-skills/index.json (draft RFC v0.2.0)
- **Spec:** "Agent Skills Discovery via Well-Known URIs", v0.2.0 Draft, published 2026-01-17, updated 2026-03-12, in `cloudflare/agent-skills-discovery-rfc`. — [RFC](https://github.com/cloudflare/agent-skills-discovery-rfc)
- **Index fields:**
  - Top level: `$schema` and `skills[]`, both required. The `$schema` is `https://schemas.agentskills.io/discovery/0.2.0/schema.json`, an opaque identifier that need not resolve.
  - Every entry needs: `name` (Agent Skills rules), `type` (`skill-md` or `archive`), `description` (at most 1024), `url` (resolved per RFC 3986, may point to any host) and `digest` (`sha256:` plus 64 lowercase hex characters of the artifact's raw bytes).
  - — [RFC](https://github.com/cloudflare/agent-skills-discovery-rfc)
- **Client rules:**
  - Clients MUST verify the digest, reject a mismatch, and never use unverified content.
  - Archives are `.tar.gz` or `.zip`; clients MUST support both. `SKILL.md` sits at the archive root.
  - Reject `..`, absolute paths and escaping links. Don't run `scripts/` by default.
  - With no `$schema`, treat the index as v0.1.0, which used `/.well-known/skills/`, a `files[]` array and no digests. With an unknown `$schema`, don't process it.
  - — [RFC](https://github.com/cloudflare/agent-skills-discovery-rfc)
- **Schema host:** `schemas.agentskills.io` did not resolve in DNS on 2026-12-09 (getaddrinfo ENOTFOUND). — [schema URL](https://schemas.agentskills.io/discovery/0.2.0/schema.json)
- **Consumers:**
  - `npx skills add https://<domain>` reads the index. `gh skill` and Claude's plugin marketplace don't use it. — [Evil Martians, 2026-08-12](https://evilmartians.com/chronicles/publishing-agent-skills-discovery-index)
  - The `skills` CLI has supported v0.2.0 since 2026-05-14 (#1145), enforces `^sha256:[a-f0-9]{64}$`, and since 2026-11-05 (#2670) stops on a mismatch with no fallback. — [wellknown.ts](https://github.com/vercel-labs/skills/blob/main/src/sources/wellknown.ts); [PR #2670](https://github.com/vercel-labs/skills/pull/2670)
- **Detection:** `GET https://<domain>/.well-known/agent-skills/index.json`, with legacy `/.well-known/skills/index.json` as a fallback. — [RFC](https://github.com/cloudflare/agent-skills-discovery-rfc)

#### AGENTS.md
- **Spec:** plain Markdown at https://agents.md, with no required fields and no version number.
  - Stewarded under the Agentic AI Foundation (a Linux Foundation directed fund, announced 2025-12-09); the footer reads "AGENTS.md, a Series of LF Projects, LLC".
  - Rule: "The closest AGENTS.md to the edited file wins".
  - — [agents.md](https://agents.md); [LF press release](https://www.linuxfoundation.org/press/linux-foundation-announces-the-formation-of-the-agentic-ai-foundation)
- **Codex:**
  - Global: `$CODEX_HOME/AGENTS.override.md`, else `$CODEX_HOME/AGENTS.md`.
  - Project: walks from the git root down to cwd, taking at most one file per directory (`AGENTS.override.md`, then `AGENTS.md`, then `project_doc_fallback_filenames`), concatenated root first.
  - `project_doc_max_bytes` defaults to 32 KiB, as a combined total.
  - — [Codex AGENTS.md](https://learn.chatgpt.com/docs/agent-configuration/agents-md)
- **Claude Code (v2.1.277+):** reads `AGENTS.md` and `.claude/AGENTS.md` upward from cwd, **only when there is no `CLAUDE.md`, `.claude/CLAUDE.md` or `CLAUDE.local.md`**. It never reads `AGENTS.override.md` or anything under `.agents/`. — [Claude memory](https://code.claude.com/docs/en/memory)
- **Gemini CLI:** reads AGENTS.md only through `{"context":{"fileName":["AGENTS.md","GEMINI.md"]}}`. — [GEMINI.md docs](https://geminicli.com/docs/cli/gemini-md/)
- **Antigravity CLI:** reads `AGENTS.md` and `GEMINI.md` in the workspace and its parents up to `.git`, plus the `~/.gemini/` and `~/.gemini/config/` versions, at most 24,000 bytes per file. It does not read CLAUDE.md. — [agy rules](https://antigravity.google/docs/rules/)
- **Copilot CLI:** merges `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.claude/CLAUDE.md` (since 1.0.115), `.github/copilot-instructions.md`, `.github/instructions/**/*.instructions.md` and `.claude/rules/**/*.md`. — [Copilot instructions](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-custom-instructions)
- **Grok Build:** reads `AGENTS.md`, `Agents.md`, `AGENT.md`, `CLAUDE.md`, `Claude.md`, `CLAUDE.local.md` and `.grok/rules/*.md` in every directory from the repo root down to cwd. Deeper files win. — [Grok project rules](https://docs.grok.com/build/features/project-rules)
- **Detection:** `AGENTS.md` at any depth, case variants, `AGENTS.override.md`, and `CLAUDE.md` symlinked to `AGENTS.md`. — [Grok project rules](https://docs.grok.com/build/features/project-rules)

#### Cursor rules and commands (Cursor is now "Grok Build")
- **Rename:** SpaceX renamed Cursor to Grok Build on 2026-11-30, after its acquisition of Anysphere (agreed 2026-06-16; reported closed 2026-08-14; secondary). `cursor.com/docs/*` now redirects to `docs.grok.com/build/*`. — [The New Stack (secondary)](https://thenewstack.io/spacex-cursor-grok-build/); [whats-new](https://docs.grok.com/build/whats-new.md)
  - The desktop app is now the "Agents Window" and keeps the `.cursor/` paths.
  - The CLI "combines the best of the two CLIs, the Grok CLI and the Cursor CLI", running Cursor's agent harness inside the Grok TUI.
- **Rules:**
  - `.cursor/rules/**/*.mdc`, with front matter `description`, `globs` and `alwaysApply`. `alwaysApply: true` means Always; `globs` means Specific Files; `description` alone means Intelligently; none means Manual.
  - The Agents Window ignores plain `.md` files in `.cursor/rules`. `.cursorrules` is legacy. User rules live in `~/.cursor/rules`.
  - — [Agents Window rules](https://docs.grok.com/build/agents-window/rules)
- **Commands:** `.cursor/commands` now redirects to a "migrate commands to skills" page. `/migrate-to-skills` (2.4+) writes `.cursor/skills/` with `disable-model-invocation: true`. Plugins still accept `commands/`. — [Skills help](https://docs.grok.com/build/agents-window/help/customization/skills.md)
- **Skills:**
  - `.agents/skills/`, `.cursor/skills/` and their `~/` versions.
  - Compatibility paths: `.claude/skills/` and `.codex/skills/`.
  - Front matter: `name` (must match the folder), `description`, `paths`, `disable-model-invocation`.
  - — [Agents Window skills](https://docs.grok.com/build/agents-window/skills)
- **Hooks:** `.cursor/hooks.json` with `{"version":1,"hooks":{"<event>":[{command,type,timeout,matcher,failClosed}]}}` and camelCase events. — [Agents Window hooks](https://docs.grok.com/build/agents-window/hooks.md)
- **Plugins:**
  - Manifest `.cursor-plugin/plugin.json` with `rules`, `agents`, `skills`, `commands`, `hooks`, `mcpServers`; root MCP file is `mcp.json`.
  - Marketplace: `.cursor-plugin/marketplace.json`.
  - A root Agent Plugin loads only skills and MCP, and **does not expand `${PLUGIN_ROOT}`**.
  - — [Plugins reference](https://docs.grok.com/build/agents-window/reference/plugins.md)
- **MCP:** `.cursor/mcp.json` and `~/.cursor/mcp.json` (`mcpServers`, with `${env:NAME}` interpolation). — [Agents Window MCP](https://docs.grok.com/build/agents-window/mcp.md)
- **Detection:** `.cursor/rules/*.mdc`, `.cursorrules`, `.cursor/commands/`, `.cursor-plugin/`, `.cursor/hooks.json`, `.cursor/mcp.json`. — [Agents Window rules](https://docs.grok.com/build/agents-window/rules)

#### OpenCode (v2.5.0, 2026-12-09; repo now anomalyco/opencode; V2 renamed most config keys)
- **Config:** `opencode.json` or `.jsonc` in `~/.config/opencode/`, the project root or `.opencode/`. Substitution uses `{env:VAR}` and `{file:path}`. V1 config is normalized in memory, but "V1 plugin implementations do not run in V2". — [Config](https://opencode.ai/docs/config/); [Migrate v1](https://opencode.ai/docs/migrate-v1/)
- **Skills**, lowest to highest precedence: built-in, `.claude/skills`, `.agents/skills`, `~/.config/opencode/skills`, `.opencode/skills`, then config entries. Global compatibility paths are `~/.claude/skills` and `~/.agents/skills`. `OPENCODE_DISABLE_CLAUDE_CODE=1` skips the `.claude` paths. — [Skills](https://opencode.ai/docs/skills/); [Rules](https://opencode.ai/docs/rules/)
- **Agents:** `.opencode/agents/<name>.md`, with V2 fields `name`, `description`, `mode`, `model`, `system`, `permissions`, `steps`. — [Agents](https://opencode.ai/docs/agents/)
- **Commands:** `.opencode/commands/*.md`, with `$ARGUMENTS`, `$1` and `` !`shell` ``. — [Commands](https://opencode.ai/docs/commands/)
- **Plugins:** `.opencode/plugins/*.ts|js`, or a config `plugins` array (`"pkg@1.2.0"`, `github:acme/plugin#main`). Manage with `opencode plugin add|list|check|update|remove`. — [Plugins](https://opencode.ai/docs/plugins/)
- **MCP:** `"mcp":{"servers":{...}}`, with `type: "local"` (command as an array, `environment`) or `type: "remote"`. — [MCP servers](https://opencode.ai/docs/mcp-servers/)
- **Headless:** `opencode run "<msg>" --format json --auto`. — [CLI](https://opencode.ai/docs/cli/commands/)
- **Detection:** `opencode.json(c)`, `.opencode/`. — [Config](https://opencode.ai/docs/config/)

#### Kiro steering and powers (Kiro CLI 3.10.0, 2026-12-08)
- **Steering:** `.kiro/steering/*.md` and `~/.kiro/steering/`. Front matter: `inclusion: always|fileMatch|manual|auto` (default `always`), `fileMatchPattern` (a string or array), and `name` plus `description` for `auto`. AGENTS.md is always included. — [Steering](https://kiro.dev/docs/steering.md)
- **Powers now use the Agent Plugins format:**
  - Root `plugin.json`; Kiro lists `$schema`, `name`, `version`, `description`, `author` and `keywords` as required.
  - Plus `skills/`, `mcp.json`, `hooks.json` (CLI 3.9.0+, "Agent Plugins 1.1"), `dev.kiro/INSTRUCTIONS.md` and `dev.kiro/steering/`.
  - Legacy `POWER.md` "continue[s] to work".
  - Install: `kiro-cli powers install <name|path>`, or a repo URL (branch `main` by default).
  - — [Create powers](https://kiro.dev/docs/powers/create.md); [Install powers](https://kiro.dev/docs/powers/installation.md)
- **Other paths:**
  - Skills: `.kiro/skills/`, `~/.kiro/skills/`, and `.agents/skills/` since 3.7.1.
  - Hooks: `.kiro/hooks/*.json` (`{"version":"v1","hooks":[...]}`).
  - MCP: `.kiro/settings/mcp.json`, with no `type` field.
  - — [Skills](https://kiro.dev/docs/skills.md); [MCP](https://kiro.dev/docs/mcp/configuration.md)
- **Detection:** `.kiro/steering/`, `POWER.md`, a root `plugin.json` with a `dev.kiro/` folder. — [Create powers](https://kiro.dev/docs/powers/create.md)

#### Goose recipes (goose v1.62.0, 2026-12-04; moved to aaif-goose/goose on 2026-04-07)
- **Recipe file:** `.yaml` or `.json`; the CLI does not support `.yml`.
  - Required: `title`, `description`, and `instructions` and/or `prompt` (`prompt` is required headless).
  - Optional: `version` (default "1.0.0"), `extensions[]` (`type` stdio|builtin|platform|streamable_http, `cmd`, `args`, `env_keys`, `timeout`), `parameters[]` (`key`, `input_type`, `requirement`, `default`, `options`), `settings{goose_provider,goose_model,temperature,max_turns}`, `sub_recipes`, `response{json_schema}`, `retry`, `activities`.
  - Jinja templating.
  - — [Recipe reference](https://goose-docs.ai/docs/guides/recipes/recipe-reference)
- **Locations:** `~/.config/goose/recipes/`, `./.goose/recipes/`, `GOOSE_RECIPE_PATH`, `GOOSE_RECIPE_GITHUB_REPO`. Run with `goose run --recipe <file|name> --params k=v`. — [Storing recipes](https://goose-docs.ai/docs/guides/recipes/storing-recipes.md); [CLI](https://goose-docs.ai/docs/guides/goose-cli-commands.md)
- **Skills and plugins:**
  - Skills: `.agents/skills/` and `~/.agents/skills/`, plus `.goose/skills/` and `.claude/skills/` for compatibility.
  - Plugins: `~/.agents/plugins/<n>/`, with a manifest at `plugin.json`, `.plugin/plugin.json`, `.goose-plugin/plugin.json` **or `gemini-extension.json`**. Install with `goose plugin install [--auto-update] <git-url>`.
  - — [Skills](https://goose-docs.ai/docs/guides/context-engineering/using-skills.md); [Plugins](https://goose-docs.ai/docs/guides/context-engineering/plugins.md)
- **Detection:** YAML or JSON with top-level `title`, `description` and `instructions`/`prompt`, often in `.goose/recipes/`. — [Recipe reference](https://goose-docs.ai/docs/guides/recipes/recipe-reference)

#### Repos with their own setup or install scripts
- **gstack** (garrytan/gstack), per its README:
  - Install: `git clone --single-branch --depth 1 https://github.com/garrytan/gstack.git ~/.claude/skills/gstack && cd ~/.claude/skills/gstack && ./setup`.
  - `./setup` links the core skills into `~/.claude/skills/` and compiles local tools; it needs Bun.
  - It **adds hooks to `~/.claude/settings.json` without prompting**: a `PreToolUse` destructive-command guard and two `Stop` hooks. `--team` also adds a `SessionStart` auto-update hook.
  - Plugin route: `/plugin marketplace add garrytan/gstack`, then `/plugin install gstack@gstack`.
  - — [gstack README](https://github.com/garrytan/gstack)
- **gstack `--host`** writes per-host copies:
  - codex: `${CODEX_HOME:-~/.codex}/skills/gstack-*`
  - opencode: `~/.config/opencode/skills/`
  - cursor: `~/.cursor/skills/`
  - kiro: `~/.kiro/skills/`
  - copilot: `~/.copilot/skills/`
  - agy: `~/.gemini/antigravity-cli/skills/`
  - gemini: `~/.gemini/skills/`
  - Grok Build has no arm and reads `~/.claude/skills`.
  - Hooks are enforced only on Claude and on Codex 0.170+ (`~/.codex/hooks.json`).
  - — [gstack hosts.md](https://github.com/garrytan/gstack/blob/main/docs/hosts.md)
- **obra/superpowers** has no script. It ships one manifest per agent (`.claude-plugin/`, `.cursor-plugin/`, `.codex-plugin/`, `.opencode/`, `.agents/plugins/`, `gemini-extension.json`) and per-CLI install lines:
  - Claude Code: `/plugin install superpowers@claude-plugins-official`
  - Gemini CLI: `gemini extensions install https://github.com/obra/superpowers`
  - Copilot CLI: `copilot plugin install superpowers@superpowers-marketplace`
  - Grok Build: `grok plugin install superpowers@xai-official --trust`
  - — [superpowers README](https://github.com/obra/superpowers)
- **anthropics/skills:** `/plugin marketplace add anthropics/skills`, then `/plugin install document-skills@anthropic-agent-skills`. — [anthropics/skills](https://github.com/anthropics/skills)

#### MCP server declarations
- **Claude Code `.mcp.json`:** `{"mcpServers":{"<n>":{...}}}`.
  - stdio: `command`, `args`, `env` (`type` may be omitted).
  - Remote: `type: "http"` (alias `streamable-http`), `"sse"` or `"ws"`, with `url`, `headers`, `headersHelper`. A `url` with no `type` is an error.
  - `${VAR}` and `${VAR:-default}` expand in `command`, `args`, `env`, `url` and `headers`. Server names use letters, digits, `-` and `_`.
  - — [Claude MCP](https://code.claude.com/docs/en/mcp)
- **Codex:** `[mcp_servers.<n>]` in `config.toml`.
  - stdio: `command`, `args`, `env`, `env_vars`, `cwd`.
  - HTTP: `url`, `bearer_token_env_var`, `http_headers`, `env_http_headers`.
  - No `${}` interpolation. **`.mcp.json` is not read for sessions.**
  - — [Codex MCP](https://learn.chatgpt.com/docs/extend/mcp?surface=cli); [capability_discovery.rs](https://github.com/openai/codex/blob/main/codex-rs/exec-server/src/capability_discovery.rs)
- **Gemini CLI:** `mcpServers` in `settings.json`, with no `type`: `command` means stdio, `url` means SSE, `httpUrl` means streamable HTTP. Also `timeout` (ms), `trust`, `includeTools`/`excludeTools`; `$VAR` and `${VAR}`. — [Gemini MCP](https://geminicli.com/docs/tools/mcp-server/)
- **Antigravity CLI:** `mcp_config.json` with `command`/`args`/`env`/`cwd`, or `serverUrl`/`url` with `headers`. Remote must be Streamable HTTP; `httpUrl` and `sseUrl` are unsupported. — [agy MCP](https://antigravity.google/docs/mcp/)
- **Copilot CLI:** `~/.copilot/mcp-config.json`, `.mcp.json` and `.github/mcp.json`. `type` is `local|stdio|http|sse`, plus `tools: ["*"]` and `${VAR}`. It hasn't read `.vscode/mcp.json` since 1.0.22. — [Copilot MCP](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers)
- **Grok Build:** `[mcp_servers.<n>]` in `~/.grok/config.toml` or `.grok/config.toml`, with `${VAR}`/`${VAR:-default}`. It also merges `~/.claude.json`, `.mcp.json`, `.cursor/mcp.json` and `~/.cursor/mcp.json` at lower priority. — [Grok MCP](https://docs.grok.com/build/features/mcp-servers)
- **Others:**
  - VS Code `.vscode/mcp.json` (`{"servers":{},"inputs":[]}`, `${input:id}`, `${env:VAR}`) is deprecated, with removal in February 2027.
  - OpenCode uses `{env:VAR}`; goose uses `envs`/`env_keys`.
  - MCP registry `server.json` schema version 2025-12-11 (`packages[].registryType` npm|pypi|oci|nuget|cargo|mcpb, `transport.type` stdio|streamable-http|sse).
  - MCPB bundles: zip plus `manifest.json`, `manifest_version` 0.3.
  - — [VS Code MCP](https://code.visualstudio.com/docs/copilot/reference/mcp-configuration); [Registry CHANGELOG](https://github.com/modelcontextprotocol/registry/blob/main/docs/reference/server-json/CHANGELOG.md); [MCPB MANIFEST.md](https://github.com/modelcontextprotocol/mcpb/blob/main/MANIFEST.md)

### Inferences
**Detection rules for an importer:** check in this order and record every match, because many repos ship several formats (superpowers ships six manifests).

| Order | Match | Format |
|---|---|---|
| 1 | Root `plugin.json` with `$schema` under `https://agent-plugins.org/schemas/` | Agent Plugins |
| 2 | `.claude-plugin/marketplace.json` or `.claude-plugin/plugin.json` | Claude plugin or marketplace |
| 3 | Same under `.codex-plugin/`, `.cursor-plugin/`, `.grok-plugin/`, `.agents/plugins/marketplace.json`, `.github/plugin/`, `.plugin/`, `.antigravity-plugin/` | Vendor plugin variants |
| 4 | Root `gemini-extension.json` | Gemini extension, also loadable by goose |
| 5 | `POWER.md`, or a `dev.kiro/` folder | Kiro power |
| 6 | Any `*/SKILL.md` with front matter, including a root `SKILL.md` | Bare skills |
| 7 | `AGENTS.md` / `CLAUDE.md` / `GEMINI.md`, `.cursor/rules/*.mdc`, `.kiro/steering/*.md`, `.github/copilot-instructions.md` | Rules and instructions |
| 8 | `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`, `.codex/config.toml` | MCP declarations |
| 9 | YAML with `title` + `instructions`/`prompt` | goose recipe |
| 10 | Executable `setup` / `install.sh` / Makefile `install` target / README `git clone … && ./setup` | Setup script |

- Treat a setup script as untrusted code that may edit global settings and hooks, as gstack's does.

**Skill-name hygiene:**
- Apply the spec's strict name rules.
- Strip CLI-specific front matter for strict consumers such as claude.ai and the Skills API.
- Keep `description` within 1024 characters, because Claude caps `description` + `when_to_use` at 1,536 characters in its listing.

### Gaps
- **No version numbers:** the Agent Skills spec and AGENTS.md publish none, so "spec version" can only be given as "living spec, read 2026-12-09".
- **Discovery schema:** the 0.2.0 JSON schema could not be fetched (DNS failure), so field details rest on the RFC README.
- **Cursor commands:** whether the Grok Build Agents Window still loads `.cursor/commands/*.md` is undocumented.
- **Kiro powers:** the legacy `POWER.md` front matter is known only from community guides.
- **Kiro vs the spec:** Kiro powers use `${VAR}` in `mcp.json`, which spec 1.0.0 forbids, and require more manifest fields than the spec does.

## 2. The six CLIs: paths, install commands, pinning, hook trust, headless use and custom endpoints

### Takeaway
- **The `grok` and `agy` CLIs exist as named.**
  - `grok` is **Grok Build**, from SpaceXSI (formerly xAI / SpaceXAI). Its 2.x line now also absorbs the Cursor CLI.
  - `agy` is Google's **Antigravity CLI**, launched 2026-05-19, which replaced Gemini CLI for individuals on 2026-06-18.
- **Skills:** all six read SKILL.md. `~/.agents/skills` is the nearest thing to a shared user path, but Claude Code does not read it.
- **Headless:** every CLI has a headless mode, but trust gates differ sharply:
  - Codex trusts hooks per hash.
  - Claude gates on workspace trust; `-p` loads hooks and `.mcp.json` without asking.
  - Gemini exits on an untrusted folder unless told to trust it.
  - Copilot and Grok skip repo content unless given a trust flag.
- **Custom endpoints:**
  - Only Grok Build and Copilot CLI accept both Anthropic Messages and OpenAI Chat Completions natively.
  - Claude Code takes only Anthropic Messages.
  - Codex takes only the OpenAI Responses API.
  - Gemini CLI and agy take only the Gemini protocol. agy's enterprise gateway also speaks Chat Completions.

### Cited Findings

#### Names, owners, versions
- **Claude Code** (`claude`, Anthropic): 2.1.340, released 2026-12-08. Install natively (`~/.local/bin/claude`) or with npm `@anthropic-ai/claude-code`. — [Changelog](https://code.claude.com/docs/en/changelog); [Setup](https://code.claude.com/docs/en/setup)
- **Codex CLI** (`codex`, OpenAI): rust-v0.175.0, 2026-12-09. — [Releases](https://github.com/openai/codex/releases/tag/rust-v0.175.0)
- **Grok Build** (`grok`):
  - Repo `xai-org/grok-build` (Rust, Apache-2.0), described as "SpaceXAI's coding agent harness and TUI". Docs: https://docs.grok.com/build/overview (formerly docs.x.ai/build).
  - First beta 2026-05-25; open-sourced 2026-07-15.
  - **2.x "unified" line** from 2.0.5 (2026-11-30). The latest changelog entry is 2.0.13 (2026-12-05); the installer pointer reads 2.0.15.
  - **Legacy 1.x line:** 1.0.106 on npm `@xai-official/grok` and winget `xAI.GrokBuild`.
  - Official pages now name the owner "SpaceX Super Intelligence LLC" (SpaceXSI). Secondary: SpaceX merged with xAI in February 2026, xAI became SpaceXAI in July 2026, then SpaceXSI.
  - — [Repo](https://github.com/xai-org/grok-build); [Org API](https://api.github.com/orgs/xai-org); [Launch post](https://grok.com/news/grok-build-cli); [Changelog](https://grok.com/product/build/changelog); [whats-new](https://docs.grok.com/build/whats-new); [Calcalist (secondary)](https://www.calcalistech.com/ctechnews/article/plza12hnm)
- **Antigravity CLI** (`agy`, Google):
  - Launched 2026-05-19 ("Introducing Google Antigravity CLI"). The latest release is 1.5.27 (2026-12-09).
  - Repo `google-antigravity/antigravity-cli`; docs at https://antigravity.google/docs.
  - — [Launch blog](https://antigravity.google/blog/introducing-google-antigravity-cli/); [Releases](https://github.com/google-antigravity/antigravity-cli/releases)
- **Gemini CLI** (`gemini`, Google): v0.73.0 (2026-12-08).
  - On 2026-06-18 it stopped serving Google AI Pro, Ultra and free individual users. It "will remain accessible via paid Gemini and Gemini Enterprise Agent Platform API keys" and for Code Assist Standard/Enterprise.
  - Those Code Assist plans take no new subscriptions from 2026-10-09; renewals run until 2027-01-31 (annual) and 2027-12-31 (monthly).
  - — [npm dist-tags](https://registry.npmjs.org/-/package/@google/gemini-cli/dist-tags); [Google Developers Blog](https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/); [Code Assist sunset](https://docs.cloud.google.com/gemini/docs/codeassist/sunset)
- **Copilot CLI** (`copilot`, GitHub): 1.0.123 (2026-12-08). Install with `npm install -g @github/copilot`, `curl -fsSL https://gh.io/copilot-install | bash`, brew or winget. — [Changelog](https://github.com/github/copilot-cli/blob/main/changelog.md); [Repo](https://github.com/github/copilot-cli)
- **Name collision:** unrelated community projects also install a `grok` command: superagent-ai/grok-cli (npm `grok-dev`) and `@vibe-kit/grok-cli`, using `~/.grok/user-settings.json` and `GROK_API_KEY`. Never install both in one image. — [superagent-ai/grok-cli](https://github.com/superagent-ai/grok-cli)

#### Claude Code

**Where it reads things**
- **Skills:**
  - Managed: `/etc/claude-code/.claude/skills/` on Linux.
  - Personal: `~/.claude/skills/` (moves with `CLAUDE_CONFIG_DIR`).
  - Project: `.claude/skills/` in cwd and every parent up to the repo root. Nested `.claude/skills/` load lazily.
  - Plugin `skills/`.
  - **`.agents/skills` is not read.** Symlinked skill folders work.
  - — [Skills](https://code.claude.com/docs/en/skills); [Memory](https://code.claude.com/docs/en/memory)
- **Commands and agents:** `.claude/commands/`, `~/.claude/commands/`; `.claude/agents/`, `~/.claude/agents/`. — [Skills](https://code.claude.com/docs/en/skills); [Subagents](https://code.claude.com/docs/en/sub-agents)
- **Rules:** `CLAUDE.md` (managed `/etc/claude-code/CLAUDE.md`, `~/.claude/CLAUDE.md`, `./CLAUDE.md`, `./.claude/CLAUDE.md`, `CLAUDE.local.md`) and `.claude/rules/**/*.md`. AGENTS.md only as described in section 1. — [Memory](https://code.claude.com/docs/en/memory)
- **MCP:** `.mcp.json` (project), `~/.claude.json` (user and local scopes), `/etc/claude-code/managed-mcp.json` (managed). `claude mcp add [--transport http|sse|stdio] [--scope local|project|user]`, `claude mcp add-json <name> '<json>'`. — [MCP](https://code.claude.com/docs/en/mcp)

**Install commands**
- `claude plugin marketplace add <owner/repo[#ref|@ref] | git URL | https URL to marketplace.json | ./path>`
- `claude plugin install <plugin>@<marketplace> [-s user|project|local] [-y] [--json] [--accept-command <sha256>]`
- Also `uninstall`, `enable`, `disable`, `update`, `list --json`, `validate`, `prune`.
- Session-only: `--plugin-dir <dir|.zip>`, `--plugin-url`, `CLAUDE_CODE_PLUGIN_DIRS`.
- Settings keys: `enabledPlugins` and `extraKnownMarketplaces`.
- The official marketplace registers itself only in interactive sessions; scripts should run `claude plugin marketplace add anthropics/claude-plugins-official`.
- — [CLI reference](https://code.claude.com/docs/en/plugins/cli-reference); [Install](https://code.claude.com/docs/en/plugins/install)

**Pinning:** entry `ref`/`sha`, a `version` string, `#ref` on `marketplace add`, or a marketplace `ref` set to a commit SHA (v2.1.324+). Cache: `~/.claude/plugins/cache/<marketplace>/<plugin>/<version>/`. See section 5. — [Loading](https://code.claude.com/docs/en/plugins/loading)

**Trust**
- **Workspace trust only, with no per-hook hash.**
  - The trust dialog appears only in interactive sessions. Pre-trust with `projects["<path>"].hasTrustDialogAccepted = true` in `~/.claude.json`.
  - In `-p`, hooks from settings files (including the repo's `.claude/settings.json`), project `env`, a skill's `hooks` and `allowed-tools`, and `.mcp.json` servers all load **without asking**.
  - In a never-trusted folder, `-p` ignores: project `permissions.allow`, subagent front-matter hooks and inline MCP, skills-dir plugins, the repo's `extraKnownMarketplaces`, and repo-committed `enableAllProjectMcpServers`.
  - Plugin hooks get no separate approval.
  - — [Permissions](https://code.claude.com/docs/en/permissions); [Hooks](https://code.claude.com/docs/en/hooks); [MCP](https://code.claude.com/docs/en/mcp)
- **Hardening a run over an untrusted repo:** `--setting-sources user`, `--bare`, `--settings '{"disableAllHooks": true}'`, `--strict-mcp-config --mcp-config <file>`. Managed `allowManagedHooksOnly` and `strictKnownMarketplaces` add more control. — [Hooks](https://code.claude.com/docs/en/hooks); [Settings reference](https://code.claude.com/docs/en/settings-reference)

**Headless**
- **Flags:**
  - `claude -p`, `--output-format text|json|stream-json`, `--input-format`, `--json-schema`
  - `--permission-mode default|acceptEdits|plan|auto|dontAsk|bypassPermissions`, `--allowedTools`, `--dangerously-skip-permissions`
  - `--max-turns`, `--max-budget-usd`, `--settings`, `--add-dir`, `--plugin-dir`, `--bare`
  - — [CLI reference](https://code.claude.com/docs/en/cli-reference); [Headless](https://code.claude.com/docs/en/headless)
- **Default mode:** since v2.1.302, `-p` starts in Manual mode; calls that need approval are denied unless an allow rule approves them. — [Permission modes](https://code.claude.com/docs/en/permission-modes)
- **Root:** `--dangerously-skip-permissions` refuses to run as root "unless inside a recognized sandbox", so run as a non-root user. `IS_SANDBOX=1` is undocumented and appears only in issues (secondary). — [Permission modes](https://code.claude.com/docs/en/permission-modes); [Issue #58197 (secondary)](https://github.com/anthropics/claude-code/issues/58197)
- **Container env vars:**
  - `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `DISABLE_AUTOUPDATER=1`
  - `CLAUDE_CODE_SYNC_PLUGIN_INSTALL=1`: `-p` waits for plugin installs before the first turn
  - `CLAUDE_CODE_PLUGIN_SEED_DIR`: read-only offline plugin seed
  - The stream-json `system/init` event lists `plugins`, `plugin_errors` and `mcp_servers`.
  - — [Env vars](https://code.claude.com/docs/en/env-vars); [Org plugins](https://code.claude.com/docs/en/plugins/org)

**Custom endpoint**
- **Anthropic Messages only:**
  - `ANTHROPIC_BASE_URL`; the gateway serves `/v1/messages` and forwards `anthropic-beta` / `anthropic-version`.
  - Credentials: `ANTHROPIC_AUTH_TOKEN` (sent as Bearer), `ANTHROPIC_API_KEY` (`X-Api-Key`) or `apiKeyHelper`.
  - Models: `ANTHROPIC_MODEL`, `ANTHROPIC_DEFAULT_OPUS_MODEL`, `_SONNET_MODEL`, `_HAIKU_MODEL`, `_FABLE_MODEL`, `CLAUDE_CODE_SUBAGENT_MODEL`.
  - Headers: `ANTHROPIC_CUSTOM_HEADERS`.
  - Bedrock and Vertex formats use `ANTHROPIC_BEDROCK_BASE_URL` and `ANTHROPIC_VERTEX_BASE_URL`.
  - **OpenAI Chat Completions is not a supported format**; it needs a translating proxy (the docs name LiteLLM and Kong as Anthropic-compatible gateways).
  - Unrecognized model IDs are assumed to have a 1M context since v2.1.323; set `CLAUDE_CODE_MAX_CONTEXT_TOKENS` or `CLAUDE_CODE_AUTO_COMPACT_WINDOW` for smaller models.
  - — [LLM gateway protocol](https://code.claude.com/docs/en/llm-gateway-protocol); [LLM gateway](https://code.claude.com/docs/en/llm-gateway); [Model config](https://code.claude.com/docs/en/model-config)

#### Codex CLI

**Where it reads things**
- **Skills:**
  - Repo: `.agents/skills` in every folder from cwd up to the repo root.
  - User: `~/.agents/skills`, plus deprecated `$CODEX_HOME/skills`.
  - Admin: `/etc/codex/skills`.
  - A trusted project's `.codex/skills`.
  - **`.claude/skills` is not read.**
  - — [Codex skills](https://learn.chatgpt.com/docs/build-skills); [host_roots.rs](https://github.com/openai/codex/blob/main/codex-rs/ext/skills/src/host_roots.rs)
- **Rules:** AGENTS.md (section 1). CLAUDE.md is read only via `project_doc_fallback_filenames = ["CLAUDE.md"]`. — [config_toml.rs](https://github.com/openai/codex/blob/main/codex-rs/config/src/config_toml.rs)
- **Custom prompts:** `~/.codex/prompts` were removed in 0.117.0 (2026-03-26); use skills. — [Issue #15941](https://github.com/openai/codex/issues/15941)
- **MCP:** `~/.codex/config.toml` or a trusted project's `.codex/config.toml`. `codex mcp add <n> -- <cmd>` or `codex mcp add <n> --url <u> [--bearer-token-env-var V]`. — [Codex MCP](https://learn.chatgpt.com/docs/extend/mcp?surface=cli)

**Install commands**
- `codex plugin marketplace add <owner/repo[@ref] | git URL | ./local> [--ref] [--sparse PATH] [--json]`, plus `marketplace list|upgrade|remove`.
- `codex plugin add <plugin[@marketplace]> [--json]`, plus `codex plugin list|remove`. TUI: `/plugins`.
- Config: `[plugins."p@m"] enabled = true` and `[marketplaces.<n>] source/ref`.
- `$skill-installer` (a built-in skill run by the model) installs from GitHub into `$CODEX_HOME/skills/<name>`. There is no `codex skills` subcommand.
- — [Developer commands](https://learn.chatgpt.com/docs/developer-commands?surface=cli); [Build plugins](https://developers.openai.com/plugins/build/plugins); [skill-installer](https://github.com/openai/codex/blob/main/codex-rs/skills/src/assets/samples/skill-installer/SKILL.md)

**Hooks and their hash-tied trust**
- **Where hooks live:** `/etc/codex/hooks.json`, `~/.codex/hooks.json`, a trusted repo's `.codex/hooks.json`, inline `[hooks]` in each layer's `config.toml`, and plugins.
- **Events (14):** SessionStart, SessionEnd, SubagentStart, SubagentStop, PreToolUse, PermissionRequest, PostToolUse, PreModelRequest, PostModelRequest, PreCompact, PostCompact, UserPromptSubmit, Stop, Interrupt.
- **Handlers:** `command` and `mcp_tool`; `prompt` and `agent` are parsed but skipped.
- — [Codex hooks](https://learn.chatgpt.com/docs/hooks)
- **How trust works:**
  - Every non-managed hook must be reviewed; Codex records trust against the hook's hash. New or changed hooks are skipped (status `Untrusted` or `Modified`) until re-trusted via `/hooks`.
  - Trust lives in `$CODEX_HOME/config.toml` as `[hooks.state."<key>"] trusted_hash = "sha256:..."`, plus `trusted_content_hash` for plugin hooks.
  - Key: `<abs path of defining file>:<event_label>:<group_index>:<handler_index>`. For plugins: `<plugin>@<marketplace>:<relpath>:...`.
  - Hash: SHA-256 of compact, key-sorted JSON `{event_name, matcher, hooks:[handler]}`, taken before `${VAR}` substitution, with `timeout` normalized.
  - Plugin hooks also pin a hash of the whole plugin folder.
  - Trust is invalidated by editing the hook, moving it, or changing the file path or `CODEX_HOME`. It is **not** invalidated by editing a script the hook calls (except for plugin hooks).
  - Project, managed and plugin layers cannot write hook state, so a repo can't pre-trust its own hooks.
  - — [Codex hooks](https://learn.chatgpt.com/docs/hooks); [discovery.rs](https://github.com/openai/codex/blob/main/codex-rs/hooks/src/engine/discovery.rs); [config_rules.rs](https://github.com/openai/codex/blob/main/codex-rs/hooks/src/config_rules.rs)
- **Pre-trusting non-interactively:**
  - `--dangerously-bypass-hook-trust` for one run (works with `codex exec`).
  - Put hooks in `/etc/codex/hooks.json` or `requirements.toml`; these are "trusted by policy".
  - Or write the `trusted_hash` entries yourself. The exact hashed `event_name` was confirmed only by a third-party crate checked against v0.133.0.
  - — [Developer commands](https://learn.chatgpt.com/docs/developer-commands?surface=cli); [sidekick crate (secondary)](https://docs.rs/crate/sidekick/0.7.0/source/src/codex_trust.rs)
- **Project trust:**
  - Set `[projects."/abs/path"] trust_level = "trusted"` in the user or system config; a repo can't trust itself.
  - An untrusted project loses its `.codex/config.toml` (and that file's MCP, plugins and skills config), `.codex/hooks.json`, `.codex/rules` and `.codex/skills`.
  - Since 0.169.0 (2026-11-13), `codex exec` keeps project config and MCP disabled in untrusted folders. `codex exec --trust` saves trust.
  - — [Config reference](https://learn.chatgpt.com/docs/config-file/config-reference); [loader/mod.rs](https://github.com/openai/codex/blob/main/codex-rs/config/src/loader/mod.rs); [0.169.0](https://github.com/openai/codex/releases/tag/rust-v0.169.0)

**Headless**
- **Flags:**
  - `codex exec [PROMPT|-]`, `--json` (JSONL events), `-o/--output-last-message`, `--output-schema`, `--ephemeral`, `--skip-git-repo-check`, `--trust`, `--ignore-user-config`
  - `-s read-only|workspace-write|danger-full-access`, `-a on-request|never`, `--yolo` (alias of `--dangerously-bypass-approvals-and-sandbox`), `--approve-for-me`
  - `--full-auto` was removed from exec in 0.147.0.
  - `-c key=value` is deprecated in 0.175.0 but still accepts legacy keys, including `hooks.state.*`, `projects.*.trust_level`, `mcp_servers.*` and `model_providers.*`.
  - — [Non-interactive mode](https://learn.chatgpt.com/docs/non-interactive-mode); [PR #65357](https://github.com/openai/codex/pull/65357)
- **Environment:**
  - `CODEX_API_KEY=<key> codex exec ...` for one run, or `printenv OPENAI_API_KEY | codex login --with-api-key` to persist.
  - `CODEX_HOME` must already exist.
  - Use `cli_auth_credentials_store = "file"` when there is no keyring.
  - The Linux sandbox needs `bwrap` or unprivileged user namespaces.
  - — [Auth](https://learn.chatgpt.com/docs/auth); [Env vars](https://learn.chatgpt.com/docs/config-file/environment-variables); [Sandboxing](https://learn.chatgpt.com/docs/sandboxing)

**Custom endpoint: Responses API only**
- Set `model_provider = "<id>"` and define `[model_providers.<id>]` with `base_url`, `env_key`, `wire_api = "responses"`, `http_headers`, `env_http_headers`, `query_params` and an `[auth]` command.
- `wire_api = "chat"` was removed in 0.95.0 (2026-02-04) and is now a config error.
- The **`OPENAI_BASE_URL` env var was removed** in 0.119.0 (2026-04-10); use the `openai_base_url` config key instead.
- Local servers: `--oss --local-provider ollama|lmstudio`.
- No Anthropic Messages support; it needs a gateway that serves `/v1/responses`.
- Provider keys are ignored in project config.
- — [Config reference](https://learn.chatgpt.com/docs/config-file/config-reference); [Discussion #7782](https://github.com/openai/codex/discussions/7782); [PR #16720](https://github.com/openai/codex/pull/16720); [model-provider-info](https://github.com/openai/codex/blob/main/codex-rs/model-provider-info/src/lib.rs)

#### Grok Build (2.x unified; the docs pages for skills, plugins, hooks and MCP were last modified 2026-11-23, before 2.0)

**Config and skills**
- **Config files:**
  - User: `~/.grok/config.toml` (`GROK_HOME`, default `~/.grok`).
  - Project: `.grok/config.toml`, read from cwd up to the git root. It can set only `[mcp_servers]`, `[plugins]` and `[permission]`.
  - Managed: `/etc/grok/managed_config.toml`, plus `/etc/grok/requirements.toml` for pinned values.
  - `grok inspect [--json]` lists every rule, skill, plugin, hook and MCP server found.
  - — [Settings reference](https://docs.grok.com/build/settings/reference); [Enterprise](https://docs.grok.com/build/enterprise)
- **Skills:**
  - `./.grok/skills/` (walked up to the repo root), `~/.grok/skills/`, `~/.agents/skills/`, `~/.agents/commands/`, plugin `skills/`, and `[skills] paths`.
  - Claude Code skills are read "with zero configuration". The 1.x guide also lists `.claude/skills`, `.cursor/skills` and project `.agents/skills`.
  - Toggles: `[compat.claude]` and `[compat.cursor]` (`skills`, `rules`, `agents`, `mcps`, `hooks`), or `GROK_CLAUDE_*_ENABLED`.
  - — [Skills, plugins, marketplaces](https://docs.grok.com/build/features/skills-plugins-marketplaces); [1.x skills guide](https://raw.githubusercontent.com/xai-org/grok-build/main/crates/codegen/xai-grok-pager/docs/user-guide/08-skills.md)
- **SKILL.md keys:**
  - Applied: `when-to-use`, `paths`, `argument-hint`, `user-invocable`, `disable-model-invocation`, `metadata`.
  - No effect: `allowed-tools`.
  - Accepted but not applied: `model`, `effort`, `license`, `compatibility`.
  - — [Skills, plugins, marketplaces](https://docs.grok.com/build/features/skills-plugins-marketplaces)

**Plugins, commands, MCP and hooks**
- **Plugins:**
  - Manifest: `.grok-plugin/plugin.json`, or `.claude-plugin/plugin.json`. Marketplace: `.grok-plugin/marketplace.json`, or the `.claude-plugin/` version.
  - Plugin env vars: `GROK_PLUGIN_ROOT`, `GROK_PLUGIN_DATA`, with aliases `CLAUDE_PLUGIN_ROOT` and `CLAUDE_PLUGIN_DATA`.
  - Commands: `grok plugin list|install|uninstall|update|enable|disable|details|validate` and `grok plugin marketplace list|add|remove|update`.
  - Flags: `--git-ref` (2.0.6), `--plugin-dir`.
  - The official marketplace is `xai-official`.
  - — [1.x plugins guide](https://raw.githubusercontent.com/xai-org/grok-build/main/crates/codegen/xai-grok-pager/docs/user-guide/09-plugins.md); [CLI reference](https://docs.grok.com/build/cli/reference); [Changelog](https://grok.com/product/build/changelog); [xai-org/plugin-marketplace](https://github.com/xai-org/plugin-marketplace)
- **Commands, subagents and rules:**
  - User-invocable skills and plugin `commands/*.md` become `/name`.
  - Subagents: `.grok/agents/`, `~/.grok/agents/`.
  - Rules: as in section 1.
  - — [Subagents](https://docs.grok.com/build/features/subagents)
- **MCP:** `[mcp_servers.<n>]` (`command`, `args`, `env`, `cwd`, `url`, `headers`, `bearer_token_env_var`, `startup_timeout_sec`, `tool_timeout_sec`). `grok mcp add <n> -- <cmd>` or `grok mcp add --transport http <n> <url>`. — [Grok MCP](https://docs.grok.com/build/features/mcp-servers)
- **Hooks:**
  - Files: `~/.grok/hooks/*.json`, `.grok/hooks/*.json` (needs trust), plugin hooks, plus Claude's `.claude/settings.json` and Cursor's `.cursor/hooks.json`.
  - Claude-style schema. Events: SessionStart, SessionEnd, UserPromptSubmit, PreToolUse, PostToolUse, PostToolUseFailure, PermissionDenied, Stop, StopFailure, Notification, SubagentStart, SubagentStop, PreCompact, PostCompact.
  - On `PreToolUse`, exit code 2 or `{"decision":"deny"}` blocks.
  - — [Grok hooks](https://docs.grok.com/build/features/hooks)

**Trust and pinning**
- **Folder trust:** stored in `~/.grok/trusted_folders.toml` and granted with `/hooks-trust` or `--trust`. Untrusted project hooks, MCP and LSP servers, and plugins are skipped silently. The 1.x guide adds: "Headless startup with these sources requires `--trust` or a prior grant", and `GROK_FOLDER_TRUST=0` turns trust off. — [Grok hooks](https://docs.grok.com/build/features/hooks); [1.x permissions guide](https://raw.githubusercontent.com/xai-org/grok-build/main/crates/codegen/xai-grok-pager/docs/user-guide/22-permissions-and-safety.md)
- **Pinning:** `owner/repo@<sha>`; `[marketplace] require_sha = true` or `GROK_MARKETPLACE_REQUIRE_SHA=1`; plugins auto-update at session start unless `plugin_auto_update = false` (1.x guide). — [1.x plugins guide](https://raw.githubusercontent.com/xai-org/grok-build/main/crates/codegen/xai-grok-pager/docs/user-guide/09-plugins.md)

**Headless**
- `grok -p "<prompt>"` (`--single`), `--output-format plain|json|streaming-json` (the 2.0.6 changelog says `stream-json`), `--always-approve` (alias `--yolo`).
- `--permission-mode dontAsk`, `--allow 'Bash(git *)'`, `--deny`, `--sandbox strict`, `--max-turns`, `--no-auto-update` (or `GROK_DISABLE_AUTOUPDATER=1`), `--cwd`.
- Claude aliases work: `--dangerously-skip-permissions`, `--allowedTools`, `--append-system-prompt`.
- ACP mode: `grok agent stdio`.
- Linux needs glibc 2.28+; musl (Alpine) is unsupported.
- Install: `curl -fsSL https://x.ai/cli/unified/install.sh | bash` (pin with `bash -s X.Y.Z`; mirror on storage.googleapis.com).
- — [Headless scripting](https://docs.grok.com/build/cli/headless-scripting); [Enterprise](https://docs.grok.com/build/enterprise); [Overview](https://docs.grok.com/build/overview); [Install script](https://storage.googleapis.com/grok-build-public-artifacts/cli/unified/install.sh)

**Custom endpoint (both protocols)**
- `XAI_API_KEY`, or `grok login --device-auth`. 2.0.9 added `--api-key` and `--auth-token`.
- `[model.<id>]` takes `model`, `base_url`, `env_key`/`api_key`, `api_backend = "chat_completions"` (default) | `"responses"` | `"messages"`, `extra_headers` and `context_window`.
- Env vars: `GROK_MODELS_BASE_URL`, `GROK_XAI_API_BASE_URL` (default `https://api.x.ai/v1`), `GROK_DEFAULT_MODEL`.
- The 1.x guide has Anthropic, OpenAI, Ollama and local OpenAI-compatible examples. In 2.x a custom endpoint can't start a cloud session.
- — [Settings](https://docs.grok.com/build/settings); [Settings reference](https://docs.grok.com/build/settings/reference); [1.x custom models guide](https://raw.githubusercontent.com/xai-org/grok-build/main/crates/codegen/xai-grok-pager/docs/user-guide/11-custom-models.md)

#### Antigravity CLI (agy 1.5.27)

**Where it reads things**
- **Settings:** `~/.gemini/antigravity-cli/settings.json` (schema `https://antigravity.google/schemas/v1/settings.json`). — [Settings](https://antigravity.google/docs/settings/)
- **Customization roots:**
  - Workspace `.agents/` (legacy `.agent/`, `_agents/`, `_agent/`), read in the workspace folder and each parent up to `.git`.
  - Personal `~/.gemini/config/`.
  - Each holds `rules/*.md`, `skills/<n>/SKILL.md`, `agents/<n>.md`, `plugins/<p>/`, `hooks.json` and `mcp_config.json`.
  - — [Customization discovery](https://antigravity.google/docs/customization-discovery/)
- **Skills:**
  - `.agents/skills/`, `~/.gemini/config/skills/` and plugin skills.
  - The CLI alone also reads `~/.gemini/antigravity-cli/skills/` and `~/.gemini/skills/`, and these outrank the others.
  - `~/.agents/skills/` has been read since v1.5.16.
  - SKILL.md needs `description`; `name` defaults to the folder. Preloaded bodies are capped at 24,000 bytes.
  - — [Skills](https://antigravity.google/docs/skills/); [Changelog](https://antigravity.google/docs/changelog/)
- **Rules:** `.agents/rules/*.md` must carry `trigger: always_on|model_decision|glob|manual`, or the file is silently dropped. — [Rules](https://antigravity.google/docs/rules/)
- **Workflows and commands:** workflows are deprecated and there are no TOML commands. — [Workflows to skills](https://antigravity.google/docs/migration/workflows-to-skills/)
- **MCP:** `~/.gemini/config/mcp_config.json`, `.agents/mcp_config.json`, plugin `mcp_config.json`. `agy mcp add [-t stdio|http] <n> <cmdOrUrl>`. — [MCP](https://antigravity.google/docs/mcp/)

**Plugins**
- **Manifest:** `plugin.json`, `.antigravity-plugin/plugin.json` or `.gemini-plugin/plugin.json`, with schema `https://antigravity.google/schemas/v1/plugin.json`. Components: `skills/`, `agents/`, `rules/`, `hooks.json`, `mcp_config.json`. Variables: `${PLUGIN_ROOT}`, `${PLUGIN_DATA}`. Agent Plugins 1.1.0 manifests have been validated since 1.5.23. — [Build plugins](https://antigravity.google/docs/build-plugins/); [CHANGELOG](https://github.com/google-antigravity/antigravity-cli/blob/main/CHANGELOG.md)
- **Commands:**
  - `agy plugin install <name>[@antigravity-plugins-official|@antigravity-plugins-partners] | https://github.com/<o>/<r> | <path>`; marketplace installs need sign-in.
  - `agy plugin list|enable|disable|uninstall|validate`.
  - `agy plugin import [gemini|claude|<dir>]`.
  - Install location: `~/.gemini/config/plugins/<name>/`.
  - No pin, lockfile or install-consent flag is documented.
  - — [Plugins](https://antigravity.google/docs/plugins/)

**Hooks and trust**
- **Hooks:**
  - Files: `.agents/hooks.json`, `~/.gemini/config/hooks.json`, plugin `hooks.json`.
  - Format: hook names map to `{enabled?, "<Event>":[{matcher, hooks:[{type:"command",command,timeout}]}]}`.
  - Events: SessionStart, PreToolUse, PostToolUse, PreInvocation, PostInvocation, Stop. Stdin JSON is camelCase.
  - Since 1.5.27, `ask` or `deny` from PreToolUse is denied in `-p`.
  - — [Hooks](https://antigravity.google/docs/hooks/); [CHANGELOG](https://github.com/google-antigravity/antigravity-cli/blob/main/CHANGELOG.md)
- **Trust:**
  - The first-launch prompt saves `trustedWorkspaces` in settings.json.
  - No documented env var or flag pre-trusts a workspace; third parties pass `trustedWorkspaces` through `--settings` (secondary).
  - Open bug #1400: `agy -p` ran an untrusted workspace's `.agents/hooks.json` without asking (1.4.12–1.5.21).
  - — [Settings](https://antigravity.google/docs/settings/); [Issue #1400](https://github.com/google-antigravity/antigravity-cli/issues/1400)

**Headless**
- **Flags:**
  - `agy -p|--print "..."`, `--output-format text|json|stream-json`, `--json-schema`, `--print-timeout`, `--model`, `--effort`
  - `--mode accept-edits|auto|plan`, `--dangerously-skip-permissions` (equals `always-proceed`; deny rules still apply)
  - Approvals that can't be asked are soft-denied, and the run still exits 0.
  - — [CLI reference](https://antigravity.google/docs/cli/reference/); [Headless](https://antigravity.google/docs/cli/headless/)
- **Auth:** `"modelProvider": "gemini"` plus `GEMINI_API_KEY`, or `AGY_ADC_AUTH=true`. `.env` files are not read. — [Install](https://antigravity.google/docs/install/)
- **Containers:** disable auto-update with `AGY_CLI_DISABLE_AUTO_UPDATE=true`. Release tarballs include musl builds. The sandbox needs unprivileged user namespaces. — [Troubleshooting](https://antigravity.google/docs/cli/troubleshooting/); [Release assets](https://github.com/google-antigravity/antigravity-cli/releases/expanded_assets/1.5.27); [Sandbox](https://antigravity.google/docs/sandbox/)

**Custom endpoint**
- `GOOGLE_GEMINI_BASE_URL`, Gemini protocol, API-key mode, since v1.1.13. `customModelsConfig.customModels` takes `modelName` of the form `gemini-api://<base>/models/<m>`.
- Enterprise gateway (1.2.15+): `AGY_LLM_GATEWAY_URL`, `AGY_LLM_GATEWAY_API_KEY`, `AGY_LLM_GATEWAY_MODELS`, `AGY_LLM_GATEWAY_HEADERS` and **`AGY_LLM_GATEWAY_WIRE_PROTOCOL=genai|openai`** (OpenAI Chat Completions). Anthropic Messages is not listed.
- Models include Gemini 4 variants and Claude Sonnet/Opus 5.5 (Thinking) on paid plans.
- — [Models](https://antigravity.google/docs/models/); [Enterprise gateway](https://docs.cloud.google.com/gemini/enterprise/docs/ai-developer-tools/connect-enterprise-gateway)

#### Gemini CLI (0.73.0)

**Where it reads things**
- **Skills:**
  - In order of increasing precedence: built-in, extension `skills/`, `~/.gemini/skills/` then `~/.agents/skills/`, workspace `.gemini/skills/` then `.agents/skills/`.
  - Only `name` and `description` are read. Workspace skills load only in trusted folders.
  - `gemini skills install <git-url|dir|*.skill> [--scope user|workspace] [--path <subdir>] [--consent]` overwrites a skill of the same name.
  - — [Skills](https://geminicli.com/docs/cli/skills/); [skillManager.ts](https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/skills/skillManager.ts)
- **Headless denies skill activation by default.** The built-in policy refuses `activate_skill`, `run_shell_command`, `write_file`, `replace` and `web_fetch` when non-interactive. Only `--approval-mode yolo`, or a user policy allow rule (an inference, not tested), unblocks it. — [write.toml](https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/policy/policies/write.toml)
- **Other paths:** commands in `~/.gemini/commands`, `.gemini/commands`; context in `GEMINI.md` (`context.fileName`); MCP in `settings.json` `mcpServers` (`gemini mcp add [-s user|project] [-t stdio|sse|http]`). — [Configuration](https://geminicli.com/docs/reference/configuration/)

**Install and pinning**
- `gemini extensions install <git-url|path> [--ref] [--auto-update] [--pre-release] [--consent] [--skip-settings]`, plus `link`, `update`, `uninstall`, `enable|disable --scope`.
- Installs go to `~/.gemini/extensions/<name>/`, with `.gemini-extension-install.json` (`source`, `type`, `releaseTag`, `ref`, `autoUpdate`).
- GitHub sources use release archives where they exist; otherwise `git clone --depth 1`.
- — [install.ts](https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/commands/extensions/install.ts); [github.ts](https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/config/extensions/github.ts)

**Trust and consent**
- `--consent` auto-approves the content prompt. Local and link sources still need a trusted folder, or `GEMINI_CLI_TRUST_WORKSPACE=true`.
- `extensions update` has no `--consent` and asks again when content changes.
- — [consent.ts](https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/config/extensions/consent.ts); [update.ts](https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/commands/extensions/update.ts)

**Hooks**
- `hooks` in `settings.json`. Events: SessionStart, SessionEnd, BeforeAgent, AfterAgent, BeforeModel, AfterModel, BeforeToolSelection, BeforeTool, AfterTool, PreCompress, Notification. Exit 2 blocks.
- Settings hooks register only in trusted folders. Project hooks are fingerprinted as `name:command` in `~/.gemini/trusted_hooks.json`; a change warns, and the code then trusts and runs the hook.
- Extension hooks load regardless of folder trust.
- — [Hooks](https://geminicli.com/docs/hooks/); [hookRegistry.ts](https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/hooks/hookRegistry.ts); [trustedHooks.ts](https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/hooks/trustedHooks.ts)

**Folder trust**
- On by default since v0.24.0 (2026-01-14). Stored in `~/.gemini/trustedFolders.json` (`TRUST_FOLDER`, `TRUST_PARENT`, `DO_NOT_TRUST`).
- **Headless in an untrusted folder exits with `FatalUntrustedWorkspaceError`**. Use `--skip-trust` or `GEMINI_CLI_TRUST_WORKSPACE=true`. Automatic headless trust was removed in 0.39.1 (CVE-2026-12537).
- — [Trusted folders](https://geminicli.com/docs/cli/trusted-folders/); [GHSA-wpqr-6v78-jr5g](https://osv.dev/vulnerability/GHSA-wpqr-6v78-jr5g)

**Headless**
- `gemini -p`, `-o text|json|stream-json`, `--approval-mode default|auto_edit|yolo|plan` (`-y` is deprecated), `--include-directories`.
- `--allowed-tools` was deprecated in v0.30.0 in favour of `~/.gemini/policies/*.toml`.
- Exit codes: 0, 1, 42, 53.
- — [Headless](https://geminicli.com/docs/cli/headless/); [Policy engine](https://geminicli.com/docs/reference/policy-engine/)

**Custom endpoint: Gemini or Vertex protocol only**
- `GOOGLE_GEMINI_BASE_URL` (with `GEMINI_API_KEY`) or `GOOGLE_VERTEX_BASE_URL` (Vertex auth). HTTPS is required except on localhost.
- No OpenAI-compatible or Anthropic support: request #23385 was closed 2026-05-09 with "no immediate plans".
- — [Configuration](https://geminicli.com/docs/reference/configuration/); [Issue #23385](https://github.com/google-gemini/gemini-cli/issues/23385)

#### Copilot CLI (1.0.123)

**Where it reads things**
- **Skills,** first match wins:
  1. `.github/skills/`
  2. `.agents/skills/`
  3. `.claude/skills/`
  4. parent `.github/skills/`
  5. `~/.copilot/skills/`
  6. `~/.agents/skills/`
  7. plugins
  8. `COPILOT_SKILLS_DIRS`
  9. `--add-dir` folders
  - `~/.claude/skills` has not been read since 1.0.36.
  - Since 1.0.66, setting `COPILOT_HOME` or `--config-dir` stops `~/.agents/skills` loading.
  - Manage with `copilot skill list|add|remove|enable|disable`.
  - — [Command reference](https://docs.github.com/en/copilot/reference/cli-command-reference); [Changelog](https://github.com/github/copilot-cli/blob/main/changelog.md)
- **Agents:** `~/.copilot/agents/`, `.github/agents/`, `.claude/agents/`, plugin `agents/`. Files are `*.agent.md` or `*.md`. — [Custom agents](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/create-custom-agents-for-cli)
- **Instructions:** section 1. **MCP:** `~/.copilot/mcp-config.json`, `.mcp.json`, `.github/mcp.json` (workspace files load only when trusted), `--additional-mcp-config`. — [Copilot MCP](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers)

**Plugins**
- **Manifests:** an Agent Plugins root `plugin.json` (1.0 and 1.1; Copilot-only parts in `com.github.copilot/`). Legacy lookup order: `.plugin/plugin.json`, `plugin.json`, `.github/plugin/plugin.json`, `.claude-plugin/plugin.json`. Marketplace lookup: `marketplace.json`, `.plugin/`, `.github/plugin/`, `.claude-plugin/`. — [Plugin reference](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-plugin-reference)
- **Commands:** `copilot plugin install <plugin@marketplace | OWNER/REPO[:PATH] | git URL | path>`, `copilot plugin marketplace add <owner/repo[#ref]|URL|path>`, `update NAME|--all`. — [Plugin reference](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-plugin-reference)
- **Storage:** installs go to `~/.copilot/installed-plugins/<marketplace>/<plugin>`. The built-in marketplace is `awesome-copilot`. — [Plugin reference](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-plugin-reference)

**Hooks**
- **Sources:** `.github/hooks/*.json`, `~/.copilot/hooks/*.json`, `.claude/settings(.local).json`, plugin hooks, and `/etc/github-copilot/policy.d/*.json`.
- **Format:** `{"version":1,"hooks":{"preToolUse":[{type,bash|command,matcher,timeoutSec}]}}`. Events are camelCase; PascalCase aliases give Claude-style payloads. `permissionDecision` is allow, deny or ask; exit 2 denies.
- — [Hooks reference](https://docs.github.com/en/copilot/reference/hooks-reference)

**Trust**
- Repo hooks, workspace MCP and repo plugin settings load only in trusted folders: `trustedFolders` in `~/.copilot/config.json`.
- `-p` never prompts. Use `--trust-folder` (1.0.100+, one run only), `COPILOT_ALLOW_ALL=true`, or `GITHUB_COPILOT_PROMPT_MODE_{REPO_HOOKS,WORKSPACE_MCP,EXTENSIONS}=true`.
- Plugin hooks run even in untrusted folders (1.0.119).
- — [Programmatic reference](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-programmatic-reference); [Changelog](https://github.com/github/copilot-cli/blob/main/changelog.md)

**Headless**
- `copilot -p "..."`, `-s/--silent`, `--output-format text|json` (JSONL), `--allow-all-tools`, `--allow-tool='shell(git:*)'`, `--deny-tool`, `--allow-all-paths`, `--yolo`/`--allow-all`, `--no-ask-user`, `--no-auto-update` or `COPILOT_AUTO_UPDATE=false`.
- Exit codes: 130 (SIGINT), 143 (SIGTERM), non-zero on an empty response.
- — [Command reference](https://docs.github.com/en/copilot/reference/cli-command-reference)

**Auth and custom endpoint**
- **Auth:** `COPILOT_GITHUB_TOKEN`, then `GH_TOKEN`, then `GITHUB_TOKEN`. Use a fine-grained PAT with the "Copilot Requests" permission; classic `ghp_` tokens are unsupported. — [Authenticate](https://docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/authenticate-copilot-cli)
- **BYOK through `~/.copilot/providers.json`** (or `COPILOT_PROVIDERS_CONFIG`):
  - `providers[]{name, type: openai|azure|anthropic, baseUrl, apiKey, bearerToken, wireApi: completions|responses}` and `models[]`. Pick a model with `--model PROVIDER/MODEL`.
  - Legacy env vars: `COPILOT_PROVIDER_BASE_URL`, `COPILOT_PROVIDER_TYPE`, `COPILOT_PROVIDER_API_KEY`, `COPILOT_MODEL`.
  - BYOK needs no GitHub auth; `COPILOT_OFFLINE=true` stops all calls to GitHub.
  - — [BYOK](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/use-byok-models); [About Copilot CLI](https://docs.github.com/en/copilot/concepts/agents/about-copilot-cli); [GitHub changelog 2026-04-10](https://github.blog/changelog/2026-04-10-copilot-cli-now-supports-byok-and-local-models/)

### Inferences

**User-level placement matrix for a headless container** (built from the findings above):

| CLI | Skills | MCP | Instructions |
|---|---|---|---|
| claude | `~/.claude/skills/<n>/` (symlinks OK) | `claude mcp add-json --scope user` (→ `~/.claude.json`), or repo `.mcp.json` | `~/.claude/CLAUDE.md` |
| codex | `~/.agents/skills/<n>/` | `[mcp_servers.x]` in `~/.codex/config.toml` | `~/.codex/AGENTS.md` |
| grok | `~/.grok/skills/` or `~/.agents/skills/` | `[mcp_servers.x]` in `~/.grok/config.toml`; it also reads `~/.claude.json` | AGENTS.md / CLAUDE.md in the repo |
| agy | `~/.gemini/config/skills/` (safest; see Gaps) | `~/.gemini/config/mcp_config.json` (`serverUrl`) | `~/.gemini/config/AGENTS.md` |
| gemini | `~/.gemini/skills/` or `~/.agents/skills/` | `mcpServers` in `~/.gemini/settings.json` | `~/.gemini/GEMINI.md`, or `context.fileName` for AGENTS.md |
| copilot | `~/.copilot/skills/` (or `~/.agents/skills/` when `COPILOT_HOME` is unset) | `~/.copilot/mcp-config.json` | `~/.copilot/copilot-instructions.md` |

- **Canonical copy:** keep one copy in `~/.agents/skills/` and symlink it into `~/.claude/skills/` and `~/.gemini/config/skills/`. That covers all six with one copy.

**Minimal trusted headless invocations:**

| CLI | Command and setup |
|---|---|
| claude | `claude -p --output-format stream-json --permission-mode acceptEdits` plus allow rules, as a non-root user. Use `CLAUDE_CODE_SYNC_PLUGIN_INSTALL=1` if plugins install at startup. |
| codex | `CODEX_API_KEY=… codex exec --json --skip-git-repo-check -s workspace-write`. Add `--trust`, or seed `projects` trust, for repo config. Add `--dangerously-bypass-hook-trust` or system-level hooks for hooks. |
| grok | `grok -p … --output-format json --trust --permission-mode dontAsk --allow … --no-auto-update` with `XAI_API_KEY` |
| agy | `agy -p … --output-format json --dangerously-skip-permissions` with `GEMINI_API_KEY` and `modelProvider: gemini` |
| gemini | `gemini -p … -o json --skip-trust --approval-mode yolo` |
| copilot | `copilot -p … --output-format json --trust-folder --allow-all-tools --no-auto-update` with `COPILOT_GITHUB_TOKEN` or BYOK |

**Endpoint matrix:**

| CLI | Anthropic Messages | OpenAI Chat Completions | OpenAI Responses | How |
|---|---|---|---|---|
| claude | native | needs a proxy | needs a proxy | `ANTHROPIC_BASE_URL` |
| codex | needs a proxy | needs a proxy | native only | `[model_providers.x]` with `wire_api = "responses"`, or `openai_base_url` |
| grok | native | native | native | `[model.<id>]` with `api_backend` |
| agy | no | enterprise gateway only | no | Gemini protocol via `GOOGLE_GEMINI_BASE_URL` |
| gemini | no | no | no | Gemini or Vertex protocol only |
| copilot | native | native | native | `providers.json` or the legacy `COPILOT_PROVIDER_*` vars |

### Gaps
- **Grok 2.x:** behaviour is partly unverified. Unverified for 2.x: plugin manifest paths, `@sha` pinning syntax, the `GROK_FOLDER_TRUST` toggle, project `.agents/skills`, and the output-format name (`streaming-json` vs `stream-json`). Also unknown: whether 2.x needs any login when given only `XAI_API_KEY` or only a custom endpoint.
- **Antigravity:**
  - **User skill path conflict:** the docs say `~/.agents/skills` has been read since v1.5.16. The `skills` CLI source says agy and the IDE "read global skills from ~/.gemini/config/skills, and none of them reads ~/.agents/skills outside a workspace". `gh skill` instead maps `antigravity-cli` to `~/.gemini/antigravity-cli/skills`. — [skills CLI definitions.ts](https://github.com/vercel-labs/skills/blob/main/src/agents/definitions.ts); [gh registry.go](https://github.com/cli/cli/blob/trunk/internal/skills/registry/registry.go)
  - **No pre-trust mechanism** is documented.
  - **Bug #1400** (hooks running in an untrusted `-p` workspace) may still be open in 1.5.27.
- **Copilot:** it's unclear whether the old `trusted_folders` key still works alongside `trustedFolders`, and how `COPILOT_PROVIDERS_CONFIG` and `COPILOT_PROVIDER_*` take precedence over each other; the docs conflict.
- **Claude Code:** whether `-p` needs onboarding state pre-seeded in `~/.claude.json` isn't documented. One third-party code comment claims `PreToolUse` hooks don't fire in `-p`; the docs say settings hooks load in `-p`, and the claim was not verified.
- **Codex:**
  - Whether repo `.agents/skills` load in untrusted projects: source shows no gate, but this rests on code reading only.
  - The hashed `event_name` value for precomputed hook trust was confirmed only by a third-party crate.

## 3. Cross-harness installers: npx skills and similar tools

### Takeaway
`npx skills` (vercel-labs/skills, npm `skills` 1.10.1, 2026-12-04) is the de facto cross-harness skill installer:
- about 79 agents;
- a canonical `.agents/skills` copy linked into each agent;
- a project lockfile `skills-lock.json` (commit + content hash) and a global `~/.agents/.skill-lock.json`.

GitHub's `gh skill` (gh 2.90.0+, 2026-04-16) mirrors that global lock format and adds `--pin`. rulesync (v45.0.0, 2026-12-09) is the only converter that maps rules, MCP, commands, subagents, skills, hooks and permissions to five of the six CLIs, with a SHA-pinned lockfile. It dropped Gemini CLI in v9.0.0. Several CLIs also ship their own importers.

### Cited Findings

#### npx skills (vercel-labs/skills)
- **Scope:** supports "OpenCode, Claude Code, Codex, Cursor, and 75 more" agents. Skills install to the project `.agents/skills/<name>` by default; `-g` installs globally. — [README](https://github.com/vercel-labs/skills)
- **Commands:**
  - `add <src>`, `install` (restores from `skills-lock.json`), `list`, `find [query]`, `remove`, `check`, `update`, `init [name]`, `sync`, `use`.
  - Flags: `-g`, `-a/--agent <agents...>`, `-s/--skill <skills...>`, `--copy`, `-y`, `--all`, `--bypass-audit`, `--frozen-lockfile`, `--rename`.
  - Pin with `owner/repo@v1.2.3` or a full commit.
  - — [README](https://github.com/vercel-labs/skills); [commands.md](https://github.com/vercel-labs/skills/blob/main/docs/commands.md)
- **Install paths for the six CLIs** (from `src/agents/definitions.ts`):

  | Agent ID | Project dir | User dir |
  |---|---|---|
  | `claude-code` | `.claude/skills` | `$CLAUDE_CONFIG_DIR` or `~/.claude`, then `/skills` |
  | `codex` | `.agents/skills` | `~/.agents/skills` |
  | `grok` | `.grok/skills` | `$GROK_HOME` or `~/.grok`, then `/skills` |
  | `antigravity`, `antigravity-cli` | `.agents/skills` | `~/.gemini/config/skills` |
  | `gemini-cli` | `.agents/skills` | `~/.gemini/skills` |
  | `github-copilot` | `.agents/skills` | `~/.copilot/skills` |
  | `universal` | `.agents/skills` | `$XDG_CONFIG_HOME/agents/skills` |

  — [definitions.ts](https://github.com/vercel-labs/skills/blob/main/src/agents/definitions.ts)
- **Other agents' paths** (docs/agents.md, via the formats sub-report): `.kiro/skills/` for Kiro, `.goose/skills/` (global `~/.config/goose/skills/`) for goose, and `.agents/skills/` for Cursor and OpenCode. — [agents.md](https://raw.githubusercontent.com/vercel-labs/skills/HEAD/docs/agents.md)
- **Project lockfile `skills-lock.json` (version 2):**
  - Fields: `source`, `sourceType`, `sourceUrl`, `ref`, `commit`, `skillPath`, `computedHash`, `wellKnownDigest`.
  - `computedHash`: one SHA-256 over all files, sorted by UTF-8 path bytes, each framed as `path NUL length NUL content`. CRLF becomes LF; `.git`, `__pycache__` and `metadata.json` are excluded.
  - `install --frozen-lockfile` is the default in CI; it fails on any mismatch and restores the recorded `commit`.
  - — [README](https://github.com/vercel-labs/skills/blob/main/README.md)
- **Global lockfile:** `~/.agents/.skill-lock.json` (version 3), or `$XDG_STATE_HOME/skills/.skill-lock.json` when that variable is set. Fields include `skillFolderHash` (the GitHub tree SHA), `ref`, `commit`, `pluginName` and `wellKnownDigest`. — [global.ts](https://github.com/vercel-labs/skills/blob/main/src/lock/global.ts)
- **Audits and telemetry:**
  - Before install, the CLI queries skills.sh audits from Gen Agent Trust Hub, Socket and Snyk.
  - Audits are advisory, time out after 3 seconds and fail open. Non-interactive installs still proceed with a warning.
  - `DISABLE_TELEMETRY=1` or `DO_NOT_TRACK=1` turns off telemetry and audit requests.
  - — [audit.ts](https://github.com/vercel-labs/skills/blob/main/src/security/audit.ts); [README](https://github.com/vercel-labs/skills)
- **Snapshots:** `skills.sh/api/download/...` serves snapshots. The CLI checks every file's git blob SHA against the GitHub tree of the tracked commit, otherwise clones. — [blob.ts](https://github.com/vercel-labs/skills/blob/main/src/sources/blob.ts)
- **Security report (Seal Security, 2026-06-10, tested 1.5.9): "silent overwrite".** Installed skills form a flat namespace keyed by the `name:` front matter.
  - A lookalike Unicode (homoglyph) name can replace a trusted skill.
  - A well-known index can advertise one name while the archive's SKILL.md declares another.
  - A typo'd `--skill` flag with `-y` installs everything.
  - The maintainers consider the behaviour intended.
  - — [Seal Security](https://www.seal.security/blog/silent-overwrite-of-agent-skills)

#### gh skill (GitHub CLI)
- **Release:** gh v2.90.0 (2026-04-16, Public Preview); the latest gh is v2.106.1 (2026-12-04). — [GitHub changelog](https://github.blog/changelog/2026-04-16-manage-agent-skills-with-github-cli/); [Releases](https://github.com/cli/cli/releases)
- **`gh skill install <repo> [<skill[@version]>]`:**
  - Flags: `--agent <id>`, `--scope project|user` (default project), `--pin <tag|sha>`, `--dir`, `--all`, `-f`, `--from-local`, `--upstream`.
  - The non-interactive default agent is `github-copilot`.
  - Without a pin it takes the latest release tag, else the default-branch HEAD.
  - — [install.go](https://github.com/cli/cli/blob/trunk/pkg/cmd/skills/install/install.go)
- **Agent directories:**
  - `claude-code`: `.claude/skills`, `~/.claude/skills`
  - `codex`: `.agents/skills`, `~/.agents/skills`
  - `gemini-cli`: `.agents/skills`, `~/.gemini/skills`
  - `antigravity-cli`: `~/.gemini/antigravity-cli/skills`; `antigravity2.0`: `~/.gemini/config/skills`
  - `grok`: `.grok/skills`, `~/.grok/skills`
  - `github-copilot`: `.agents/skills`, `~/.copilot/skills`
  - — [registry.go](https://github.com/cli/cli/blob/trunk/internal/skills/registry/registry.go)
- **Lockfile and provenance:**
  - `~/.agents/.skill-lock.json` v3, "must match Vercel's CURRENT_LOCK_VERSION for interop". Entries hold `source`, `sourceType`, `sourceUrl`, `skillPath`, `skillFolderHash` (git tree SHA) and `pinnedRef`.
  - Each installed SKILL.md gets `metadata.github-repo`, `github-ref`, `github-tree-sha`, `github-pinned`.
  - `gh skill update` compares tree SHAs and skips pinned skills.
  - — [lockfile.go](https://github.com/cli/cli/blob/trunk/internal/skills/lockfile/lockfile.go); [frontmatter.go](https://github.com/cli/cli/blob/trunk/internal/skills/frontmatter/frontmatter.go); [update.go](https://github.com/cli/cli/blob/trunk/pkg/cmd/skills/update/update.go)
- **Security fix:** v2.106.0 (2026-11-25) fixed GHSA-q2rq-2r2v-2jm5, where update could install from another repo that reused a skill name. — [v2.106.0](https://github.com/cli/cli/releases/tag/v2.106.0)

#### rulesync (npm `rulesync` v45.0.0, 2026-12-09)
- **What it converts:** `rules`, `ignore`, `mcp`, `commands`, `subagents`, `skills`, `hooks`, `permissions`.
  - Targets include `claudecode`, `codexcli`, `copilotcli`, `grokbuild` (renamed from `grokcli` in v43.20.0), `antigravity-cli`, `agentsmd`, and plugin targets.
  - **No Gemini CLI target since v9.0.0 (2026-06-25)**; pin `rulesync@8.32.0 --targets geminicli` for Gemini files.
  - — [supported-tools.md](https://github.com/dyoshikawa/rulesync/blob/aa35c2d11f8f5b214ef197fb4c9af21552dedafa/docs/reference/supported-tools.md); [v9.0.0](https://github.com/dyoshikawa/rulesync/releases/tag/v9.0.0)
- **Output paths:**

  | Target | rules | mcp | commands | subagents | skills | hooks |
  |---|---|---|---|---|---|---|
  | claudecode | `CLAUDE.md`, `.claude/rules/` | `.mcp.json` / `~/.claude.json` | `.claude/commands/` | `.claude/agents/` | `.claude/skills/` | `.claude/settings.json` |
  | codexcli | `AGENTS.md` | `.codex/config.toml` | global only, `~/.codex/prompts/` | `.codex/agents/<n>.toml` | `.agents/skills/` + `agents/openai.yaml` | `.codex/hooks.json` |
  | copilotcli | `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md` | `.github/mcp.json` / `~/.copilot/mcp-config.json` | none | `.github/agents/*.agent.md` | `.github/skills/` | `.github/hooks/copilotcli-hooks.json` |
  | grokbuild | `AGENTS.md`, `.grok/rules/` | `.grok/config.toml` | `.grok/commands/` | `.grok/agents/` | `.grok/skills/` | `.grok/hooks/rulesync.json` |
  | antigravity-cli | `AGENTS.md`, `.agents/rules/` with `trigger:` | `.agents/mcp_config.json` | written as skills | `.agents/agents/` | `.agents/skills/` | `.agents/hooks.json` |

  - rulesync "does not write" the Codex project-trust entry.
  - — [file-formats.md](https://github.com/dyoshikawa/rulesync/blob/aa35c2d11f8f5b214ef197fb4c9af21552dedafa/docs/reference/file-formats.md); [codexcli-command.ts](https://github.com/dyoshikawa/rulesync/blob/aa35c2d11f8f5b214ef197fb4c9af21552dedafa/src/features/commands/codexcli-command.ts)
- **Remote sources:** declared in `rulesync.jsonc` `sources[]`, with `rulesync install [--frozen|--update]` and `rulesync add <owner/repo@ref:path>`.
  - Lockfile `rulesync.lock` (`lockfileVersion: 1`): `resolvedRef` must be a 40-hex SHA, and `integrity` is `sha256-<hex>`. A mismatch warns, but `--frozen` refuses.
  - MCP, hooks and permissions can't come from `sources`.
  - No telemetry.
  - — [declarative-sources.md](https://github.com/dyoshikawa/rulesync/blob/aa35c2d11f8f5b214ef197fb4c9af21552dedafa/docs/guide/declarative-sources.md); [sources-lock.ts](https://github.com/dyoshikawa/rulesync/blob/aa35c2d11f8f5b214ef197fb4c9af21552dedafa/src/lib/sources-lock.ts)
- **`rulesync convert --from X --to Y`** translates directly between tools. — [cli-commands.md](https://github.com/dyoshikawa/rulesync/blob/aa35c2d11f8f5b214ef197fb4c9af21552dedafa/docs/reference/cli-commands.md)

#### ruler (npm `@intellectronica/ruler` 0.3.46, 2026-10-22)
- **What it does:** concatenates `.ruler/*.md` into one instruction file per agent and writes MCP from `.ruler/ruler.toml`. It also copies skills; subagents are experimental and off by default.
- **What it doesn't do:** no commands, hooks or permissions, project scope only, and no lockfile, remote sources or hashes.
- **Targets:** `claude`, `codex`, `copilot` (one target, no CLI split), `gemini-cli`, `antigravity` (writes `.agent/rules/ruler.md` with no `trigger`). No Grok Build target.
- **Codex MCP:** writes `type` and `headers` verbatim instead of Codex's `http_headers`.
- — [ruler README](https://github.com/intellectronica/ruler/blob/1897a4c0081174e830f0a17d56ca6e1a2e8e3020/README.md); [apply-engine.ts](https://github.com/intellectronica/ruler/blob/1897a4c0081174e830f0a17d56ca6e1a2e8e3020/src/core/apply-engine.ts)

#### Other installers and the CLIs' own importers
- **Smithery:** removed `smithery skill` in 1.1.1 (2026-05-22) "in favor of the upstream `npx skills` installer". Its API has no digest or commit fields. — [Smithery CHANGELOG](https://github.com/smithery-ai/cli/blob/main/CHANGELOG.md); [skills.ts](https://github.com/smithery-ai/typescript-api/blob/main/src/resources/skills.ts)
- **Chainguard `chainctl skills install --verify <ref>`:** Sigstore-verified skills from `skills.cgr.dev`. It records the digest reference in `skills-lock.json` and installs to `.claude/skills/` in its example. — [Chainguard verify](https://www.chainguard.dev/docs/chainguard/agent-skills/verifying-skills)
- **ClawHub (OpenClaw):** `clawhub install @owner/slug` writes `.clawhub/lock.json` (no hash) and `origin.json` (with a fingerprint). — [ClawHub CLI](https://github.com/openclaw/clawhub/blob/main/docs/cli.md)
- **CLIs' own importers:**
  - Claude Code: `/import [codex|gemini|cursor]` / `claude import codex --dry-run` (v2.1.213+). It is unavailable whenever feature-flag fetching is off, e.g. with `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, `DISABLE_TELEMETRY` or `DO_NOT_TRACK`, which is the usual locked-down container setup.
  - Codex: TUI `/import` from Claude Code or Cursor, with no documented non-interactive form.
  - agy: `agy plugin import [gemini|claude|<dir>]`.
  - Gemini CLI: `gemini hooks migrate --from-claude`.
  - — [Claude commands](https://code.claude.com/docs/en/commands); [Codex import](https://learn.chatgpt.com/docs/import); [agy plugins](https://antigravity.google/docs/plugins/); [migrate.ts](https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/commands/hooks/migrate.ts)

### Inferences
- **For skills alone:** `npx skills add <src> -a claude-code -a codex -a grok -a antigravity-cli -a gemini-cli -a github-copilot -g -y --skill <name>` places a skill for all six. Pass `--skill` explicitly and check the result, because of the silent-overwrite behaviour. Use `skills-lock.json` with `--frozen-lockfile` for reproducible project installs. Set `DISABLE_TELEMETRY=1` in containers.
- **For a repo's full config:** rulesync is the only maintained converter with hooks, permissions and SHA-pinned remote sources. It has no Gemini CLI target, and Copilot CLI gets no commands from it.
- **Shared global lock:** gh and the `skills` CLI stop sharing one global lock file when `XDG_STATE_HOME` is set. An importer should pick one tool, or pin `XDG_STATE_HOME` unset.

### Gaps
- **Full agent table:** the complete ~79-agent table in `docs/agents.md` was not read in full. Default symlink-vs-copy behaviour per agent was not confirmed from the README.
- **Root-index fallback:** the Evil Martians post (2026-08-12) says the `skills` CLI "no longer falls back to the root index" since August 2026 when given a path. The sub-report on `wellknown.ts` says it tries the path-relative index, then root `/.well-known/agent-skills/`, then legacy `/.well-known/skills/`. — [Evil Martians](https://evilmartians.com/chronicles/publishing-agent-skills-discovery-index); [wellknown.ts](https://github.com/vercel-labs/skills/blob/main/src/sources/wellknown.ts)
- **Non-interactive imports:** whether `claude -p "/import codex --yes"` actually writes files is undocumented. The `-p` docs say it only lists findings.

## 4. Conversion limits: what runs where, and what breaks

### Takeaway
- **Most portable:** skills (SKILL.md body, plus `name` and `description`) and the stdio MCP command line. Every CLI can load them once the files sit in the right place.
- **What breaks:**
  - **slash commands:** Codex removed custom prompts, and agy has no commands;
  - **subagents:** five dialects;
  - **hooks:** different event names, handler types, tool names and trust models;
  - **MCP config shape:** JSON vs TOML, `type` vs no `type`, env-var syntax;
  - **Claude-only plugin parts:** LSP, output styles, monitors, `bin/`, `userConfig`.
- **A Claude Code plugin under other CLIs:**
  - Copilot CLI and Grok Build load it nearly as-is.
  - Codex loads its skills, MCP and hooks, but drops agents, converts only simple commands, and skips `github`-type marketplace sources.
  - Gemini CLI cannot load it at all.
  - agy needs its importer.
- **The reverse:** Claude Code reads none of the other packaging formats (`.codex-plugin`, Agent Plugins root `plugin.json`, `gemini-extension.json`, agy plugins).

### Cited Findings

#### Skills
- **Path coverage:**
  - Claude Code doesn't read `.agents/skills`. — [Claude memory](https://code.claude.com/docs/en/memory)
  - Codex doesn't read `.claude/skills`. — [Codex host_roots.rs](https://github.com/openai/codex/blob/main/codex-rs/ext/skills/src/host_roots.rs)
  - Copilot reads `.agents/skills` and `.claude/skills` at project level (not `~/.claude/skills`). — [Copilot command reference](https://docs.github.com/en/copilot/reference/cli-command-reference)
  - Gemini reads `.agents/skills` and `.gemini/skills`. — [Gemini skills](https://geminicli.com/docs/cli/skills/)
  - Grok reads Claude skill paths through compat settings. — [Grok skills](https://docs.grok.com/build/features/skills-plugins-marketplaces)
- **Front matter fidelity:**
  - Codex reads only `name`, `description` and `metadata.short-description`. — [parser.rs](https://github.com/openai/codex/blob/main/codex-rs/skills/src/parser.rs)
  - Gemini reads only `name` and `description`. — [skillLoader.ts](https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/skills/skillLoader.ts)
  - Grok ignores `allowed-tools` and doesn't apply `model`/`effort`. — [Grok skills](https://docs.grok.com/build/features/skills-plugins-marketplaces)
  - Claude-only keys (`context: fork`, `hooks`, `allowed-tools` approvals, `$ARGUMENTS` substitution, `` !`cmd` `` injection) have no effect elsewhere. — [Claude skills](https://code.claude.com/docs/en/skills)
- **Gemini headless** denies `activate_skill` unless the run uses yolo mode. — [write.toml](https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/policy/policies/write.toml)

#### Slash commands
- **Claude Code:** `.claude/commands/*.md`. — [Claude skills](https://code.claude.com/docs/en/skills)
- **Codex:** custom prompts were removed in 0.117.0. Plugin `commands/` become skills named `source-command-<name>`, and **commands using `$ARGUMENTS`, `$1`, `{{ }}`, `` !` `` or `@file` are skipped**. — [command_migration.rs](https://github.com/openai/codex/blob/main/codex-rs/core-plugins/src/command_migration.rs)
- **Gemini:** needs TOML. `$ARGUMENTS` becomes `{{args}}`, `` !`cmd` `` becomes `!{cmd}` and `@path` becomes `@{path}`; there is no `$1` equivalent. — [Custom commands](https://geminicli.com/docs/cli/custom-commands/); [rulesync 8.32.0 geminicli-command.ts](https://github.com/dyoshikawa/rulesync/blob/v8.32.0/src/features/commands/geminicli-command.ts)
- **agy:** has no commands, and native plugins don't load `commands/`. Its Claude import turns commands into skills and rewrites `$ARGUMENTS`/`$1` as prose. — [agy build plugins](https://antigravity.google/docs/build-plugins/); [Claude migration](https://antigravity.google/docs/migration/claude-code)
- **Copilot** reads `.claude/commands/` and plugin `commands/`. **Grok** maps `commands/*.md` to `/<stem>`. — [Copilot plugin reference](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-plugin-reference); [1.x skills guide](https://raw.githubusercontent.com/xai-org/grok-build/main/crates/codegen/xai-grok-pager/docs/user-guide/08-skills.md)

#### Subagents
- **The dialects:**
  - Claude: Markdown front matter (`tools`, `model`, `permissionMode`...).
  - Codex: TOML in `.codex/agents/<n>.toml` with `developer_instructions`. Codex plugin loading ignores plugin `agents`.
  - Copilot: `.agent.md` with `tools`, `model`, `target`, `mcp-servers`.
  - agy: `subagent`, `mainAgent`, `commandExecutionPolicy`.
  - Grok: `.grok/agents/*.md`.
  - — [Claude subagents](https://code.claude.com/docs/en/sub-agents); [rulesync subagents-processor.ts](https://github.com/dyoshikawa/rulesync/blob/aa35c2d11f8f5b214ef197fb4c9af21552dedafa/src/features/subagents/subagents-processor.ts); [Codex manifest.rs](https://github.com/openai/codex/blob/main/codex-rs/core-plugins/src/manifest.rs); [agy subagents](https://antigravity.google/docs/subagents/)
- **agy's Claude import** keeps subagents, drops `model` and `color`, and maps tools: Read/Glob/Grep become `read_file`, Edit becomes `edit_file`, Bash becomes `run_command`. — [Claude migration](https://antigravity.google/docs/migration/claude-code)

#### Hooks
- **Event names:**
  - Claude: PascalCase (PreToolUse, PostToolUse, UserPromptSubmit, Stop, SubagentStop, PreCompact, Notification, SessionStart/End and more). — [rulesync hooks.ts](https://github.com/dyoshikawa/rulesync/blob/aa35c2d11f8f5b214ef197fb4c9af21552dedafa/src/types/hooks.ts)
  - Codex: the same names, plus Interrupt and Pre/PostModelRequest. — [Codex hooks](https://learn.chatgpt.com/docs/hooks)
  - Copilot: camelCase, with PascalCase aliases that produce Claude-style payloads. — [Copilot hooks](https://docs.github.com/en/copilot/reference/hooks-reference)
  - Grok: Claude names and schema. — [Grok hooks](https://docs.grok.com/build/features/hooks)
  - Gemini: BeforeTool, AfterTool, BeforeAgent, AfterAgent, BeforeModel, PreCompress. — [Gemini hooks](https://geminicli.com/docs/hooks/)
  - agy: PreInvocation/PostInvocation instead of prompt events, keyed by hook name. — [agy hooks](https://antigravity.google/docs/hooks/)
  - Agent Plugins 1.1 draft: SessionStart, UserPromptSubmit, PreToolUse, PostToolUse, Stop, with no matchers. — [Spec 1.1.0](https://raw.githubusercontent.com/agentplugins/agent-plugins-spec/main/spec/1.1.0.md)
- **Handler types:** Codex runs only `command` (and `mcp_tool`) handlers; Claude's `prompt`, `agent`, `http` and MCP-tool handlers don't port. — [Codex hooks](https://learn.chatgpt.com/docs/hooks); [DEV Community (secondary)](https://dev.to/nekoautomata/your-codex-and-claude-code-hooks-are-not-as-portable-as-they-look-5340)
- **Tool names in matchers:**
  - Codex routes edits through `apply_patch`, matched by `Edit|Write`.
  - Gemini: Bash becomes `run_shell_command`, Edit becomes `replace`, Read becomes `read_file`.
  - agy: Bash becomes `run_command`, Edit becomes `edit_file`/`replace_file_content`.
  - — [Codex hooks](https://learn.chatgpt.com/docs/hooks); [Gemini migrate.ts](https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/commands/hooks/migrate.ts); [rulesync file-formats.md](https://github.com/dyoshikawa/rulesync/blob/aa35c2d11f8f5b214ef197fb4c9af21552dedafa/docs/reference/file-formats.md)
- **Converters:**
  - `gemini hooks migrate --from-claude` maps PreToolUse to BeforeTool, PostToolUse to AfterTool, UserPromptSubmit to BeforeAgent, Stop and SubagentStop to AfterAgent, and PreCompact to PreCompress. It writes `.gemini/settings.json`. — [migrate.ts](https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/commands/hooks/migrate.ts)
  - The Codex `/import` keeps only `type:"command"` handlers. — [hooks_cla.rs](https://github.com/openai/codex/blob/main/codex-rs/external-agent-migration/src/hooks_cla.rs)
- **What reads Claude hooks in place:**
  - Copilot and Grok read `.claude/settings.json` hooks directly. — [Copilot hooks](https://docs.github.com/en/copilot/reference/hooks-reference); [Grok hooks](https://docs.grok.com/build/features/hooks)
  - The Grok Build Agents Window (ex-Cursor) maps Claude events and doesn't support Notification, PermissionRequest or Glob. — [Third-party hooks](https://docs.grok.com/build/agents-window/reference/third-party-hooks.md)
  - Codex does not read `.claude/settings.json`. — [Codex hooks](https://learn.chatgpt.com/docs/hooks)

#### MCP
- **`.mcp.json` as-is:** read by Claude Code, Copilot CLI (project, trusted) and Grok Build (compat). — [Copilot MCP](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers); [Grok MCP](https://docs.grok.com/build/features/mcp-servers)
- **Codex** needs TOML. The `/import` conversion:
  - `${VAR}` env values become `env_vars`; `Authorization: Bearer ${VAR}` becomes `bearer_token_env_var`; a `${VAR}` header becomes `env_http_headers`.
  - **SSE servers are dropped**, and any other `${...}` drops the server.
  - — [mcp.rs](https://github.com/openai/codex/blob/main/codex-rs/external-agent-migration/src/mcp.rs)
- **Gemini** drops `type`: `url` means SSE and `httpUrl` means HTTP. **agy** needs `serverUrl` and has no SSE. **Agent Plugins** needs `$schema` plus `type`, and forbids any `${VAR}` other than `PLUGIN_ROOT`/`PLUGIN_DATA`. — [Gemini MCP](https://geminicli.com/docs/tools/mcp-server/); [agy MCP](https://antigravity.google/docs/mcp/); [Spec 1.0.0](https://raw.githubusercontent.com/agentplugins/agent-plugins-spec/main/spec/1.0.0.md)
- **Timeout units:** milliseconds in Claude, Gemini and Kiro; seconds in Codex, Grok and goose. — [Kiro MCP](https://kiro.dev/docs/mcp/configuration.md); [Codex MCP](https://learn.chatgpt.com/docs/extend/mcp?surface=cli)

#### A Claude Code plugin under each other CLI
- **Copilot CLI: direct.**
  - `.claude-plugin/plugin.json` and `marketplace.json` are found 4th in lookup order.
  - Skills, commands, agents, hooks (PascalCase accepted; `CLAUDE_PLUGIN_ROOT` set) and `.mcp.json` all work.
  - Claude's default `.lsp.json` is not in its LSP lookup list.
  - — [Plugin reference](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-plugin-reference)
- **Grok Build: direct.** It "automatically reads Claude Code marketplaces, plugins, skills, MCPs, agents, hooks, and instruction files", including `extraKnownMarketplaces` from `~/.claude/settings.json`. — [Grok skills, plugins, marketplaces](https://docs.grok.com/build/features/skills-plugins-marketplaces.md)
- **Codex: partial.**
  - Kept: the legacy manifest, `skills/`, `.mcp.json`, `hooks/hooks.json` (after hash trust), and `CLAUDE_PLUGIN_ROOT`/`CLAUDE_PLUGIN_DATA`.
  - Commands migrate with the limits above. **Agents, LSP, output styles, monitors and `bin/` are not loaded.**
  - **Marketplace entries with `{"source":"github"}` are skipped** ("skipping marketplace plugin with unsupported source").
  - — [loader.rs](https://github.com/openai/codex/blob/main/codex-rs/core-plugins/src/loader.rs); [marketplace.rs](https://github.com/openai/codex/blob/main/codex-rs/core-plugins/src/marketplace.rs)
- **Gemini CLI: not supported.**
  - `gemini extensions` requires `gemini-extension.json`; a code search found no `claude-plugin` support, and the import request #17505 was closed not planned.
  - Manual mapping: skills copy as-is; MCP moves to the manifest's `mcpServers` with `${CLAUDE_PLUGIN_ROOT}` replaced by `${extensionPath}`; hooks go through `migrate`; commands become TOML.
  - — [Issue #17505](https://github.com/google-gemini/gemini-cli/issues/17505); [Extension reference](https://github.com/google-gemini/gemini-cli/blob/main/docs/extensions/reference.md)
- **agy: through its importer.**
  - `agy plugin import claude` reads only user-scope plugins from `~/.claude/plugins/installed_plugins.json`; `agy plugin import /path` imports one directory.
  - It converts the manifest, skills, commands (to skills), `.mcp.json` (to `mcp_config.json`, SSE flagged) and plugin hooks "where supported". CLAUDE.md becomes `rules/claude.md`.
  - — [Claude migration](https://antigravity.google/docs/migration/claude-code)

#### The reverse direction
- **Claude Code:** its plugin docs never mention Agent Plugins, and it is not on the compatible-clients list. It reads only `.claude-plugin/` manifests. — [compatible-clients.ts](https://github.com/agentplugins/agent-plugins-site/blob/main/lib/compatible-clients.ts); [Manifest reference](https://code.claude.com/docs/en/plugins/manifest-reference.md)
- **Agent Plugins elsewhere:**
  - Codex accepts only the 1.0.0 `$schema`, so a 1.1.0 manifest that Copilot accepts is "Unsupported" in Codex. — [plugin_namespace.rs](https://github.com/openai/codex/blob/main/codex-rs/utils/plugins/src/plugin_namespace.rs)
  - The Grok Agents Window loads Agent Plugins but doesn't expand `${PLUGIN_ROOT}`. — [Plugins reference](https://docs.grok.com/build/agents-window/reference/plugins.md)
- **Gemini extensions elsewhere:** agy imports them with `agy plugin import gemini` (commands become skills; hooks, policies and TOML commands are not covered). goose loads `gemini-extension.json` as a plugin manifest. — [agy migration from Gemini CLI](https://antigravity.google/docs/cli/gcli-migration/); [goose plugins](https://goose-docs.ai/docs/guides/context-engineering/plugins.md)

### Inferences

**Portability matrix** (inferred from the findings above):

| Component | Moves as-is | Needs translation or is lost |
|---|---|---|
| SKILL.md | Everywhere, once copied into each CLI's directory | Claude extras stripped for Codex and Gemini |
| `.mcp.json` | claude, copilot, grok | Translate for codex (TOML), gemini (`settings.json`), agy (`mcp_config.json`) |
| Commands | claude, copilot, grok | Gemini needs TOML; codex and agy need skills (argument placeholders lost) |
| Subagents | claude, copilot, grok | Codex needs TOML; agy and gemini need a re-map |
| Hooks | claude, copilot, grok (same schema family) | Re-map events and tool names for codex, gemini, agy; Codex also needs hash trust |
| LSP, output styles, monitors, `bin/`, `userConfig`, themes | Claude only | Lost elsewhere |

- **For conversion:** an importer should generate per-CLI outputs from one neutral model, as rulesync does, rather than copy plugin folders. It should keep hooks off by default where trust must be seeded (Codex, Grok, Copilot, Gemini).

### Gaps
- **Copilot:** whether it honours Claude output styles or `.lsp.json` is undocumented.
- **Grok:** whether its Claude compatibility covers commands, LSP and output styles is undocumented.
- **agy:** whether `agy plugin install <github-url>` accepts a Claude-format repo without running `import` is undocumented.
- **Codex:** for Agent Plugins, whether the default MCP file is `mcp.json` or `.mcp.json` conflicts between the docs and a reading of `loader.rs`.

## 5. Pinning and integrity: commit SHAs, tree digests, signed tags, sha256 indexes, marketplace updates

### Takeaway
- **Plugin systems:** the six CLIs pin by git ref or full commit SHA in marketplace entries. Claude Code and Copilot also accept sha256-checked archives, and Grok's official marketplace pins and re-verifies every entry's SHA.
- **Lockfiles:** only the installers keep them. `npx skills` (commit + content hash), `gh skill` (git tree SHA, `--pin`) and rulesync (40-hex SHA + sha256 integrity) record what was installed.
- **The well-known index** is the only skill-distribution format with a mandatory sha256 digest.
- **Signatures:** no CLI or installer verifies signed tags or Sigstore signatures by default. Signing exists only in opt-in vendor tooling (Chainguard `chainctl --verify`, NVIDIA OMS `model_signing verify`).

### Cited Findings

#### Plugin marketplace pinning and updates, per CLI
- **Claude Code:**
  - **Pins:** `ref` (branch or tag) or `sha` (full 40-character commit, which wins) on `github`, `url` and `git-subdir` sources. `archive{url,sha256}` refuses a mismatch. `--accept-command <sha256>` covers command sources. A marketplace `ref` can be a commit SHA (v2.1.324+).
  - **Versions:** the plugin's version is plugin.json `version`, else the entry's `version`, else the 12-character commit SHA (the archive's sha256 for archives). A set `version` keeps users on the cached copy until it is bumped; "Omit `version` everywhere to track commits".
  - **Auto-update:** interactive only, after a random delay of up to 10 minutes. On by default for official Anthropic marketplaces, off for third parties.
  - **Dependencies:** semver ranges resolve against `<plugin>--v<version>` git tags.
  - — [Marketplace reference](https://code.claude.com/docs/en/plugins/marketplace-reference); [Loading](https://code.claude.com/docs/en/plugins/loading); [Dependencies](https://code.claude.com/docs/en/plugins/dependencies)
- **Codex:**
  - **Pins:** `owner/repo@ref` or `--ref` on the marketplace; `ref`/`sha` on `url` and `git-subdir` sources; npm `version`.
  - **Updates:** `marketplace upgrade` checks the ref with `git ls-remote` and re-clones when it changes. The cache is keyed on the manifest `version`, so a change needs a version bump.
  - **Admin control:** `requirements.toml` `restrict_to_allowed_sources` matches Git URL plus exact `ref`.
  - — [marketplace_upgrade.rs](https://github.com/openai/codex/blob/main/codex-rs/core-plugins/src/marketplace_upgrade.rs); [store.rs](https://github.com/openai/codex/blob/main/codex-rs/core-plugins/src/store.rs); [Managed configuration](https://learn.chatgpt.com/docs/enterprise/managed-configuration)
- **Copilot CLI:**
  - **Pins:** `ref` and `sha` (full 40 characters since 1.0.70, 2026-07-09). HTTPS ZIP sources with an optional SHA-256 since 1.0.121 (2026-12-04). `version` is metadata only.
  - **Updates:** `awesome-copilot` plugins auto-update in trusted folders (skipped in CI; off with `COPILOT_AUTO_UPDATE=false`). Other marketplaces opt in with `"autoUpdate": true`.
  - — [Plugin reference](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-plugin-reference); [Changelog](https://github.com/github/copilot-cli/blob/main/changelog.md)
- **Grok Build:**
  - Every remote entry in the official marketplace is pinned as `{"source":"url","url":"…git","sha":"<40-hex>"}`, and "Grok Build re-verifies `git rev-parse HEAD == sha` after cloning".
  - Users can require SHAs with `require_sha = true` or `GROK_MARKETPLACE_REQUIRE_SHA=1`.
  - — [xai-org/plugin-marketplace](https://github.com/xai-org/plugin-marketplace); [1.x plugins guide](https://raw.githubusercontent.com/xai-org/grok-build/main/crates/codegen/xai-grok-pager/docs/user-guide/09-plugins.md)
- **Gemini CLI:**
  - **Pins:** `--ref` (a release tag or git ref). Release installs compare the latest tag; git installs compare `git ls-remote` with the local HEAD.
  - **Content signature:** since #30441 (2026-11-25), a per-file SHA-256 rolled into a sorted signature triggers re-consent on update.
  - **Registry:** `geminicli.com/extensions.json` has no digests.
  - — [Releasing](https://geminicli.com/docs/extensions/releasing/); [contentSignature.ts](https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/config/extensions/contentSignature.ts)
- **Antigravity CLI:** no lockfile, pin or digest is documented. — [agy plugins](https://antigravity.google/docs/cli/plugins)

#### Installer lockfiles and tree digests
- **`npx skills`:**
  - `skills-lock.json` v2 holds `commit` and `computedHash` (SHA-256 over path- and length-framed files), with `--frozen-lockfile` in CI.
  - The global lock v3 holds `skillFolderHash`, the GitHub tree SHA.
  - skills.sh packs carry `treeHash`, a `skills-sh-tree-v2` SHA-256.
  - — [README](https://github.com/vercel-labs/skills/blob/main/README.md); [global.ts](https://github.com/vercel-labs/skills/blob/main/src/lock/global.ts); [skills-sh.ts](https://github.com/vercel-labs/skills/blob/main/src/sources/skills-sh.ts)
- **`gh skill`:** `--pin <tag|sha>`; `github-tree-sha` is written into SKILL.md metadata; `update` compares tree SHAs and skips pinned skills. `gh skill publish` offers immutable releases, but `install` does not verify attestations. — [install.go](https://github.com/cli/cli/blob/trunk/pkg/cmd/skills/install/install.go); [publish.go](https://github.com/cli/cli/blob/trunk/pkg/cmd/skills/publish/publish.go)
- **rulesync:** `rulesync.lock` with a 40-hex `resolvedRef` and `integrity: sha256-<hex>`; `install --frozen` refuses a mismatch. — [sources-lock.ts](https://github.com/dyoshikawa/rulesync/blob/aa35c2d11f8f5b214ef197fb4c9af21552dedafa/src/lib/sources-lock.ts)
- **ClawHub:** fingerprints (SHA-256 over `<path>:<sha256>` lines) but its lockfile has no hash. — [skills.ts](https://github.com/openclaw/clawhub/blob/main/packages/clawhub/src/skills.ts)

#### sha256 in the .well-known index
- **Format:** `digest: "sha256:<64 hex>"` over the exact bytes at `url`. Clients MUST verify before use and before unpacking.
- **What a digest covers:** transit integrity, not content safety.
- **Name mismatch:** the advertised name can differ from the archive's SKILL.md name (see Seal Security in section 3).
- **Reproducible archives:** `tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='UTC 2020-01-01' | gzip -n`.
- — [RFC](https://github.com/cloudflare/agent-skills-discovery-rfc); [Evil Martians](https://evilmartians.com/chronicles/publishing-agent-skills-discovery-index); [Seal Security](https://www.seal.security/blog/silent-overwrite-of-agent-skills)

#### Signatures
- **Chainguard (beta, page updated 2026-11-30):**
  - Sigstore bundles on skill digests at `skills.cgr.dev`.
  - Verify with `chainctl skills verify <ref>`, or `cosign verify --certificate-oidc-issuer=https://issuer.enforce.dev --certificate-identity=<org SKILLS identity> <ref>@sha256:…`.
  - `chainctl skills install --verify` refuses unverified skills.
  - — [Chainguard verify](https://www.chainguard.dev/docs/chainguard/agent-skills/verifying-skills)
- **NVIDIA:** OpenSSF Model Signing over the whole skill or plugin folder (`skill.oms.sig` / `plugin.oms.sig`). Verify with `model_signing verify certificate <DIR> --signature <DIR>/skill.oms.sig --certificate_chain nv-agent-root-cert.pem`, pointed at the installed caches `~/.claude/plugins/cache/nvidia-official/...` and `~/.codex/plugins/cache/nvidia-official/...`. — [NVIDIA signing](https://docs.nvidia.com/skills/signing-agent-skills.md)
- **Spec status:** Agent Plugins 1.0.0 defines no integrity, signing or pinning; FUTURE_CONSIDERATIONS lists provenance and signatures as undefined. — [Spec 1.0.0](https://raw.githubusercontent.com/agentplugins/agent-plugins-spec/main/spec/1.0.0.md); [FUTURE_CONSIDERATIONS](https://github.com/agentplugins/agent-plugins-spec/blob/main/FUTURE_CONSIDERATIONS.md)

### Inferences
**Signatures in the six CLIs:** no doc or source file read for any of the six describes verifying Sigstore, OMS or signed-tag signatures when installing plugins or skills. Signature checks happen only when the vendor tools above are run separately. This is a negative finding from what was read, not a documented statement.

**Recipe for an importer:**
- Resolve every source to a full 40-hex commit.
- Record the git tree SHA of each skill folder (comparable with `gh skill` / `skills` `skillFolderHash`), plus a content hash computed the way `computedHash` is.
- Write marketplace entries with `sha` for Claude, Copilot and Codex (`url` or `git-subdir`, never `github`, for Codex) and `@<sha>` for Grok.
- Set `version` deliberately: Claude and Codex caches key on it.
- Turn off auto-update everywhere in containers: `DISABLE_AUTOUPDATER`, `COPILOT_AUTO_UPDATE=false`, Grok `plugin_auto_update = false` / `--no-auto-update`, `AGY_CLI_DISABLE_AUTO_UPDATE=true`.
- Treat signatures as an optional extra check where the publisher offers them.

### Gaps
- **Signed tags:** no source shows any CLI or installer verifying signed git tags.
- **npm provenance:** whether Claude Code or Codex verify npm provenance for npm-source plugins was not checked.
- **skills.sh snapshot hash:** the `/api/download` `hash` field's algorithm is unpublished; in one spot check it matched none of the CLI's algorithms, and the CLI ignores it.
- **Codex updates:** whether `marketplace upgrade` updates plugins that are already installed is undocumented; the code refreshes only the marketplace checkout.
