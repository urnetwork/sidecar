# Evidence for question 2: how multi-client installers detect agents and present a choice

Read on 2026-12-07 from each tool's source on its default branch and its README. Versions come from the npm registry's `latest` tag that day: `skills` 1.10.1, `add-mcp` 2.6.1, `install-mcp` 1.10.2, `@smithery/cli` 4.11.1, `@intellectronica/ruler` 0.3.46, `rulesync` 43.20.1, and `@michaellatman/mcp-get` 1.0.116 (deprecated).

## Vercel `skills` (`npx skills add`)

Repository: [vercel-labs/skills](https://github.com/vercel-labs/skills)

Detection:
- [README](https://github.com/vercel-labs/skills/blob/HEAD/README.md): "The CLI detects installed agents and lets you choose where skills are installed."
- [src/agents/definitions.ts](https://github.com/vercel-labs/skills/blob/HEAD/src/agents/definitions.ts): each agent has a `detectInstalled` check that tests whether a directory exists. Examples are `existsSync(claudeHome)`, `existsSync(join(home, '.cursor'))` and `existsSync(join(home, '.gemini'))`; the full list is in evidence-detection.md.
- [src/agents/detect.ts](https://github.com/vercel-labs/skills/blob/HEAD/src/agents/detect.ts) works out whether the CLI is running inside an agent, using `@vercel/detect-agent`:
  - "Returns true if the CLI is running inside a detected AI agent. When true, the CLI should skip interactive prompts and use sensible defaults."
  - "@vercel/detect-agent treats any CURSOR_TRACE_ID as a Cursor agent, but that variable is also present in Cursor's integrated terminal for regular user sessions. Require stronger execution signals before enabling agent mode." In code, the stronger signals are `CURSOR_AGENT` or `CURSOR_EXTENSION_HOST_ROLE === 'agent-exec'`.
  - "Claude Code sets `claude-code_2-1-326_agent`" (in `AI_AGENT`).

Selection and preselection, from [src/commands/add/targets.ts](https://github.com/vercel-labs/skills/blob/HEAD/src/commands/add/targets.ts) and [add.ts](https://github.com/vercel-labs/skills/blob/HEAD/src/commands/add/add.ts):
- "Decide which agents to install to: `--agent`, else the detected agents, else a prompt."
- `if (installedAgents.length === 1 || options.yes) { // Auto-select detected agents + ensure universal agents are included`
- When more than one agent is detected and there is no `--yes`, it calls `pickInteractively()`, which leads to `selectAgentsInteractive`. There, `initialSelected` is the last-used agents (`getLastSelectedAgents()`), or `[]` when there is no history. Detected agents are not preselected; the spinner reports `Detected ${n} of ${total} supported agents: ${names}`.
- With no agents detected, `promptForAgents` preselects history, or else the default `['claude-code', 'opencode', 'codex', 'grok']`.
- "Shows universal agents as locked (always selected)". These are the agents that read `.agents/skills`.
- "Auto-enable non-interactive mode when running inside an AI agent", which sets `options.yes = true` and targets the host agent.

Flags, from [docs/commands.md](https://github.com/vercel-labs/skills/blob/HEAD/docs/commands.md):
- "`-g, --global` | Install to user directory instead of project"
- "`-a, --agent <agents...>` | Target specific agents"
- "`--copy` | Copy files instead of symlinking to agent directories"
- "`-y, --yes` | Skip all confirmation prompts"
- "`--all` | Install all skills to all agents without prompts"
- Example: "# Non-interactive installation (CI/CD friendly) npx skills add vercel-labs/agent-skills --skill frontend-design -g -a claude-code -y"
- For remove, `--all` is "Shorthand for `--skill '*' --agent '*' -y`", and "`--all` (and `--skill '*'`) only removes skills recorded in the lock file".
- From add.ts: "The --json flag requires --yes (or --all) to run non-interactively."

Without a terminal:
- targets.ts: "Without a TTY the prompt cannot collect input at all: stdin EOF cancels it immediately. Exiting 0 there reports success to scripts and CI even though nothing was installed, so exit non-zero and point at the non-interactive flags instead. A deliberate interactive cancel still exits 0."
- CI is detected through [src/utils/ci.ts](https://github.com/vercel-labs/skills/blob/HEAD/src/utils/ci.ts) by checking `CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `CIRCLECI`, `TRAVIS`, `BUILDKITE`, `JENKINS_URL` and `TEAMCITY_VERSION`.

Preview:
- add.ts builds an "Installation Summary" with `buildSummaryPathLines` and `buildTargetSummaryLines`, and adds `overwrites:` lines from `checkInstallPlan`.
- It then asks "Proceed with installation?" unless `options.yes` is set.

When one target fails:
- add.ts: "A skill is failed if any target failed, otherwise installed."
- "if (failed.length > 0 || jsonResults.some((result) => result.status === 'skipped')) { process.exitCode = 1;"

## `add-mcp` (Neon)

Repository: [neon-solutions/add-mcp](https://github.com/neon-solutions/add-mcp)

Detection and preselection, from the [README](https://github.com/neon-solutions/add-mcp/blob/HEAD/README.md) section "Smart Detection":
- Default (project mode): "Detects project-level config files (`.cursor/`, `.vscode/`, `.mcp.json`, etc.)"; "Selects detected agents (have project config in the current directory) by default"; "Shows detected agents plus all other supported agents for selection".
- With `-g` (global mode): "Detects all globally-installed agents (including Claude Desktop, Codex, Zed)" and "Selects detected agents by default".
- No agents detected: "Interactive mode: Defaults to the last selection and shows all agents for selection". "With `--yes`: Installs to all project-capable agents (project mode) or all global-capable agents (global mode)".
- [src/agents.ts](https://github.com/neon-solutions/add-mcp/blob/HEAD/src/agents.ts) uses `detectGlobalInstall` checks that test directory existence. Its picker offers "Same as last time", "All available agents" and "Select specific agents".

Flags, from the README:
- "`-g, --global`", "`-a, --agent <agent>` ... Can be repeated.", "`-y, --yes` | Skip all confirmation prompts", "`--all` | Install to all agents", "`--gitignore` | Add generated config files to `.gitignore`".
- Remove: "`-y, --yes` | Remove all matches without prompting"

Preview, from [src/index.ts](https://github.com/neon-solutions/add-mcp/blob/HEAD/src/index.ts):
- `p.note(summaryLines.join("\n"), "Installation Summary")`, listing Server, Type and Scope with the agents and their paths.
- Then, unless `--yes`: `p.confirm({ message: "Proceed with installation?" })`.

When one target fails:
- index.ts prints a "✓ <agent>: <path>" note for each success and `Failed to install to ${failed.length} agent(s)` with "✗ <agent>: <error>" for each failure, then sets `process.exitCode = 1`.

File writing:
- [src/formats/json.ts](https://github.com/neon-solutions/add-mcp/blob/HEAD/src/formats/json.ts):
  - "/** Preserves comments and formatting when possible */". It uses `jsonc.modify` with `jsonc.applyEdits`, and `detectIndent` to keep the file's indentation.
  - "jsonc-parser reads a UTF-8 byte order mark as an invalid symbol", so it strips the BOM.
  - On invalid JSON: "`${filePath} is not valid JSON: ... add-mcp left the file unchanged.`"
- [src/formats/toml.ts](https://github.com/neon-solutions/add-mcp/blob/HEAD/src/formats/toml.ts): `const content = TOML.stringify(mergedConfig); writeFileSync(filePath, content);`, using `smol-toml`. It re-serializes the whole file and has no comment-preserving path.
- README:
  - "Copilot writes replace the file with strict JSON, so comments in that file are dropped (including global `~/.copilot/mcp-config.json`)."
  - "`.mcp.json` is shared with Claude Code: removing a server from either agent removes it for both."
  - "Hermes Agent keeps MCP servers under `mcp_servers` in the same `config.yaml` as its other settings; add-mcp edits only that entry and keeps the file's comments."

## `install-mcp` (supermemory)

Repository: [supermemoryai/install-mcp](https://github.com/supermemoryai/install-mcp)
- [README](https://github.com/supermemoryai/install-mcp/blob/HEAD/README.md): usage is always `npx install-mcp <target> --client <name>`.
- [src/commands/install.ts](https://github.com/supermemoryai/install-mcp/blob/HEAD/src/commands/install.ts):
  - Without a valid `--client`, it prompts with `logger.prompt("Select a client to install for:", ...)`, listing all supported clients. It does not detect anything.
  - `--yes` means "Skip confirmation prompt". Otherwise it asks `Install MCP server "${name}" in ${client}?`.
- [src/client-config.ts](https://github.com/supermemoryai/install-mcp/blob/HEAD/src/client-config.ts):
  - JSON: "Always use jsonc-parser for JSON files to support comments".
  - TOML: `configContent = TOML.stringify(mergedConfig)` with `@iarna/toml`, which re-serializes the file.
  - Claude Code target `~/.claude.json` (project `.mcp.json`); Codex `CODEX_HOME || ~/.codex` + `config.toml`.

## Smithery CLI

Repository: `smithery-ai/cli` now redirects to [arcadeai-labs/smithery-cli](https://github.com/arcadeai-labs/smithery-cli). This was observed from the HTTP 301 `location:` header on 2026-12-07.
- [README](https://github.com/arcadeai-labs/smithery-cli/blob/HEAD/README.md): `smithery mcp add <url>  # Add an MCP server connection`. Skills are delegated: "npx skills add <skill>".
- [src/index.ts](https://github.com/arcadeai-labs/smithery-cli/blob/HEAD/src/index.ts):
  - "-c, --client <name>"; example `smithery mcp add exa --client claude`.
  - "Note: 'install' is deprecated. Use 'smithery mcp add <server> --client <name>' instead."
  - Analytics flag: `const isAgent = allFlags.includes("json") || !process.stdin.isTTY`.
- [src/config/clients.ts](https://github.com/arcadeai-labs/smithery-cli/blob/HEAD/src/config/clients.ts): Claude Code, Gemini CLI and Codex use `install: { method: "command", command: "gemini" | "codex" | ... }`, with command templates. Cursor uses the file `~/.cursor/mcp.json`.
- [src/lib/client-config-io.ts](https://github.com/arcadeai-labs/smithery-cli/blob/HEAD/src/lib/client-config-io.ts):
  - It runs `execFileSync(command, args)` for command clients.
  - Plain JSON is written with `fs.writeFileSync(configPath, JSON.stringify(finalConfig, null, 2))`, which drops comments.
  - JSONC is written with `comment-json`: "Parse existing config preserving comments".
- [src/utils/client.ts](https://github.com/arcadeai-labs/smithery-cli/blob/HEAD/src/utils/client.ts): `isClientRunning` uses `tasklist /FI "IMAGENAME eq ...exe"` on Windows, `pgrep -x` on macOS and `pgrep -f` on Linux, then calls `promptForRestart`.

## `mcp-get`

- npm registry, `@michaellatman/mcp-get` latest 1.0.116, published 2025-11-09. The version's `deprecated` field reads: "This package is no longer maintained. We recommend Smithery at https://smithery.ai for MCP server management." The package description reads "[DEPRECATED] We recommend Smithery". Source: [npm package page](https://www.npmjs.com/package/@michaellatman/mcp-get).

## Docker MCP Toolkit (`docker mcp client connect`)

Repository: [docker/mcp-gateway](https://github.com/docker/mcp-gateway)
- [mcp_client_connect.md](https://github.com/docker/mcp-gateway/blob/HEAD/docs/generator/reference/mcp_client_connect.md): "Connect the Docker MCP Toolkit to a client. Supported clients: claude-code claude-desktop cline codex continue crush cursor gemini goose gordon kiro lmstudio opencode sema4 vscode zed". Its options are "`-g`, `--global` ... Change the system wide configuration or the clients setup in your current git repo." and "`-q`, `--quiet` ... Only display errors."
- [mcp_client_ls.md](https://github.com/docker/mcp-gateway/blob/HEAD/docs/generator/reference/mcp_client_ls.md): "List client configurations", with `--json`.
- [pkg/client/config.yml](https://github.com/docker/mcp-gateway/blob/HEAD/pkg/client/config.yml) holds, per client, `installCheckPaths`, per-OS `paths`, and `yq` edit expressions. For claude-code the expressions are `set: .mcpServers[$NAME] = $JSON` and `del: del(.mcpServers[$NAME])`.
- [pkg/client/global.go](https://github.com/docker/mcp-gateway/blob/HEAD/pkg/client/global.go): `_, err := os.Stat(os.ExpandEnv(path))` decides `IsInstalled`. Writing is `return os.WriteFile(file, data, 0o644)`, which replaces the whole file in place.
- [pkg/client/codex_handler.go](https://github.com/docker/mcp-gateway/blob/HEAD/pkg/client/codex_handler.go): it reads `toml.Unmarshal(data, &config)` into `map[string]any` and writes `toml.Marshal(config)` with `os.WriteFile(configPath, output, 0o644)`.
- Test fixture [zed-append/original.jsonc](https://github.com/docker/mcp-gateway/blob/HEAD/pkg/client/testdata/add_del/zed-append/original.jsonc) begins with nine `//` comment lines ("// Zed settings ..."). The expected [after-add.json](https://github.com/docker/mcp-gateway/blob/HEAD/pkg/client/testdata/add_del/zed-append/after-add.json) is the single line `{"foo":true,"context_servers":{"something":{},"my-server":{...}}}`: comments are gone and the file is minified.

## ruler (agent rules and MCP config sync)

Repository: [intellectronica/ruler](https://github.com/intellectronica/ruler), [README](https://github.com/intellectronica/ruler/blob/HEAD/README.md)
- Defaults: "**Ruler's built-in defaults** (all agents enabled, standard output paths, MCP enabled with 'merge')", with `default_agents = [...]` in `ruler.toml`.
- "`--agents <agent1,agent2,...>` | Comma-separated agent names to target"
- "`--mcp-overwrite` | Overwrite native MCP config instead of merging."
- "`--backup` | Enable creation of `.bak` backup files (default: from config or enabled)." / "`--no-backup` | Disable creation of `.bak` backup files."
- "`--dry-run` | Preview changes without writing files."
- "The `revert` command safely undoes all changes made by `ruler apply`, restoring your project to its pre-ruler state. It intelligently restores files from backups (`.bak` files) when available, or removes generated files that didn't exist before."
- revert's own options: "`--keep-backups` | Keep backup files (.bak) after restoration (default: false)" and "`--dry-run` | Preview changes without actually reverting files".
- No detection: agents are chosen by flags, config, or the default "all agents enabled".

## ToolHive (Stacklok)

Paraphrase from a WebFetch extraction of [Client configuration](https://docs.stacklok.com/toolhive/guides-cli/client-configuration):
- "ToolHive detects clients based on the presence of the client's configuration file in its default location."
- `thv client setup` is the interactive discovery and selection flow. `thv client register <CLIENT_NAME>`, `thv client status`, `thv client list-registered` and `thv client remove <CLIENT_NAME>` are the other commands.
- The page documents no `--all` flag, no preview, no backup, and no handling for an update that fails.
- "You might need to restart your client application for the configuration to take effect."

## rulesync

- npm `rulesync` 43.20.1, repository [dyoshikawa/rulesync](https://github.com/dyoshikawa/rulesync). It generates per-tool files from `.rulesync/`. I did not read its detection or failure handling (gap).
