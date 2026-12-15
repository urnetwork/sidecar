# Finding coding-agent harnesses, removing your own entries from their configs, uninstalling, and doctor commands (as of 2026-12-07)

Method: I read the official docs (as their `.md` versions where offered) and the installers' and tools' own source on their default branches, all on 2026-12-07. I never ran an installer. Exact quotes are in `evidence-detection.md` (question 1), `evidence-installers.md` (2), `evidence-uninstall.md` (3), `evidence-config-edits.md` (4) and `evidence-doctor.md` (5). No research papers were used.

## 1. Signals that each harness is installed, without running it

### Takeaway
Each harness leaves files you can check: a binary at a few known paths (now mostly `~/.local/bin` or `%LOCALAPPDATA%`) and its own home folder. But home folders are shared or created by sibling products, so "the folder exists" over-reports. Two big changes landed in 2026:
- Gemini CLI's consumer users moved to Antigravity CLI (`agy`) on 2026-06-18.
- Cursor became Grok Build (late November 2026). Its desktop app and the legacy `cursor-agent` still use `~/.cursor`, and the new TUI `grok` uses `~/.grok`.

### Cited Findings

#### Claude Code (`claude`)
- Install methods: a native installer (`install.sh`, `install.ps1` or `install.cmd`), two Homebrew casks (`claude-code` for stable, `claude-code@latest`), WinGet `Anthropic.ClaudeCode`, signed apt/dnf/apk repos (package `claude-code`), and npm `@anthropic-ai/claude-code` — [setup](https://code.claude.com/docs/en/setup).
- The native launcher is `~/.local/bin/claude`, "a symlink into `~/.local/share/claude/versions/`". On Windows it is `%USERPROFILE%\.local\bin\claude.exe` — [setup](https://code.claude.com/docs/en/setup), [troubleshoot-install](https://code.claude.com/docs/en/troubleshoot-install).
- Other places a binary can live — [troubleshoot-install](https://code.claude.com/docs/en/troubleshoot-install):
  - a legacy npm install in `~/.claude/local/`;
  - the npm global prefix;
  - a private copy inside the VS Code extension, which is not on PATH.
- On Windows, an old Claude Desktop puts a `Claude.exe` in `WindowsApps` that wins on PATH — [troubleshoot-install](https://code.claude.com/docs/en/troubleshoot-install).
- The installer itself creates `~/.claude/downloads` and then runs `claude install` — [install.sh](https://claude.ai/install.sh).
- Config files:
  - MCP servers: `~/.claude.json`, which Claude Code "writes for itself" and which holds user- and local-scope MCP servers and trust state; projects use `.mcp.json` — [settings](https://code.claude.com/docs/en/settings), [mcp](https://code.claude.com/docs/en/mcp).
  - Hooks: the `hooks` key in `~/.claude/settings.json`, which is strict JSON. A file watcher picks up hook edits — [settings](https://code.claude.com/docs/en/settings), [hooks](https://code.claude.com/docs/en/hooks).
  - Skills: `~/.claude/skills/<name>/SKILL.md`. The folder name `synced` is reserved — [skills](https://code.claude.com/docs/en/skills).
  - `CLAUDE_CONFIG_DIR` moves both `~/.claude` and `.claude.json`. On Windows, `~` means `%USERPROFILE%` — [claude-directory](https://code.claude.com/docs/en/claude-directory).
- False positive: "The VS Code extension, the JetBrains plugin, and the Desktop app also write to `~/.claude/`" — [setup](https://code.claude.com/docs/en/setup).
- `~/.claude.json` is created when a session starts or a subcommand runs, "but not for `--version` or `--help`" — [claude-directory](https://code.claude.com/docs/en/claude-directory).

#### OpenAI Codex CLI (`codex`)
- Install methods: the standalone `curl -fsSL https://chatgpt.com/codex/install.sh | sh` or `irm …/install.ps1 | iex`; npm `@openai/codex`; and `brew install --cask codex` — [Codex CLI](https://learn.chatgpt.com/docs/codex/cli).
- The standalone binary goes in `CODEX_INSTALL_DIR`, by default `~/.local/bin` or `%LOCALAPPDATA%\Programs\OpenAI\Codex\bin`. Its package cache is `CODEX_HOME/packages/standalone`. `CODEX_HOME` defaults to `~/.codex` and "must already exist" if you set it — [env vars](https://learn.chatgpt.com/docs/config-file/environment-variables).
- Config: `~/.codex/config.toml`; project `.codex/config.toml`, loaded only for trusted projects; and `/etc/codex/config.toml` — [config basics](https://learn.chatgpt.com/docs/config-file/config-basic).
- MCP servers: `[mcp_servers.<name>]` tables, and `codex mcp add` — [MCP](https://learn.chatgpt.com/docs/extend/mcp).
- Hooks: `$CODEX_HOME/hooks.json` (on Windows `%USERPROFILE%\.codex\hooks.json`), `/etc/codex/hooks.json`, `%ProgramData%\OpenAI\Codex\hooks.json`, or inline `[hooks]` in config.toml. "Non-managed hooks must be reviewed and trusted before they run". Trust is recorded against the hook's hash, so new or changed hooks are "skipped until trusted" — [Hooks](https://learn.chatgpt.com/docs/hooks).
- Skills: user skills go in `$HOME/.agents/skills` and admin skills in `/etc/codex/skills`. "Codex detects skill changes automatically" — [Build skills](https://learn.chatgpt.com/docs/build-skills).
- The desktop surface is now a Codex mode inside the ChatGPT desktop app ("Choose ChatGPT or Codex") — [ChatGPT desktop app](https://learn.chatgpt.com/docs/app).
- The official installer works out how a `codex` was installed without running it. A path under `/opt/homebrew/*` or `/usr/local/*` on macOS means Homebrew; a first line of `#!/usr/bin/env node` means npm, or bun if the path contains `.bun`. It warns that "PATH order decides which one runs" — [install.sh](https://chatgpt.com/codex/install.sh).
- Recent changes: the docs moved to learn.chatgpt.com, and skills moved to `.agents/skills`. Grok Build still reads `~/.codex/skills` "for compatibility", which suggests that was the older location — [Grok AW skills](https://docs.grok.com/build/agents-window/skills).

#### Grok Build, formerly Cursor (`grok`, the desktop app, `cursor-agent`, `~/.cursor`)
- It runs in two places that "install separately": the Agents Window desktop app (downloaded from cursor.com/download) and the TUI `grok` — [install](https://docs.grok.com/build/agents-window/help/getting-started/install).
- TUI install: `curl -fsSL https://x.ai/cli/unified/install.sh | bash` or `irm https://x.ai/cli/unified/install.ps1 | iex` — [TUI overview](https://docs.grok.com/build/overview).
- What the TUI installer creates — [install.sh](https://x.ai/cli/unified/install.sh), [install.ps1](https://x.ai/cli/unified/install.ps1):
  - `$GROK_HOME` (default `~/.grok`) holding `downloads/`, `bin/{agent-host,grok,agent,gork}` and `config.toml`.
  - Links in `~/.local/bin` for `agent-host`, `grok`, `agent` and `gork`, plus `cursor-agent` if that name is free.
  - On Windows, `%USERPROFILE%\.grok\bin` added to the front of the user PATH, and MinGit in `%LOCALAPPDATA%\grok\git\`.
- TUI config — [settings](https://docs.grok.com/build/settings), [TUI MCP](https://docs.grok.com/build/features/mcp-servers), [TUI hooks](https://docs.grok.com/build/features/hooks), [skills](https://docs.grok.com/build/features/skills-plugins-marketplaces):
  - Settings: `~/.grok/config.toml` (Windows `%USERPROFILE%\.grok\config.toml`) and managed `~/.grok/managed_config.toml` or `/etc/grok/managed_config.toml`.
  - MCP servers: `[mcp_servers.<name>]` tables, and `grok mcp add|list|remove|doctor`.
  - Hooks: drop-in files `~/.grok/hooks/*.json`.
  - Skills: `~/.grok/skills/`.
  - It also reads Claude Code's MCP servers, hooks and skills, plus `.cursor/mcp.json` and `.cursor/hooks.json`.
- Desktop app — [customize](https://docs.grok.com/build/agents-window/customize-cursor), [AW hooks](https://docs.grok.com/build/agents-window/hooks), [AW skills](https://docs.grok.com/build/agents-window/skills):
  - It reads `~/.cursor/mcp.json`, `~/.cursor/hooks.json` (watched and "reload[ed] automatically"), `~/.cursor/skills/`, `~/.agents/skills/` and `~/.cursor/{agents,commands,plugins/local}`.
  - "`~/.agents/skills/` is the only directory both surfaces read".
- Legacy `cursor-agent` — [cursor.com/install](https://cursor.com/install):
  - It installs versions to `~/.local/share/cursor-agent/versions/<v>/` and links `~/.local/bin/agent` ("primary") and `~/.local/bin/cursor-agent` ("legacy name").
  - Its config folder is `CURSOR_CONFIG_DIR`, else `$XDG_CONFIG_HOME/cursor`, else `~/.cursor`.
  - The old Cursor CLI docs URL now serves the Grok TUI page.
- Not confirmed by official docs — [render-oss/cli#81](https://github.com/render-oss/cli/issues/81), 2026-12-03:
  - "The 3.32 desktop app installs as "Grok Build" with a `grok-build` command (`cursor` remains only as a compatibility command)".
  - The TUI's reading of `~/.cursor/skills` is a compatibility setting you can turn off (`[compat.cursor]`, `GROK_CURSOR_SKILLS_ENABLED=false`).
  - The rename date of 2026-11-30 comes only from secondary sources such as [eesel](https://www.eesel.ai/blog/grok-build).

#### Google Antigravity (`agy`, app, IDE extensions)
- CLI install — [get started](https://antigravity.google/docs/getting-started), [install flags](https://antigravity.google/docs/install):
  - `curl -fsSL https://antigravity.google/cli/install.sh | bash` installs `~/.local/bin/agy`.
  - On Windows, `irm …/install.ps1 | iex` or `install.cmd` installs to `C:\Users\<username>\AppData\Local\agy\bin`.
  - The installer appends PATH to your shell profile unless you pass `--skip-path`, and purges legacy `agy`/`antigravity` aliases unless you pass `--skip-aliases`.
- The app is `Antigravity.dmg` dragged into `/Applications` on macOS, an `.exe` installer on Windows, and a `tar.gz` (`./Antigravity`) on Linux. There are IDE extensions for VS Code, JetBrains, Visual Studio, Zed, Xcode and Eclipse — [get started](https://antigravity.google/docs/getting-started), [install](https://antigravity.google/docs/install).
- Shared config lives in `~/.gemini/config/` — [MCP](https://antigravity.google/docs/mcp), [hooks](https://antigravity.google/docs/hooks), [skills](https://antigravity.google/docs/skills):
  - `mcp_config.json`, used by the App, the IDE and the CLI; `agy mcp add` writes here.
  - `hooks.json`. The CLI ignores hooks in `~/.gemini/antigravity-cli/settings.json`.
  - `skills/`. The CLI also reads `~/.gemini/antigravity-cli/skills/` and `~/.gemini/skills/`.
  - Each project can have its own `.agents/mcp_config.json`, `.agents/hooks.json` and `.agents/skills/`.
- Each surface has its own data folder: `~/.gemini/antigravity` (App), `~/.gemini/antigravity-cli` (CLI) and `~/.gemini/antigravity-ide` (IDE) — [hooks](https://antigravity.google/docs/hooks).
- Changed: Smithery's client table still uses the older `~/.gemini/antigravity/mcp_config.json` — [Smithery clients.ts](https://github.com/arcadeai-labs/smithery-cli/blob/HEAD/src/config/clients.ts).
- `agy`'s first run migrates Gemini CLI setups through "An interactive checklist" — [gcli-migration](https://antigravity.google/docs/cli/gcli-migration).

#### Gemini CLI (`gemini`)
- Status: free, Google AI Pro and Google AI Ultra users "moved to Antigravity CLI on June 18, 2026". Gemini CLI now serves Gemini Code Assist Standard and Enterprise — [README](https://github.com/google-gemini/gemini-cli/blob/main/README.md).
- Install methods: npm `@google/gemini-cli`, `brew install gemini-cli` (a formula), MacPorts, Anaconda, or npx with no install — [installation](https://github.com/google-gemini/gemini-cli/blob/main/docs/get-started/installation.mdx).
- Config — [configuration](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md), [hooks](https://github.com/google-gemini/gemini-cli/blob/main/docs/hooks/index.md), [skills](https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/skills.md):
  - User: `~/.gemini/settings.json`. MCP servers go under `mcpServers` and hooks under `hooks`; project hooks are fingerprinted.
  - System: `/etc/gemini-cli/settings.json`, `C:\ProgramData\gemini-cli\settings.json` or `/Library/Application Support/GeminiCli/settings.json`.
  - Overrides: `GEMINI_CLI_SYSTEM_SETTINGS_PATH` and `GEMINI_CLI_HOME`.
  - Skills: `~/.gemini/skills/`, or its alias `~/.agents/skills/`.
- `~/.gemini` is also Antigravity's home. The 2026 installers still detect Gemini CLI by `existsSync(~/.gemini)` alone — [skills definitions.ts](https://github.com/vercel-labs/skills/blob/HEAD/src/agents/definitions.ts), [add-mcp agents.ts](https://github.com/neon-solutions/add-mcp/blob/HEAD/src/agents.ts).

#### GitHub Copilot CLI (`copilot`)
- Install methods: npm `@github/copilot`, WinGet `GitHub.Copilot`, `brew install --cask copilot-cli`, or `curl -fsSL https://gh.io/copilot-install | bash` — [install](https://docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/install-copilot-cli).
  - The script's `PREFIX` is `$HOME/.local` for a normal user and `/usr/local` for root.
- The config folder is `~/.copilot` (moved with `COPILOT_HOME`). Older XDG locations are migrated into it at startup — [config dir reference](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference).
  - `settings.json` is JSONC and can hold an inline `hooks` key. Writes "follow the symlink".
  - `mcp-config.json` holds `mcpServers`.
  - `skills/<name>/SKILL.md` and a `hooks/` folder.
  - `config.json` is internal state now; "Settings left in `config.json` are ignored". This is a recent change.
- `copilot mcp add` exists, and `/mcp add` takes effect "immediately without restarting" — [MCP](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers).

#### PATH for GUI-launched apps vs login shells
- macOS:
  - Apps started from the Dock or Finder don't get shell profile settings; VS Code spawns a shell to "resolve" them, with a 10 s timeout — [VS Code FAQ](https://code.visualstudio.com/docs/supporting/faq#_resolving-shell-environment-fails).
  - `path_helper`, which adds `/etc/paths` and `/etc/paths.d`, runs only from `/etc/zprofile` and `/etc/profile` — path_helper(8), local man page.
  - `<paths.h>` defines `_PATH_STDPATH` as `/usr/bin:/bin:/usr/sbin:/sbin`.
  - `launchctl config user path …` sets PATH for every service in the user domain, after a reboot — launchctl(1).
  - Terminal starts bash as a login shell that ignores `~/.bashrc` — [troubleshoot-install](https://code.claude.com/docs/en/troubleshoot-install).
- Linux:
  - The systemd system manager's PATH is fixed at `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin`; the user manager's "may be configured by the distribution" — [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html).
  - `environment.d` feeds services of the user manager, such as GNOME's terminal. Other shells inherit from whatever started them — [environment.d](https://www.freedesktop.org/software/systemd/man/latest/environment.d.html).
- Windows:
  - A child process inherits its parent's environment. Registry changes reach new processes after a `WM_SETTINGCHANGE` "Environment" broadcast — [Microsoft](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables).
  - A terminal inside an editor takes its PATH from the editor — [troubleshoot-install](https://code.claude.com/docs/en/troubleshoot-install).
- Package-manager bin folders:
  - npm puts global bins in `{prefix}/bin`, where the prefix is where node lives (often `/usr/local`); on Windows it is `%AppData%\npm` — [npm folders](https://docs.npmjs.com/cli/configuring-npm/folders).
  - Homebrew's prefix is `/opt/homebrew` on Apple Silicon and `/home/linuxbrew/.linuxbrew` on Linux — [Homebrew](https://docs.brew.sh/Installation).
  - The uninstaller still checks `/usr/local` for installs migrated from Intel — [uninstall.sh](https://github.com/Homebrew/install/blob/HEAD/uninstall.sh).

### Inferences
- Use three tiers of signal:
  1. A binary at an absolute candidate path, with symlinks resolved. `~/.local/bin/agent` can belong to Cursor's CLI or to Grok's `agent-host`.
  2. A marker that only that product writes, such as `~/.gemini/antigravity-cli`, `~/.gemini/settings.json` or `~/.grok/config.toml`.
  3. A bare shared folder such as `~/.claude`, `~/.gemini` or `~/.cursor`. Treat this as weak evidence.
- Search PATH only as a last step, and never from the background service's PATH. A LaunchAgent or systemd user unit sees the minimal PATH, and nvm, fnm or Homebrew bins appear only in interactive shells.
- Running a harness binary to detect it has costs: it may create state (Claude Code subcommands create `~/.claude.json`), start a self-update, or hang. Prefer reading files.
- Several harnesses read each other's files, so writing to all of them causes duplicates:
  - Grok's TUI loads Claude Code's MCP servers, hooks and skills.
  - Grok and Cursor read `~/.claude/skills` and `~/.codex/skills`.
  - Codex, Gemini CLI, Grok and Cursor all read `~/.agents/skills`.

### Gaps
- Not confirmed by official docs:
  - Grok Build's desktop bundle name, the `grok-build` shell command, its Windows install path, and the rename date.
  - The Antigravity app's install path on Windows.
  - Whether `~/.gemini` maps to `%USERPROFILE%\.gemini` on Windows. Likely, but not stated.
  - Whether the ChatGPT app's Codex mode reads `~/.codex`.
  - Claude Code's managed-settings paths for each OS (not fetched).
  - The format of files in Copilot's `hooks/` folder (the docs say "hook scripts").
- Linux desktop PATH conventions, such as Ubuntu's `~/.profile` adding `~/.local/bin`: I found no primary source.

## 2. How existing multi-client installers detect agents and present a choice

### Takeaway
The 2026 leaders, Vercel `skills` and Neon's `add-mcp`, work the same way:
- They detect clients only by whether each client's home folder exists.
- They show a summary of the exact files they will change, then ask for confirmation.
- They report ✓ or ✗ for each client, and exit 1 if any client failed.
- They have `-y`, `--all`, `-a`, `-g` and `--json` flags. Without a terminal, `skills` exits 1 and names the flags to use instead.

Single-client tools (`install-mcp`, Smithery) need `--client`, and `mcp-get` is deprecated. Docker's toolkit rewrites whole files and loses comments. ruler is the safest editor: it keeps `.bak` backups and offers `revert` and `--dry-run`.

### Cited Findings
- **Vercel `skills` 1.10.1** ([repo](https://github.com/vercel-labs/skills))
  - Detection: `detectInstalled` checks whether a folder exists — [definitions.ts](https://github.com/vercel-labs/skills/blob/HEAD/src/agents/definitions.ts).
    - `CLAUDE_CONFIG_DIR` or `~/.claude`
    - `CODEX_HOME`, `~/.codex` or `/etc/codex`
    - `~/.cursor`, `~/.gemini` and `~/.copilot`
    - `GROK_HOME` or `~/.grok`
    - `~/.gemini/antigravity` and `~/.gemini/antigravity-cli`
  - It also checks whether it is running inside an agent, through env vars via `@vercel/detect-agent`. If so, it assumes `--yes` and targets that agent — [detect.ts](https://github.com/vercel-labs/skills/blob/HEAD/src/agents/detect.ts), [add.ts](https://github.com/vercel-labs/skills/blob/HEAD/src/commands/add/add.ts).
  - Preselection — [targets.ts](https://github.com/vercel-labs/skills/blob/HEAD/src/commands/add/targets.ts):
    - One agent detected, or `--yes`: the detected agents are selected without a picker. The final confirmation still appears unless `--yes`.
    - Several detected: a multiselect that preselects the agents you chose last time, not the detected ones.
    - None detected: a prompt with defaults of claude-code, opencode, codex and grok.
    - Agents that read `.agents/skills` are shown "locked (always selected)".
  - Flags: `-a/--agent`, `-g/--global`, `-y/--yes`, `--all` (all skills to all agents, no prompts), `--copy`, and `--json` (which requires `--yes`) — [commands.md](https://github.com/vercel-labs/skills/blob/HEAD/docs/commands.md).
  - Without a TTY, a prompt cancelled by end of input exits non-zero and points to the non-interactive flags — [targets.ts](https://github.com/vercel-labs/skills/blob/HEAD/src/commands/add/targets.ts).
  - Preview: an "Installation Summary" with each path and any `overwrites:` lines, then "Proceed with installation?" — [add.ts](https://github.com/vercel-labs/skills/blob/HEAD/src/commands/add/add.ts).
  - Failures: "A skill is failed if any target failed", and `process.exitCode = 1` — [add.ts](https://github.com/vercel-labs/skills/blob/HEAD/src/commands/add/add.ts).
  - Removal is `skills remove`. Its `--all` removes only skills recorded in the lock file — [commands.md](https://github.com/vercel-labs/skills/blob/HEAD/docs/commands.md).
- **add-mcp 2.6.1** (Neon, [repo](https://github.com/neon-solutions/add-mcp))
  - Detection: folder existence (`~/.claude`, `~/.codex`, `~/.cursor`, `~/.gemini`, `~/.gemini/config`, `$COPILOT_HOME`, `$GROK_HOME`); in project mode, project config files — [agents.ts](https://github.com/neon-solutions/add-mcp/blob/HEAD/src/agents.ts).
  - "Selects detected agents by default". With nothing detected: the last selection, or every agent with `--yes`. The picker offers "Same as last time" and "All available agents".
  - Flags: `-g`, `-a`, `-y`, `--all` and `--gitignore`. The `remove` subcommand takes `-y`.
  - Preview: an "Installation Summary" (server, type, scope, agents and their paths), then "Proceed with installation?".
  - Failures: per-agent ✓/✗, then `exitCode = 1` — [index.ts](https://github.com/neon-solutions/add-mcp/blob/HEAD/src/index.ts).
  - JSON edits go through `jsonc-parser`'s `modify` and `applyEdits`, keeping comments and indentation. It strips a BOM, and leaves invalid JSON untouched.
  - TOML is re-serialized with `TOML.stringify`, which loses comments — [json.ts](https://github.com/neon-solutions/add-mcp/blob/HEAD/src/formats/json.ts), [toml.ts](https://github.com/neon-solutions/add-mcp/blob/HEAD/src/formats/toml.ts).
- **install-mcp 1.10.2** ([repo](https://github.com/supermemoryai/install-mcp))
  - No detection: you pass `--client`, or pick from a list of every client.
  - `--yes` skips the "Install MCP server … in client?" confirmation.
  - It handles one client per run. JSON edits keep comments; TOML is re-serialized — [install.ts](https://github.com/supermemoryai/install-mcp/blob/HEAD/src/commands/install.ts), [client-config.ts](https://github.com/supermemoryai/install-mcp/blob/HEAD/src/client-config.ts).
- **Smithery CLI 4.11.1**
  - The repo moved to [arcadeai-labs/smithery-cli](https://github.com/arcadeai-labs/smithery-cli).
  - Usage is `smithery mcp add <server> --client <name>`; the old `install`/`uninstall` commands are deprecated. It does no detection — [index.ts](https://github.com/arcadeai-labs/smithery-cli/blob/HEAD/src/index.ts).
  - For Claude Code, Codex and Gemini CLI it runs the client's own CLI (`execFileSync`). For file-based clients it writes JSON with `JSON.stringify`, losing comments, or uses `comment-json` for `.jsonc`.
  - It checks whether the client is running (`pgrep` or `tasklist`) and offers a restart.
  - It treats a missing TTY as "agent" in analytics. Skills are handed off to `npx skills add` — [client-config-io.ts](https://github.com/arcadeai-labs/smithery-cli/blob/HEAD/src/lib/client-config-io.ts), [utils/client.ts](https://github.com/arcadeai-labs/smithery-cli/blob/HEAD/src/utils/client.ts).
- **mcp-get** is deprecated: "This package is no longer maintained. We recommend Smithery". Its last version, 1.0.116, came out on 2025-11-09 — [npm](https://www.npmjs.com/package/@michaellatman/mcp-get).
- **Docker MCP Toolkit** ([mcp-gateway](https://github.com/docker/mcp-gateway))
  - Commands: `docker mcp client connect|disconnect|ls`, with `-g/--global`, `-q/--quiet`, and `--json` on `ls`. It handles one client per command — [connect reference](https://github.com/docker/mcp-gateway/blob/HEAD/docs/generator/reference/mcp_client_connect.md).
  - Detection: each client has a list of `installCheckPaths` checked with `os.Stat` — [config.yml](https://github.com/docker/mcp-gateway/blob/HEAD/pkg/client/config.yml), [global.go](https://github.com/docker/mcp-gateway/blob/HEAD/pkg/client/global.go).
    - Claude Code: `$HOME/.claude`, `$USERPROFILE\.claude`, `$CLAUDE_CONFIG_DIR`
    - Cursor: `/Applications/Cursor.app`, `$AppData/Cursor/`
    - Gemini: `$HOME/.gemini`
    - Codex: `$HOME/.codex`
  - Edits are `yq` `set`/`del` expressions, written with `os.WriteFile(…, 0o644)`. There is no preview and no backup.
  - Its own Zed test fixture shows a commented JSONC file turned into one minified line with no comments — [fixture](https://github.com/docker/mcp-gateway/blob/HEAD/pkg/client/testdata/add_del/zed-append/after-add.json).
  - Codex's TOML goes through Unmarshal and Marshal — [codex_handler.go](https://github.com/docker/mcp-gateway/blob/HEAD/pkg/client/codex_handler.go).
- **ruler 0.3.46** ([README](https://github.com/intellectronica/ruler/blob/HEAD/README.md))
  - No detection: it targets all agents, `default_agents`, or `--agents`.
  - It has `--dry-run`, and `.bak` backups on by default (`--no-backup` turns them off).
  - `ruler revert` restores from the `.bak` files or removes files it generated. It has `--keep-backups` and its own `--dry-run`.
  - MCP config can be merged or overwritten (`--mcp-overwrite`).
- **ToolHive** ([docs](https://docs.stacklok.com/toolhive/guides-cli/client-configuration), from a WebFetch extraction)
  - Detection: "the presence of the client's configuration file in its default location".
  - Commands: an interactive `thv client setup`, plus `thv client status`, `register` and `remove`.
  - The page documents no `--all` flag, no preview, no backup, and no handling for a failed update.

### Inferences
- These tools preselect detected clients and remember the last choice. Combined with the Vercel and add-mcp patterns, this argues for preselecting clients with strong signals and leaving weak-signal clients unchecked.
- None of the detectors checks binaries or app bundles except Docker's single `/Applications/Cursor.app` check. That check probably misses a renamed "Grok Build" app (inference).
- Only ruler keeps backups, and it is the only tool with an undo command (`revert`). Docker, Smithery and add-mcp's TOML path lose comments.

### Gaps
- I did not read rulesync's detection or its handling of failures, or the GUI of Docker Desktop's Clients tab.

## 3. How respected tools uninstall themselves

### Takeaway
The good patterns:
- Prompt by default, with a `-y`/`--force`/`NONINTERACTIVE` escape and a `--dry-run`.
- Read the answer from the terminal even when the script is piped in.
- Keep user data unless told otherwise.
- Remove exactly the PATH lines you added, and on Windows edit the registry carefully.
- Register in Add/Remove Programs.
- List what was left behind.

Many popular tools still document uninstall as hand-run commands, which leave rc-file lines, receipts or config keys behind (Deno, Bun, uv, Ollama, Docker).

### Cited Findings
- **Homebrew `uninstall.sh`** — [script](https://github.com/Homebrew/install/blob/HEAD/uninstall.sh), [README](https://github.com/Homebrew/install/blob/HEAD/README.md)
  - Flags: `-p/--path`, `--skip-cache-and-logs`, `-f/--force`, `-q/--quiet`, `-n`/`-d`/`--dry-run`. `NONINTERACTIVE=1` implies `--force`.
  - The prompt is `[[ -t 0 … ]] && read -rp "Are you sure … [y/N]"`. It only runs when stdin is a terminal and never opens `/dev/tty`. The documented `/bin/bash -c "$(curl …)"` form keeps stdin on the terminal.
  - Removes: Cellar, Caskroom, the repository, `/etc/paths.d/homebrew` (only if it points at this prefix), caches and logs (unless skipped), and `/Applications` links into the Cellar.
  - Prints "The following possible Homebrew files were not deleted:".
  - Does not touch the `brew shellenv` line in shell profiles; the script never mentions profiles.
  - On failure: "partially uninstalled … rerun this script with `sudo`". It ends with `sudo -k`.
- **`rustup self uninstall`** — [self_update.rs](https://github.com/rust-lang/rustup/blob/HEAD/src/cli/self_update.rs), [1.29.0](https://github.com/rust-lang/rustup/blob/1.29.0/src/cli/self_update.rs), [msg.rs](https://github.com/rust-lang/rustup/blob/HEAD/src/cli/self_update/msg.rs), [unix.rs](https://github.com/rust-lang/rustup/blob/HEAD/src/cli/self_update/unix.rs), [windows.rs](https://github.com/rust-lang/rustup/blob/HEAD/src/cli/self_update/windows.rs), [CHANGELOG](https://github.com/rust-lang/rustup/blob/HEAD/CHANGELOG.md)
  - It prints what it will do ("uninstall all Rust toolchains and data, and remove `…/bin` from your `PATH`") and asks "Continue? (y/N)". `-y` skips the question; `--no-modify-path` was added in 1.29.0 (2026-03-05).
  - Builds without self-update refuse and point to the system package manager.
  - It deletes toolchains and RUSTUP_HOME.
  - 1.29.0 also deletes every non-rustup binary in `CARGO_HOME/bin`, including binaries the user installed with `cargo install`. On the default branch (not yet released) it keeps a non-empty `bin` and `CARGO_HOME`.
  - Unix: deletes the exact rc-file lines it added (the code admits this is "whitespace sensitive").
  - Windows:
    - It rewrites the user PATH as `REG_EXPAND_SZ` and broadcasts `WM_SETTINGCHANGE`.
    - It deletes its `HKCU\…\Uninstall\Rustup` Add/Remove Programs entry.
    - It finishes deleting itself through a temporary `rustup-gc-*.exe` opened with `FILE_FLAG_DELETE_ON_CLOSE`.
  - No dry-run or purge flags.
- **k3s** — [install.sh `create_uninstall`](https://github.com/k3s-io/k3s/blob/HEAD/install.sh)
  - The installer writes `/usr/local/bin/k3s-uninstall.sh` with the exact paths it used.
  - The script runs with `set -x` (every command echoed), re-runs itself under `sudo`, and never prompts.
  - It runs `k3s-killall.sh`, then `systemctl disable` / `reset-failed` / `daemon-reload` (or `rc-update delete`), and removes the unit and env files.
  - It then stops if other k3s units remain.
  - It removes `kubectl`, `crictl` and `ctr` only if they are symlinks.
  - It always deletes the data (`/var/lib/rancher/k3s` without crossing mounts, `/etc/rancher/k3s`, `/var/lib/kubelet`) and the `k3s-selinux` package.
  - It deletes itself on EXIT. No flags.
- **Ollama on Linux** — [docs](https://github.com/ollama/ollama/blob/HEAD/docs/linux.mdx)
  - Uninstall is by hand: `systemctl stop` and `disable`, remove `/etc/systemd/system/ollama.service`, `rm -r $(which ollama | tr 'bin' 'lib')`, `rm $(which ollama)`, `userdel` and `groupdel ollama`, `rm -r /usr/share/ollama` (which also deletes the models).
  - There is no `daemon-reload` and no script.
- **Tailscale** — [KB 1069](https://tailscale.com/kb/1069/uninstall), from a WebFetch extraction
  - Windows: Settings → Apps. No winget or msiexec command is given.
  - macOS: delete the app. The standalone build also needs the VPN configuration and system extension removed, or `brew uninstall --cask --zap`.
  - Linux: the package manager's remove command.
  - A "full wipe" also deletes state such as `/var/lib/tailscale/tailscaled.state`, `C:\ProgramData\Tailscale` and Keychain items. Nothing says whether the device leaves the tailnet.
- **Docker Desktop** — [docs](https://docs.docker.com/desktop/uninstall/)
  - It warns that uninstalling destroys containers, images and volumes.
  - macOS has an in-app uninstall or `/Applications/Docker.app/Contents/MacOS/uninstall`. Windows has `Docker Desktop Installer.exe uninstall`, run with `Start-Process … -Wait`. Linux uses `apt remove`, then `apt purge` to remove systemd files.
  - Each OS has a list of residual files to delete by hand.
  - It also tells users to remove `credsStore` and `currentContext` from `~/.docker/config.json` themselves.
- **Deno** — [docs](https://docs.deno.com/runtime/getting_started/installation/), [install.sh](https://github.com/denoland/deno_install/blob/HEAD/install.sh)
  - Uninstall is by hand: `deno clean`, `rm -rf ~/.deno`, delete the `. "$HOME/.deno/env"` line and the fish `conf.d/deno.fish` file. On Windows, also edit PATH by hand.
  - Its installer is the model for piped prompts. It prompts only when stdout is a TTY and `CI` is unset, reads from `</dev/tty` when stdin is a pipe, and offers `-y` and `--no-modify-path`.
- **Bun** — [docs](https://bun.com/docs/installation), [install.ps1](https://bun.sh/install.ps1)
  - Unix uninstall is `rm -rf ~/.bun`. The `# bun` lines the installer added to rc files are not mentioned.
  - Windows has `~\.bun\uninstall.ps1`, which the installer registers under `HKCU\…\Uninstall\Bun` (an `UninstallString`), so it appears in Apps & features.
  - It avoids `SetEnvironmentVariable` "because of unwanted variable expansions".
- **uv** — [docs](https://docs.astral.sh/uv/getting-started/installation/#uninstallation), [install.sh](https://astral.sh/uv/install.sh)
  - Uninstall is by hand: optionally `uv cache clean`, `rm -r "$(uv python dir)"` and `"$(uv tool dir)"`, then `rm ~/.local/bin/uv ~/.local/bin/uvx` (plus `uvw.exe` on Windows). Before 0.5.0, uv lived in `~/.cargo/bin`.
  - The installer also writes a receipt in `~/.config/uv/`, an `env` script, and source lines in `.profile`, `.bashrc`, `.zshrc`, `.zshenv` and fish `conf.d`. The documented uninstall mentions none of these (inference from comparing the two).
  - Windows install pattern: `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"`, pinned by version in the URL. Users can read it first with `irm … | more`.
- **Claude Code** — [docs](https://code.claude.com/docs/en/setup#uninstall-claude-code)
  - Each install method has its own removal: `rm` the launcher and `~/.local/share/claude`, `brew uninstall --cask`, `winget uninstall`, `apt`/`dnf`/`apk` remove plus deleting the repo file and key, or `npm uninstall -g`.
  - Removing config (`~/.claude`, `~/.claude.json`) is a separate, optional step, with a warning that settings and MCP config will be lost.
- **macOS `.pkg`**
  - `pkgutil --forget` "Discard[s] all receipt data … but do[es] not touch the installed files".
  - `--files` lists the installed paths, and `--pkg-info` gives the install location.
  - installer(8) has no uninstall option — pkgutil(8) and installer(8), local man pages.
- **winget uninstall** — [docs](https://learn.microsoft.com/en-us/windows/package-manager/winget/uninstall)
  - `--purge` / `--preserve` apply to portable packages; also `--silent`, `--disable-interactivity`, `--accept-source-agreements`, and `--source winget` to avoid the Store agreement prompt.
- **The Codex installer, as a model** — [install.sh](https://chatgpt.com/codex/install.sh)
  - Prompts read from `/dev/tty` if it opens, else from stdin if that is a TTY, else they take the default "no".
  - `CODEX_NON_INTERACTIVE` takes the defaults.
  - PATH lines sit between `# >>> Codex installer >>>` and `# <<< … <<<` markers.

### Inferences
- `curl … | sh` scripts that never touch `/dev/tty` silently proceed or silently skip. Homebrew proceeds without asking when stdin is not a terminal, which matters if anyone pipes its uninstaller (inference from the `-t 0` test).
- Keeping data by default and deleting it only with `--purge` is safer than rustup 1.29's and k3s's "delete everything". rustup's unreleased change moves toward keeping user data.
- A receipt or manifest written at install time, as k3s, cargo-dist (uv) and Bun's registry entry do, is what makes a complete uninstall possible.

### Gaps
- I did not read Bun's `uninstall.ps1` or the uv `install.ps1` PATH code line by line.
- I did not verify Tailscale's KB wording (WebFetch extraction), or Ollama's macOS and Windows removal (out of scope).

## 4. Pitfalls when removing your own entries from other programs' config files

### Takeaway
Each harness has its own format rules and rewrites its own files. A safe editor should:
- Parse each format in a way that keeps comments.
- Change only its own keys, and refuse to touch files it can't parse.
- Write atomically while keeping the file's mode and following symlinks.
- Back up first.
- Expect the harness to rewrite or reload the file at any moment.

### Cited Findings
- **Comments are allowed in some files and not others.**
  - Claude Code settings are strict JSON ("a `//` comment or a trailing comma is a syntax error"), and Claude Code rewrites `~/.claude.json` itself — [settings](https://code.claude.com/docs/en/settings).
  - Copilot's `settings.json` is JSONC — [Copilot config dir](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference). But Copilot's own writes produce strict JSON and drop the comments in `mcp-config.json` — [add-mcp README](https://github.com/neon-solutions/add-mcp/blob/HEAD/README.md).
  - Gemini CLI reads with `strip-json-comments` and writes with `comment-json` through a temp file and rename — [settings.ts](https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/config/settings.ts), [commentJson.ts](https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/utils/commentJson.ts).
  - Antigravity CLI "normalize[s]" `settings.json` at startup, keeps unknown keys, replaces the file "in one step", and sets `0600` — [settings](https://antigravity.google/docs/settings).
- **Tools that keep formatting:**
  - JSON: `jsonc-parser` `modify` and `applyEdits` (used by add-mcp and install-mcp) — [README](https://github.com/microsoft/node-jsonc-parser/blob/HEAD/README.md).
  - Go: tailscale/hujson understands JWCC (comments and trailing commas) — [README](https://github.com/tailscale/hujson/blob/HEAD/README.md).
  - TOML: Rust's `toml_edit` keeps "comments, spaces *and relative order*" — [README](https://github.com/toml-rs/toml/blob/HEAD/crates/toml_edit/README.md). Codex's core crate depends on it — [Cargo.toml](https://github.com/openai/codex/blob/HEAD/codex-rs/core/Cargo.toml).
  - Go's go-toml v2 can emit comments but does not document a round trip that keeps existing ones — [README](https://github.com/pelletier/go-toml/blob/HEAD/README.md).
- **Tools that destroy formatting:**
  - Docker strips JSONC comments and minifies, and re-marshals Codex's TOML (writing it `0644`) — [fixture](https://github.com/docker/mcp-gateway/blob/HEAD/pkg/client/testdata/add_del/zed-append/after-add.json), [codex_handler.go](https://github.com/docker/mcp-gateway/blob/HEAD/pkg/client/codex_handler.go).
  - add-mcp and install-mcp re-serialize TOML with `TOML.stringify` — [toml.ts](https://github.com/neon-solutions/add-mcp/blob/HEAD/src/formats/toml.ts).
  - Smithery rewrites `.json` with `JSON.stringify` — [client-config-io.ts](https://github.com/arcadeai-labs/smithery-cli/blob/HEAD/src/lib/client-config-io.ts).
- **Files change while the harness runs.**
  - Users report that concurrent Claude Code instances corrupt `~/.claude.json` with "two JSON objects concatenated". The issue was closed as `not_planned` — [#40226](https://github.com/anthropics/claude-code/issues/40226), [#2810](https://github.com/anthropics/claude-code/issues/2810).
  - Claude Code keeps the five newest backups of `~/.claude.json` and saves unparseable copies as `.corrupted.<ts>` — [claude-directory](https://code.claude.com/docs/en/claude-directory).
  - Copilot warns that editing `permissions-config.json` mid-session "may cause unexpected behavior" — [Copilot config dir](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference).
  - Several harnesses reload live, so a half-written file can be read:
    - Claude Code's hook file watcher — [hooks](https://code.claude.com/docs/en/hooks)
    - Grok Build's hooks reload — [AW hooks](https://docs.grok.com/build/agents-window/hooks)
    - Codex's skill detection — [skills](https://learn.chatgpt.com/docs/build-skills)
    - Copilot's immediate `/mcp add` — [MCP](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers)
  - Smithery checks whether the client process is running and offers a restart — [utils/client.ts](https://github.com/arcadeai-labs/smithery-cli/blob/HEAD/src/utils/client.ts).
- **Atomic writes** need the temp file on the same filesystem, an fsync before the rename, and cleanup only when the rename fails — [renameio](https://github.com/google/renameio/blob/HEAD/README.md).
- **Symlinked dotfiles:** Copilot's writes "follow the symlink and update its target instead of replacing the symlink with a regular file" — [Copilot config dir](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference).
- **BOMs:**
  - Windows PowerShell 5.1 writes a BOM for every Unicode encoding (its `UTF8` means "with BOM") — [about_Character_Encoding](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding?view=powershell-5.1).
  - jsonc-parser treats a BOM as an invalid symbol, so add-mcp strips it — [json.ts](https://github.com/neon-solutions/add-mcp/blob/HEAD/src/formats/json.ts).
- **Windows PATH:**
  - Keep the value `REG_EXPAND_SZ` and leave `%VAR%` entries unexpanded — [rustup windows.rs](https://github.com/rust-lang/rustup/blob/HEAD/src/cli/self_update/windows.rs), [Bun install.ps1](https://bun.sh/install.ps1), [Grok install.ps1](https://x.ai/cli/unified/install.ps1).
  - Then broadcast `WM_SETTINGCHANGE` — [Microsoft](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables).
- **Removing only your own lines:**
  - rustup deletes exact lines and admits it is whitespace-sensitive — [unix.rs](https://github.com/rust-lang/rustup/blob/HEAD/src/cli/self_update/unix.rs).
  - Codex wraps its lines in markers — [install.sh](https://chatgpt.com/codex/install.sh).
  - Docker Desktop leaves `credsStore` and `currentContext` for users to delete by hand — [docs](https://docs.docker.com/desktop/uninstall/).
  - ruler restores from `.bak` files or deletes files it created — [README](https://github.com/intellectronica/ruler/blob/HEAD/README.md).
- **Files shared between harnesses:**
  - `.mcp.json` is read by both Claude Code and Copilot CLI ("removing a server from either agent removes it for both") — [add-mcp README](https://github.com/neon-solutions/add-mcp/blob/HEAD/README.md).
  - Grok loads `~/.claude.json`, `.cursor/mcp.json` and `.mcp.json` — [Grok MCP](https://docs.grok.com/build/features/mcp-servers).
  - Antigravity: when two files name the same server, "the server that is already running keeps it" — [settings](https://antigravity.google/docs/settings).
- **Trust after an edit:**
  - Codex skips new or changed hooks until the user trusts them in `/hooks` — [Codex hooks](https://learn.chatgpt.com/docs/hooks).
  - Gemini CLI fingerprints project hooks — [Gemini hooks](https://github.com/google-gemini/gemini-cli/blob/main/docs/hooks/index.md).
  - Grok project hooks need `/hooks-trust` — [Grok hooks](https://docs.grok.com/build/features/hooks).
  - Claude Code shows `.mcp.json` servers as "Pending approval" — [mcp](https://code.claude.com/docs/en/mcp).

### Inferences
- Go has no maintained TOML editor that keeps formatting the way `toml_edit` does. For Codex and Grok `config.toml`, the choices are:
  - run the harness's own `codex mcp add|remove` or `grok mcp add|remove`;
  - edit only a block bounded by `[mcp_servers.<name>]` (a narrow text edit);
  - or ship a small Rust helper.
- Replacing a file by rename turns a symlink into a regular file and can change its mode. Resolve the link first, then copy the original mode and owner.
- After uninstalling, a Codex hook disappears quietly. After installing, `ur` should tell the person to trust the hook in `/hooks`, or it will not run.
- Windows rename-over can fail while another process holds the file open. I found no source for this; it comes from general Win32 behavior and is unverified.

### Gaps
- Whether hujson's patch API keeps comments in place, and its exact behavior. I read only the README.
- Claude Code's own locking or atomic-write behavior for `~/.claude.json` is undocumented.

## 5. How `doctor` commands work in respected CLIs

### Takeaway
The best doctors are read-only by default. They run checks with names, print ✓/!/✗ for each check with a one-line fix, offer `--json` and an offline flag, exit 1 on errors but not on warnings, and put a time limit on each check. Fixing is a separate, explicit step. Known risks: checks that run the user's programs or hang (Claude Code before v2.1.214, Flutter's validators), "checks" that quietly change state (npm), and fix modes that escalate to sudo (React Native).

### Cited Findings
- **brew doctor** — [doctor.rb](https://github.com/Homebrew/brew/blob/HEAD/Library/Homebrew/cmd/doctor.rb), [manpage](https://docs.brew.sh/Manpage)
  - It only reports. Each finding prints a "Warning:" to stderr with the fix text included.
  - "Will exit with a non-zero status if any potential problems are found".
  - Flags: `--list-checks`, run named checks individually, `-D/--audit-debug`, and a hidden `--json` with a support `tier` and the findings.
  - The disclaimer: warnings "are just used to help the Homebrew maintainers … please don't worry".
  - Slow checks run last; cask checks are skipped when no casks are installed.
- **flutter doctor** — [commands/doctor.dart](https://github.com/flutter/flutter/blob/HEAD/packages/flutter_tools/lib/src/commands/doctor.dart), [doctor.dart](https://github.com/flutter/flutter/blob/HEAD/packages/flutter_tools/lib/src/doctor.dart), [doctor_validator.dart](https://github.com/flutter/flutter/blob/HEAD/packages/flutter_tools/lib/src/doctor_validator.dart)
  - Each validator shows `[✓]`, `[!]`, `[✗]` or `[☠]` (a validator crashed), with indented messages. The summary says "Doctor found issues in N categories" or "No issues found!". `-v` shows details.
  - The only fix is `--android-licenses`, which runs the interactive SDK manager.
  - Each validator is capped at 4 min 30 s.
  - Exit status: the result is `ExitStatus.warning`, which I found used only for analytics. So it appears to exit 0 even with issues (inference from code, not tested) — [flutter_command.dart](https://github.com/flutter/flutter/blob/HEAD/packages/flutter_tools/lib/src/runner/flutter_command.dart).
- **react-native doctor** — [doctor.ts](https://github.com/react-native-community/cli/blob/HEAD/packages/cli-doctor/src/commands/doctor.ts), [printFixOptions.ts](https://github.com/react-native-community/cli/blob/HEAD/packages/cli-doctor/src/tools/printFixOptions.ts), [cocoaPods.ts](https://github.com/react-native-community/cli/blob/HEAD/packages/cli-doctor/src/tools/healthchecks/cocoaPods.ts), [runSudo.ts](https://github.com/react-native-community/cli/blob/HEAD/packages/cli-tools/src/runSudo.ts)
  - After the report, if anything failed, a raw-mode keypress menu appears: `f` fixes everything, `e` fixes errors, `w` fixes warnings, Enter exits.
  - `--fix` attempts every fix with no menu. `--contributor` adds more checks.
  - Fixes differ by platform. The CocoaPods fix runs `gem install cocoapods`, and if that fails, the same command with sudo through an OS password dialog. The Android SDK fix downloads and unzips the SDK and sets environment variables on Windows.
  - Exit codes: `process.exit(0)` after Enter and after fixes. I found no non-zero exit for failed checks (inference).
- **expo doctor** (`npx expo-doctor`) — [README](https://github.com/expo/expo/blob/HEAD/packages/expo-doctor/README.md), [doctor.ts](https://github.com/expo/expo/blob/HEAD/packages/expo-doctor/src/doctor.ts), [Expo CLI](https://docs.expo.dev/more/expo-cli/)
  - It only reports: ✔/✖ per check, "x/y checks passed … Possible issues detected" with advice, and `--verbose` to list passing checks.
  - It exits non-zero when checks fail (`Log.exit`). Without a TTY it prints plain logs instead of spinners.
  - It needs the Expo API; `EXPO_DOCTOR_WARN_ON_NETWORK_ERRORS` downgrades network failures to warnings.
  - Fixing is a separate command: `npx expo install --check` (non-zero in CI) and `--fix`. With `CI` set, Expo's CLI fails "on non-optional prompts".
- **npm doctor** — [docs](https://docs.npmjs.com/cli/commands/npm-doctor), [doctor.js](https://github.com/npm/cli/blob/latest/lib/commands/doctor.js)
  - Checks: registry ping, npm and node versions, the configured registry, `which git` (looked up, not run), permissions, and cache verification. Pass check names as arguments to run only some.
  - Output is "Ok" or "Not ok" plus a reason. It throws "Some problems found", which gives a non-zero exit.
  - The docs say to run `npm cache clean -f` if packages are corrupt. But the code's `cacache.verify` already removes corrupted content and garbage-collects, so this check changes the cache.
- **claude doctor** — [setup](https://code.claude.com/docs/en/setup), [troubleshooting](https://code.claude.com/docs/en/troubleshooting), [troubleshoot-install](https://code.claude.com/docs/en/troubleshoot-install)
  - From the shell it is "read-only installation and settings diagnostics without starting a session" with suggested fixes. Lines include `Auto-updates`, Search, `Last update attempt`, and a launcher check.
  - Inside a session, `/doctor` "proposes fixes it can apply after you confirm".
  - A lesson: it scans shell rc files for a stale alias, and "Before v2.1.214, a directory at one of those paths made both commands hang".
  - Exit codes and CI flags are undocumented.
- **pnpm doctor** — [docs](https://pnpm.io/cli/doctor)
  - Flags: `--offline`, `--benchmark`, `--json`.
  - Output: ✓ lines, each with how to fix what it finds. "exits with a non-zero code when any check fails. Warnings do not fail the command".
  - It warns when the `pnpm` on PATH isn't the one in its global bin folder.
  - Its smoke test runs a real install, including a lifecycle script that runs `node`.
- **mise doctor**: "Effect: read-only", `--json`, problems listed with a suggested fix, "Exits with status 1 when it finds a problem". Subcommands `doctor path` and `doctor project` — [docs](https://mise.jdx.dev/cli/doctor.html).
- **chezmoi doctor** — [docs](https://www.chezmoi.io/reference/commands/doctor/), [doctorcmd.go](https://github.com/twpayne/chezmoi/blob/HEAD/internal/cmd/doctorcmd.go)
  - Output is a `RESULT CHECK MESSAGE` table. Results are omitted, failed, skipped, ok, info, warning or error.
  - Flags: `--check <regexp>` and `--no-network`. It exits 1 only when some check reports "error".
  - Its binary checks run external tools with `--version`.
- **Harnesses:** Grok has `grok mcp doctor [name] --json` — [Grok MCP](https://docs.grok.com/build/features/mcp-servers). None of the Codex, Copilot CLI, Antigravity or Gemini CLI pages I fetched mention a doctor command.

### Inferences
- The best design to copy is pnpm's and mise's: read-only, ✓/!/✗ with a fix line, `--json`, `--offline`, exit 1 on errors only. Add Flutter's per-check timeout and crash isolation, and chezmoi's `--check` filter.
- Fixing should be explicit: `ur doctor --fix`, or the Claude Code `/doctor` style of confirming each fix. Never sudo, and never install other software.
- Every check that runs another program, such as `--version` probes, smoke tests or rc-file scans, needs a timeout, must handle odd files (a folder where a file is expected, FIFOs), and should be skippable.

### Gaps
- React Native doctor's behavior without a TTY, and whether users reported surprise at its fixes. A GitHub search found no clear reports.
- `claude doctor`'s exit codes.
- I could not fetch Ionic's `doctor treat` docs (404).

## What this means for the design

1. **Detect from files, scored by strength.** For each harness, check absolute binary candidates on each OS (`~/.local/bin`, the Homebrew prefix, npm prefixes including nvm and fnm, `%LOCALAPPDATA%` folders, app bundles), resolving symlinks. Then check a marker only that product writes. Treat a bare shared folder (`~/.claude`, `~/.gemini`, `~/.cursor`) as weak. Never run harness binaries, and never trust the service's PATH. Split Gemini CLI from Antigravity, and Grok TUI (`~/.grok`) from Grok Build desktop and legacy `cursor-agent` (`~/.cursor`).
2. **The checklist:** preselect strong-signal harnesses and leave weak ones unchecked with a hint such as "folder found, no binary". Show each file that will change before asking for confirmation. Flags: `--harness/-a` (repeatable), `--all`, `--yes`, `--json` (which requires `--yes`), and `--dry-run`. Without a TTY and without flags, exit 1 and name the flags (the Vercel pattern). Report ✓/✗ per harness; exit 1 if any failed, while still finishing the others.
3. **Write through the safest path for each harness.**
   - Prefer the harness's own command where one exists (`claude mcp add`, `codex mcp add`, `grok mcp add`, `agy mcp add`, `copilot mcp add`).
   - Prefer drop-in files the tool owns, such as `~/.grok/hooks/ur.json`, `~/.copilot/hooks/`, and skill folders.
   - Otherwise, use edits that keep comments: hujson for JSON and JSONC, and narrow block edits for TOML.
   - Refuse to touch files that don't parse.
4. **Avoid duplicates and shared files.** `~/.agents/skills` is read by Codex, Gemini CLI, Grok and Cursor. Grok reads Claude Code's MCP servers, hooks and skills. `.mcp.json` is shared by Claude Code and Copilot. Choose one location for each group of harnesses that read the same files, and record every place written.
5. **Tell people about trust steps.** Codex hooks run only after `/hooks` trust. Grok and Gemini project hooks need trust too, and Claude Code shows project `.mcp.json` servers as "pending approval". Detect a running harness and say "restart" or "reload" where it matters (Antigravity's `/skills reload`).
6. **Make each write safe.** Write a temp file in the same folder, fsync it, and rename it over the target. Re-read just before the rename and abort if the file changed. Keep the mode and owner, write through symlinks, strip a BOM, keep the line endings, skip the write when nothing changed, and keep a timestamped backup on the first change of each run.
7. **`ur uninstall` removes only what `ur` recorded.** Keep a manifest of the files, keys and hashes `ur` changed; remove those keys and verify. If a user edited an entry, leave it and report it. Offer `--dry-run` and `--yes`, and say what was left behind (the Homebrew pattern).
8. **The uninstall script:**
   - Prompt through `/dev/tty`, then stdin if it is a TTY, else the default (Codex and Deno). Honor `--yes` and `NONINTERACTIVE`, and offer `--dry-run`.
   - Keep user data by default; delete it only with `--purge`.
   - Stop and remove the service: `launchctl bootout` and delete the plist; `systemctl --user disable --now`, delete the unit, then `daemon-reload` (k3s); on Windows, `schtasks /Delete`.
   - Remove the rc-file PATH block found between markers.
   - On Windows, edit the user PATH as `REG_EXPAND_SZ` and broadcast `WM_SETTINGCHANGE`. Remove the Add/Remove Programs entry if one was registered. Finish deleting the binary through a helper process, as rustup does.
   - Package installs: for a `.pkg`, delete the files from `pkgutil --files` (after a dry-run listing), then `pkgutil --forget`. For `.deb`, `.rpm` and pacman packages, use the package manager. The Windows `.zip` installs into a folder you can delete.
   - On Windows, prefer download-then-run, or `irm … | iex` with the URL pinned and an inspect hint (the uv pattern).
9. **`ur doctor`:**
   - Read-only by default, with named checks and per-check timeouts.
   - Output: ✓/!/✗ with one fix line each, `--json`, `--offline`, and exit 1 on errors only.
   - Checks worth having: which harnesses were found and why, entries that drifted from the manifest, files that don't parse, hooks waiting for trust, whether the service is running, and whether the `ur` on PATH is the one installed (pnpm's install-method check).
   - Fixing: `--fix`, confirming each change, never sudo, never installing other software.
