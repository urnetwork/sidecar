# Evidence for question 1: signals that each harness is installed

Read on 2026-12-07. Docs were fetched as their Markdown versions (most of these sites serve one when you add `.md` to a page URL), and installers were read as source, never run. Quotes are exact unless marked "paraphrase".

## Claude Code (`claude`)

Source: [Claude Code setup](https://code.claude.com/docs/en/setup)
- Install commands quoted on the page: `curl -fsSL https://claude.ai/install.sh | bash`; `irm https://claude.ai/install.ps1 | iex`; `curl -fsSL https://claude.ai/install.cmd -o install.cmd && install.cmd && del install.cmd`; `brew install --cask claude-code`; `winget install Anthropic.ClaudeCode`; `npm install -g @anthropic-ai/claude-code@latest`.
- "Homebrew offers two casks. `claude-code` tracks the stable release channel, which is typically about a week behind and skips releases with major regressions. `claude-code@latest` tracks the latest channel and receives new versions as soon as they ship."
- "You can also install with [apt, dnf, or apk] on Debian, Fedora, RHEL, and Alpine." The apt line is `deb [signed-by=/etc/apt/keyrings/claude-code.asc] https://downloads.claude.ai/claude-code/apt/stable stable main`, and the package is `claude-code`.
- "On macOS and Linux, the native installer manages the launcher at `~/.local/bin/claude` as a symlink into `~/.local/share/claude/versions/`."
- "`claude doctor` prints read-only installation and settings diagnostics without starting a session, including install health, settings-file validation errors, and any warnings with suggested fixes."
- Uninstall, native: `rm -f ~/.local/bin/claude` and `rm -rf ~/.local/share/claude`. On Windows: `Remove-Item -Path "$env:USERPROFILE\.local\bin\claude.exe" -Force` and `Remove-Item -Path "$env:USERPROFILE\.local\share\claude" -Recurse -Force`.
- "The VS Code extension, the JetBrains plugin, and the Desktop app also write to `~/.claude/`. If any of them is still installed, the directory is recreated the next time it runs."

Source: [Troubleshoot installation](https://code.claude.com/docs/en/troubleshoot-install)
- "the installer places `claude` at `~/.local/bin/claude` on macOS/Linux or `%USERPROFILE%\.local\bin\claude.exe` on Windows."
- "It prints the fix with that note but doesn't change PATH itself."
- "The VS Code extension does not place `claude` at this location. It bundles a private copy of the CLI inside the extension directory for its own chat panel and does not add it to PATH."
- "Check the three locations a `claude` binary can come from. `~/.local/bin/claude` is the native installer, `~/.claude/local/` is a legacy local npm install created by older versions of Claude Code, and the npm global list shows a `-g` install"
- "For Bash on macOS, add the line to `~/.bash_profile` instead. Terminal on macOS starts Bash as a login shell, which ignores `~/.bashrc` and reads only the first of `~/.bash_profile`, `~/.bash_login`, or `~/.profile` that exists."
- "a terminal inside an editor takes its PATH from the editor. Open a new window, or quit and reopen the editor."
- "If you installed an older version of Claude Desktop, it may register a `Claude.exe` in the `WindowsApps` directory that takes PATH priority over Claude Code CLI. Running `claude` opens the Desktop app instead of the CLI."

Source: [Settings](https://code.claude.com/docs/en/settings)
- "On Windows, `~/.claude` means `%USERPROFILE%\.claude`. To keep the home-directory files somewhere else, set [`CLAUDE_CONFIG_DIR`]"
- "Claude Code also keeps a fifth file, [`~/.claude.json`], that it writes for itself; you don't need to edit it. It holds your account details, [MCP server] configurations, per-project state such as trust decisions, and the [global config keys] that `/config` writes for you."
- "Settings files are strict JSON: a `//` comment or a trailing comma is a syntax error"

Source: [The .claude directory](https://code.claude.com/docs/en/claude-directory)
- "If you set [`CLAUDE_CONFIG_DIR`], every `~/.claude` path on this page lives under that directory instead. The same applies to `.claude.json`, which otherwise sits at `~/.claude.json`."
- For `~/.claude.json`: "If it's missing, Claude Code creates it when you start a session or run a subcommand such as `claude auth status`, but not for `--version` or `--help`."

Source: [Skills](https://code.claude.com/docs/en/skills)
- "| Personal | `~/.claude/skills/<skill-name>/SKILL.md` | All your projects on this machine, but not [Cowork or cloud sessions] |"
- "Reserved name `synced`: don't name a skill folder `synced`, in any capitalization."

Source: [Hooks reference](https://code.claude.com/docs/en/hooks)
- "Direct edits to hooks in settings files are normally picked up automatically by the file watcher."

Source: [MCP](https://code.claude.com/docs/en/mcp)
- "When configuring MCP servers via JSON in `.mcp.json`, `~/.claude.json`, or `claude mcp add-json`, ..."
- "``⏸ Pending approval (run `claude` to approve)``: a project-scoped server from `.mcp.json` that you haven't approved yet."

Source: [install.sh](https://claude.ai/install.sh), read as source
- `DOWNLOAD_DIR="$HOME/.claude/downloads"`, and later `(cd "$DOWNLOAD_DIR" && exec "$binary_path" install ${TARGET:+"$TARGET"})`. The script is a thin bootstrapper: it downloads the binary into `~/.claude/downloads` and runs `claude install`.

## OpenAI Codex CLI (`codex`)

Source: [Codex CLI](https://learn.chatgpt.com/docs/codex/cli)
- Install commands quoted: `curl -fsSL https://chatgpt.com/codex/install.sh | sh`; `powershell -ExecutionPolicy ByPass -c "irm https://chatgpt.com/codex/install.ps1 | iex"`; `npm install -g @openai/codex`; `brew install --cask codex`.

Source: [Environment variables](https://learn.chatgpt.com/docs/config-file/environment-variables)
- "`CODEX_HOME` | CLI, IDE extension, app-server, installers | `~/.codex` | Sets the root for Codex state, including config, auth, logs, sessions, skills, and standalone package metadata. If you set it, the directory must already exist."
- "`CODEX_INSTALL_DIR` | `~/.local/bin` on macOS/Linux; `%LOCALAPPDATA%\Programs\OpenAI\Codex\bin` on Windows | Changes where the visible `codex` command is installed. The standalone package cache still lives under `CODEX_HOME/packages/standalone`."
- "`CODEX_NON_INTERACTIVE` | `false` | Set to `1`, `true`, or `yes` to skip installer prompts. Prompts use their default response, so use this for scripted installs and updates, not first-run setup."

Source: [Config basics](https://learn.chatgpt.com/docs/config-file/config-basic)
- "Your personal defaults live in `~/.codex/config.toml`, and you can add project overrides with `.codex/config.toml` files. For security, Codex loads project `.codex/` layers only when you trust the project."
- "System config (if present): `/etc/codex/config.toml` on Unix"

Source: [Model Context Protocol](https://learn.chatgpt.com/docs/extend/mcp)
- "Codex stores MCP configuration in `config.toml` alongside other Codex configuration settings. By default this is `~/.codex/config.toml`, but you can also scope MCP servers to a project with `.codex/config.toml` (trusted projects only)."
- "Configure each MCP server with a `[mcp_servers.<server-name>]` table in the configuration file."
- `codex mcp add <server-name> --env VAR1=VALUE1 --env VAR2=VALUE2 -- <stdio server-command>`

Source: [Hooks](https://learn.chatgpt.com/docs/hooks)
- The table of locations: "System (macOS and Linux) | `/etc/codex/hooks.json`"; "System (Windows) | `%ProgramData%\OpenAI\Codex\hooks.json`"; "User | `$CODEX_HOME/hooks.json`"; "Trusted project | `.codex/hooks.json`".
- "If `CODEX_HOME` is unset, the user file is `~/.codex/hooks.json` on macOS and Linux and `%USERPROFILE%\.codex\hooks.json` on Windows."
- "In each directory, you can also declare hooks inline under `[hooks]` in `config.toml`."
- "Non-managed hooks must be reviewed and trusted before they run."
- "Codex records trust against the hook's current hash, so new or changed hooks are marked for review and skipped until trusted."
- "Use `/hooks` in the CLI to inspect hook sources, review new or changed hooks, trust hooks, or disable individual non-managed hooks. If hooks need review at startup, Codex prints a warning that tells you to open `/hooks`."

Source: [Build skills](https://learn.chatgpt.com/docs/build-skills)
- "| `USER` | `$HOME/.agents/skills` <br /> Any skills checked into the user's personal folder."
- "| `ADMIN` | `/etc/codex/skills` <br /> Any skills checked into the machine or container in a shared, system location."
- "Codex detects skill changes automatically. If an update doesn't appear, restart Codex."

Source: [ChatGPT desktop app](https://learn.chatgpt.com/docs/app)
- "Install the ChatGPT desktop app. [Download ChatGPT] for macOS or Windows, or follow the [Linux installation guide]."
- "Choose ChatGPT or Codex."

Source: [Codex install.sh](https://chatgpt.com/codex/install.sh), read as source
- `CODEX_HOME_DIR="${CODEX_HOME:-$HOME/.codex}"` and `STANDALONE_ROOT="$CODEX_HOME_DIR/packages/standalone"`.
- PATH block markers: `begin_marker="# >>> Codex installer >>>"` and `end_marker="# <<< Codex installer <<<"`. The profile it writes to is chosen from `$HOME/.zshrc`, `$HOME/.bashrc` and `$HOME/.profile`.
- It classifies an existing `codex` without running it. A binary under `/opt/homebrew/* | /usr/local/*` on darwin prints `brew`. A file whose first line is exactly `#!/usr/bin/env node` is classified as `bun` if its path contains `.bun`, otherwise as `npm`.
- "Multiple managed Codex installs can be ambiguous because PATH order decides which one runs."
- It then offers to remove the other copy: `brew uninstall --cask codex`, `bun remove -g @openai/codex`, or `npm uninstall -g @openai/codex`.

## Grok Build (formerly Cursor)

Source: [Download and install Grok Build](https://docs.grok.com/build/agents-window/help/getting-started/install)
- "Grok Build runs in two places: the Agents Window, a desktop app with an editor, and the Grok Build TUI, the `grok` command. They install separately, and you can use both on the same projects."
- Agents Window: "Go to [cursor.com/download]"; "**Mac**: Drag Grok Build into your **Applications** folder"; "**Windows**: Run the installer and follow the prompts"; "**Linux**: Install via your package manager (`apt` or `dnf`) if available, or extract the AppImage/archive and run it".
- TUI: `curl -fsSL https://x.ai/cli/unified/install.sh | bash` and `irm https://x.ai/cli/unified/install.ps1 | iex`.

Source: [Terminal UI overview](https://docs.grok.com/build/overview)
- "The Grok Build TUI runs Grok Build in your terminal as the `grok` command."
- "It downloads the latest stable release and adds `grok` to your `PATH`"

Source: [Settings](https://docs.grok.com/build/settings)
- "Settings are persisted under `~/.grok/config.toml` (on Windows, `%USERPROFILE%\.grok\config.toml`). To configure the default home directory, you can set `$GROK_HOME`."
- "| Project | `.grok/config.toml` in the repo | Repo-shared MCP, plugins, and permission rules |"
- "| Managed | `~/.grok/managed_config.toml`, `/etc/grok/managed_config.toml` | Enterprise-served defaults |"

Source: [MCP servers, TUI](https://docs.grok.com/build/features/mcp-servers)
- "`grok mcp list` shows configured servers, `grok mcp remove <name>` deletes one, and `grok mcp doctor [name]` diagnoses configuration and connectivity. `list` and `doctor` take `--json` for machine-readable output."
- "Servers can also be declared directly in `~/.grok/config.toml`", using `[mcp_servers.filesystem]` tables.
- "Grok also loads MCP configurations from `~/.claude.json`, `.cursor/mcp.json`, and project `.mcp.json` files, merged below `config.toml` in priority. Disable a vendor with `[compat.claude] mcps = false` or `[compat.cursor] mcps = false`. `grok inspect` shows every loaded server and its origin."
- "tokens are stored under `~/.grok/mcp_credentials.json`."

Source: [Terminal UI hooks](https://docs.grok.com/build/features/hooks)
- "Personal hooks live in `~/.grok/hooks/*.json`; project hooks live in `<project>/.grok/hooks/*.json`. Claude Code (`.claude/settings.json`) and Cursor (`.cursor/hooks.json`) hook files are read as well, including Cursor's camelCase event names."
- "Project hooks require trust before they run: the first time you open a repo with hooks, grant it with `/hooks-trust` or by launching with `--trust`. The decision is stored in `~/.grok/trusted_folders.toml`"

Source: [Skills, plugins & marketplaces, TUI](https://docs.grok.com/build/features/skills-plugins-marketplaces)
- The skill directories listed: "`./.grok/skills/` (walked up to the repo root)", "`~/.grok/skills/`", and "Extra paths under `[skills] paths` in `~/.grok/config.toml`".
- "Grok automatically reads Claude Code marketplaces, plugins, skills, MCPs, agents, hooks, and instruction files (`CLAUDE.md`, `Claude.md`, `CLAUDE.local.md`, and `.claude/rules/`) alongside `.grok/`. No extra setup is needed."

Source: [Agents Window MCP](https://docs.grok.com/build/agents-window/mcp)
- "This page covers the Agents Window, which configures servers in `mcp.json`. ... The Terminal UI also reads `.cursor/mcp.json` for compatibility"
- "**Global Configuration** — Create ~/.cursor/mcp.json in your home directory for tools in every project you open in the editor or the Grok Build TUI."
- "the legacy Cursor CLI (`cursor-agent`)"

Source: [Agents Window hooks](https://docs.grok.com/build/agents-window/hooks)
- "| Configuration | One `hooks.json` with `"version": 1`, at `.cursor/hooks.json` or `~/.cursor/hooks.json` | Many `*.json` files under `<project>/.grok/hooks/` and `~/.grok/hooks/` |"
- "Grok Build watches hooks config files and reloads them automatically."

Source: [Agents Window skills](https://docs.grok.com/build/agents-window/skills)
- "| User | `~/.agents/skills/` and `~/.cursor/skills/` | `~/.grok/skills/` and `~/.agents/skills/` |"
- "`~/.agents/skills/` is the only directory both surfaces read, so put a skill there when you want it in both."
- "For compatibility, Grok Build also loads skills from Claude and Codex directories: `.claude/skills/`, `.codex/skills/`, `~/.claude/skills/`, and `~/.codex/skills/`."

Source: [Customize Grok Build: what each surface reads from your home folder](https://docs.grok.com/build/agents-window/customize-cursor)
- "The editor and the legacy Cursor CLI (`cursor-agent`) read your own machine's home folder. The Grok Build Terminal UI (`grok`) reads `~/.grok/` and optional `[compat.cursor]` paths in `config.toml`"
- The table lists `~/.cursor/skills/`, `~/.agents/skills/`, `~/.cursor/agents/`, `~/.cursor/commands/`, `~/.cursor/mcp.json`, `~/.cursor/hooks.json` and `~/.cursor/plugins/local/`.

Source: [Grok unified install.sh](https://x.ai/cli/unified/install.sh), header comment, read as source
- It keeps the downloaded binary "as $GROK_HOME/downloads/agent-host-<version>-<platform> behind $GROK_HOME/bin/agent-host", "points $GROK_HOME/bin/grok, agent and gork at that link", and "links ~/.local/bin/agent-host, grok, agent and gork to them (gork only where nothing else has that name)". The comment continues: "Without a switch, it links ~/.local/bin/cursor-agent to agent-host where nothing has that name."
- `GROK_HOME_DIR="${GROK_HOME:-$HOME/.grok}"`, `LINK_DIR="$HOME/.local/bin"`, and the comment "The Cursor CLI's getConfigDir(): CURSOR_CONFIG_DIR, else $XDG_CONFIG_HOME/cursor, else ~/.cursor."

Source: [Grok unified install.ps1](https://x.ai/cli/unified/install.ps1), read as source
- `$grokHome = if ($env:GROK_HOME) { $env:GROK_HOME } else { Join-Path $profileDir '.grok' }` and `$binDir = Join-Path $grokHome 'bin'`.
- "Prepends <dir> to the user PATH as stored (%VAR% entries stay unexpanded, ...". It also mentions "the bundled MinGit under %LOCALAPPDATA%\grok\git\".

Source: [cursor.com/install](https://cursor.com/install), the legacy Cursor CLI installer, read as source
- `FINAL_DIR="$HOME/.local/share/cursor-agent/versions/2026.12.04-3564be9"`
- "# agent is the primary command; cursor-agent is the legacy name", with `ln -s ... ~/.local/bin/agent` and `ln -s ... ~/.local/bin/cursor-agent`.
- It records a switch to Grok at `${CURSOR_CONFIG_DIR}/grok-switch.json`, else `${XDG_CONFIG_HOME}/cursor/grok-switch.json`, else `${HOME}/.cursor/grok-switch.json`.
- `https://cursor.com/docs/cli/installation.md` now serves the Grok Build "Terminal UI" page.

Source: [render-oss/cli issue #81](https://github.com/render-oss/cli/issues/81), opened 2026-12-03 by a third party
- "Cursor is now Grok Build. The 3.32 desktop app installs as "Grok Build" with a `grok-build` command (`cursor` remains only as a compatibility command), and the CLI that pairs with it installs as `grok` (from `https://x.ai/cli/unified/install.sh`, which signs in with a Cursor account)."
- "Grok Build still reads `~/.cursor/skills`. In the CLI that is a compatibility setting, though: it is on by default, but it can be turned off (`[compat.cursor]` in `~/.grok/config.toml`, or `GROK_CURSOR_SKILLS_ENABLED=false`)"
- The issue asks: "Detect Grok Build by `~/.grok` only, or also by a `grok-build` command on `PATH`? A user with only the desktop app may not have `~/.grok` yet"
- Not confirmed by official docs.

Secondary sources found by web search for the rename date (paraphrase of the search summary): "Cursor was renamed Grok Build on November 30, 2026". Examples are [eesel.ai](https://www.eesel.ai/blog/grok-build) and [testmuai](https://www.testmuai.com/blog/cursor-is-now-grok-build/). I did not open them.

## Google Antigravity (`agy`)

Source: [Get started](https://antigravity.google/docs/getting-started)
- `curl -fsSL https://antigravity.google/cli/install.sh | bash`, followed by "Default binary location: `~/.local/bin/agy`".
- `irm https://antigravity.google/cli/install.ps1 | iex`, followed by "Default binary location: `C:\Users\<username>\AppData\Local\agy\bin`". There is also `install.cmd`.
- "Open the downloaded `Antigravity.dmg` disk image and drag **Antigravity** into your **Applications** folder."
- Windows: "Run the downloaded `.exe` installer and follow the guided setup wizard." Linux: "Extract the archive with `tar -xzf Antigravity.tar.gz` and launch `./Antigravity`."

Source: [Authenticate (the docs/install page)](https://antigravity.google/docs/install)
- "`--skip-aliases`: Bypasses shell profile alias purging (prevents the script from purging or updating legacy `agy` or `antigravity` shell aliases)."
- "`--skip-path`: Bypasses shell profile `PATH` appending (prevents the script from modifying your shell profile's dynamic environment variables)."
- The page lists IDE extensions: "[Visual Studio Code], [IntelliJ-based IDEs], [Visual Studio], [Zed], [Xcode], and [Eclipse]".

Source: [CLI troubleshooting](https://antigravity.google/docs/cli/troubleshooting)
- "The installation utility downloads the binary to `~/.local/bin` (or `C:\Users\<username>\AppData\Local\agy\bin`), but your shell's active `$PATH` environment doesn't index this directory."
- The self-updater uses "an advisory lock (`update.lock`) inside `~/.gemini/antigravity-cli/updater/`".

Source: [MCP](https://antigravity.google/docs/mcp)
- "**Global configuration**: `~/.gemini/config/mcp_config.json`, which applies to all your projects." and "**Workspace configuration**: `<workspace>/.agents/mcp_config.json`".
- "| **`agy mcp add [flags] <name> <commandOrUrl> [args...]`** | Add or update an MCP server in `~/.gemini/config/mcp_config.json`. |"

Source: [Skills](https://antigravity.google/docs/skills)
- "| `~/.gemini/config/skills/<skill-folder>/` | Global (all workspaces, shared with the Antigravity App) |"
- "The Antigravity CLI also loads skills from `~/.gemini/antigravity-cli/skills/` and `~/.gemini/skills/`, which the Antigravity App doesn't read."
- "If you add a skill while the CLI is running, run `/skills reload` or start a new conversation to update the slash commands."

Source: [Hooks](https://antigravity.google/docs/hooks)
- "**Global level**: `~/.gemini/config/hooks.json`. Hooks in `~/.gemini/antigravity-cli/settings.json` aren't loaded."
- `<app_data_dir>` resolves to `~/.gemini/antigravity` for the App, `~/.gemini/antigravity-cli` for the CLI, and `~/.gemini/antigravity-ide` for the IDE.

Source: [Settings](https://antigravity.google/docs/settings)
- The CLI settings path is `~/.gemini/antigravity-cli/settings.json`.
- "**MCP servers**: `~/.gemini/config/mcp_config.json` for all workspaces ... Use names that differ from your global servers: when two files use the same name, the server that is already running keeps it."

Source: [Migrating from Gemini CLI](https://antigravity.google/docs/cli/gcli-migration)
- "When you execute `agy` for the first time in an environment containing legacy configurations, the CLI automatically detects your existing profiles. An interactive checklist prompts you to choose which assets to migrate"
- The skills table: Gemini CLI uses `~/.gemini/skills/`; Antigravity CLI uses "`~/.gemini/skills/` or `~/.gemini/antigravity-cli/skills/`".

An older path, from Smithery CLI's [src/config/clients.ts](https://github.com/arcadeai-labs/smithery-cli/blob/HEAD/src/config/clients.ts) comment:
- "Cross-platform: ~/.gemini/antigravity/mcp_config.json. Used by Google's `agy` editor; same path on every OS."
- Contrast [add-mcp's README](https://github.com/neon-solutions/add-mcp/blob/HEAD/README.md): "`~/.gemini/config/mcp_config.json` (shared by Antigravity, Antigravity IDE, and Antigravity CLI)".

## Gemini CLI (`gemini`)

Source: [gemini-cli README](https://github.com/google-gemini/gemini-cli/blob/main/README.md)
- "**No free tier or Google AI plans:** Free individual access and **Google AI Pro / Ultra** (Google One) moved to [Antigravity CLI] on June 18, 2026"
- "**Enterprise Code Assist only:** Designed for **Gemini Code Assist Standard / Enterprise** licenses and **Code Assist for GitHub** on Google Cloud"

Source: [installation.mdx](https://github.com/google-gemini/gemini-cli/blob/main/docs/get-started/installation.mdx)
- `npm install -g @google/gemini-cli`; `brew install gemini-cli`; MacPorts; Anaconda; `npx @google/gemini-cli`.

Source: [uninstall.md](https://github.com/google-gemini/gemini-cli/blob/main/docs/resources/uninstall.md)
- `rm -rf "$(npm config get cache)/_npx"`, `npm uninstall -g @google/gemini-cli`, `brew uninstall gemini-cli`, and `sudo port uninstall gemini-cli`.

Source: [configuration.md](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md)
- User settings: "**Location:** `~/.gemini/settings.json`".
- System settings: "`/etc/gemini-cli/settings.json` (Linux), `C:\ProgramData\gemini-cli\settings.json` (Windows) or `/Library/Application Support/GeminiCli/settings.json` (macOS). The path can be overridden using the `GEMINI_CLI_SYSTEM_SETTINGS_PATH` environment variable."
- "**`GEMINI_CLI_HOME`**: Specifies the root directory for Gemini CLI's user-level configuration and storage."

Source: [hooks/index.md](https://github.com/google-gemini/gemini-cli/blob/main/docs/hooks/index.md)
- "Hooks are configured in `settings.json`." The merged layers are project `.gemini/settings.json`, user `~/.gemini/settings.json`, and system `/etc/gemini-cli/settings.json`.
- "Gemini CLI **fingerprints** project hooks. If a hook's name or command changes (for example, via `git pull`), it is treated as a **new, untrusted hook** and you will be warned before it executes."

Source: [cli/skills.md](https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/skills.md)
- "**User skills**: Located in `~/.gemini/skills/` or the `~/.agents/skills/` alias."

## GitHub Copilot CLI (`copilot`)

Source: [Installing GitHub Copilot CLI](https://docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/install-copilot-cli)
- "You can install Copilot CLI using WinGet (Windows), Homebrew (macOS and Linux), npm (all platforms), or an install script (macOS and Linux)."
- The commands: `npm install -g @github/copilot`; `winget install GitHub.Copilot`; `brew install --cask copilot-cli`; `curl -fsSL https://gh.io/copilot-install | bash`.
- "To install to a custom directory, set the `PREFIX` environment variable. It defaults to `/usr/local` when run as root or `$HOME/.local` when run as a non-root user."

Source: [Copilot CLI configuration directory](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference)
- The directory table lists `config.json`, `hooks/`, `mcp-config.json`, `permissions-config.json`, `settings.json` and `skills/`.
- "The file supports JSON with comments (JSONC)." This is about `settings.json`.
- "You can change the location of this directory by setting the `COPILOT_HOME` environment variable to a different path."
- "If `~/.copilot/settings.json` is a symlink—for example, to sync settings through a dotfiles repository—writes from the `/settings` command follow the symlink and update its target instead of replacing the symlink with a regular file."
- `mcp-config.json`: "Project-level MCP configurations (in `.mcp.json` or `.github/mcp.json`) take precedence over user-level definitions when server names conflict." It is "keyed by server name inside a top-level `mcpServers` object".
- "Each skill lives in a subdirectory containing a `SKILL.md` file—for example, `~/.copilot/skills/my-skill/SKILL.md`."
- "Store user-level hook scripts here. These hooks apply to all your sessions. You can also define hooks inline in your user configuration file (`~/.copilot/settings.json`) using the `hooks` key."
- "Earlier versions of Copilot CLI stored both user settings and application state in `config.json`. User-editable settings are now located in `settings.json`. Settings left in `config.json` are ignored."
- "editing the file while a session is running may cause unexpected behavior." This is about `permissions-config.json`.
- "Previous XDG-based configuration locations are migrated to `~/.copilot` at startup when `COPILOT_HOME` isn't set."

Source: [Adding MCP servers](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers)
- "The MCP server is added and available immediately without restarting the CLI." The page also documents a `copilot mcp add` subcommand.

## PATH: GUI-launched apps and login shells

- [VS Code FAQ: Resolving shell environment fails](https://code.visualstudio.com/docs/supporting/faq#_resolving-shell-environment-fails): "when launching from your platform's user interface (for example, the VS Code icon in the macOS dock), you normally are not running in the context of a shell and you don't have access to those environment settings." It goes on: "VS Code will start a small process to run (or "resolve") the shell environment defined in your `.bashrc`, `.zshrc`, or PowerShell profile files", with a timeout `application.shellEnvironmentResolutionTimeout` that "defaults to 10 seconds".
- path_helper(8) on macOS (local man page): "The path_helper utility reads the contents of the files in the directories /etc/paths.d and /etc/manpaths.d and appends their contents to the PATH ... It is intended only for use by the shell profile." On this Mac, `/etc/zprofile` and `/etc/profile` run `eval \`/usr/libexec/path_helper -s\``.
- macOS `<paths.h>` in the SDK: `#define _PATH_STDPATH "/usr/bin:/bin:/usr/sbin:/sbin"`.
- launchctl(1) (local): "`path` Sets the PATH environment variable for all services within the target domain to the string value. ... A reboot is required for changes made through this subcommand to take effect."
- [systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html): "$PATH Colon-separated list of directories to use when launching executables. systemd uses a fixed value of "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin" in the system manager. In case of the user manager, a different path may be configured by the distribution."
- [environment.d(5)](https://www.freedesktop.org/software/systemd/man/latest/environment.d.html): "Configuration files in the environment.d/ directories contain lists of environment variable assignments passed to services started by the systemd user instance." Also: "in the GNOME environment, the graphical terminal emulator runs as the gnome-terminal-server.service user unit ... For other instances of the shell, not launched by the user service manager, the environment they inherit is defined by the program that starts them."
- [Microsoft: Environment Variables](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables): "By default, a child process inherits the environment variables of its parent process." Also: "To programmatically add or modify system environment variables, add them to the HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager\Environment registry key, then broadcast a WM_SETTINGCHANGE message with lParam set to the string "Environment"."
- [npm folders](https://docs.npmjs.com/cli/configuring-npm/folders): "The `prefix` config defaults to the location where node is installed. On most systems, this is `/usr/local`. On Windows, it's `%AppData%\npm`." Also: "When in global mode, executables are linked into `{prefix}/bin` on Unix, or directly into `{prefix}` on Windows."
- [Homebrew Installation](https://docs.brew.sh/Installation), reviewed 2026-09-21: "The script installs Homebrew to its default prefix (`/opt/homebrew` for Apple Silicon and `/home/linuxbrew/.linuxbrew` for Linux)". The page shows `eval "$(<Homebrew prefix path>/bin/brew shellenv)"`.
- Homebrew's [uninstall.sh](https://github.com/Homebrew/install/blob/HEAD/uninstall.sh) still checks `/usr/local`: "If migrated from Intel to ARM old path will remain".

## How the 2026 installers detect these harnesses (used to judge signal quality)

- Vercel `skills`, [src/agents/definitions.ts](https://github.com/vercel-labs/skills/blob/HEAD/src/agents/definitions.ts):
  - `claudeHome = process.env.CLAUDE_CONFIG_DIR?.trim() || join(home, '.claude')` with `detectInstalled: existsSync(claudeHome)`.
  - Codex is detected by `existsSync(codexHome) || existsSync('/etc/codex')`.
  - Cursor by `existsSync(join(home, '.cursor'))`, Gemini CLI by `existsSync(join(home, '.gemini'))`, GitHub Copilot by `existsSync(join(home, '.copilot'))`, and Grok Build by `existsSync(grokHome)` (`GROK_HOME` or `~/.grok`).
  - Antigravity by `~/.gemini/antigravity` and Antigravity CLI by `~/.gemini/antigravity-cli`.
  - A code comment: "agy, the IDE and Antigravity 2.0 read global skills from ~/.gemini/config/skills".
- add-mcp, [src/agents.ts](https://github.com/neon-solutions/add-mcp/blob/HEAD/src/agents.ts): Antigravity is detected by `existsSync(join(home, ".gemini", "config"))`, and the others by `~/.claude`, `~/.codex`, `~/.cursor`, `~/.gemini`, `copilotHome` and `getGrokHome()`.
- Docker MCP Toolkit, [pkg/client/config.yml](https://github.com/docker/mcp-gateway/blob/HEAD/pkg/client/config.yml):
  - claude-code `installCheckPaths`: `$HOME/.claude`, `$USERPROFILE\.claude`, `$CLAUDE_CONFIG_DIR`.
  - cursor: `/Applications/Cursor.app`, `$AppData/Cursor/`.
  - gemini: `$HOME/.gemini`, `$USERPROFILE\.gemini`.
  - In [codex_handler.go](https://github.com/docker/mcp-gateway/blob/HEAD/pkg/client/codex_handler.go), codex is checked at `$HOME/.codex` and `$USERPROFILE\.codex`.
