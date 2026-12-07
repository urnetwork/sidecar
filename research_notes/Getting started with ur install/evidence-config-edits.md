# Evidence for question 4: pitfalls when removing your own entries from other programs' config files

Read on 2026-12-07.

## Whether each harness's JSON allows comments, and how each harness rewrites its files

- Claude Code, [Settings](https://code.claude.com/docs/en/settings): "Settings files are strict JSON: a `//` comment or a trailing comma is a syntax error, and Claude Code reports the file as a [Settings Error] at the next start."
- Claude Code: `~/.claude.json` is a file "that it writes for itself; you don't need to edit it". It holds MCP servers and per-project state. Source: [Settings](https://code.claude.com/docs/en/settings).
- Claude Code, [The .claude directory](https://code.claude.com/docs/en/claude-directory): "`backups/` | Earlier versions of `~/.claude.json`, copied when Claude Code rewrites the file. Claude Code keeps the five newest copies, plus a copy of any version it couldn't parse."
- Claude Code, [Settings](https://code.claude.com/docs/en/settings): "Claude Code copies the broken file to `~/.claude/backups/.claude.json.corrupted.<timestamp>`, and in an interactive session asks whether to exit and fix it or reset to the default configuration."
- Copilot CLI, [config dir reference](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference), on `settings.json`: "The file supports JSON with comments (JSONC)." On `providers.json`: "Use a JSON object, without comments or trailing commas."
- Copilot CLI, per [add-mcp's README](https://github.com/neon-solutions/add-mcp/blob/HEAD/README.md): "Copilot writes replace the file with strict JSON, so comments in that file are dropped (including global `~/.copilot/mcp-config.json`)."
- Gemini CLI reads with `strip-json-comments` ([settings.ts](https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/config/settings.ts): `JSON.parse(stripJsonComments(content))`). It writes with `updateSettingsFilePreservingFormat` ([commentJson.ts](https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/utils/commentJson.ts): `import { parse, stringify } from 'comment-json';`), and atomically:
  ```
  function writeAtomicSync(filePath: string, content: string): void {
    ...
    const tempPath = path.join(dir, `.${path.basename(filePath)}.${process.pid}.${Date.now()}.${tempCounter++}.tmp`);
    try {
      fs.writeFileSync(tempPath, content, 'utf-8');
      fs.renameSync(tempPath, filePath);
  ```
- Antigravity CLI, [Settings](https://antigravity.google/docs/settings), on `~/.gemini/antigravity-cli/settings.json`:
  - "The CLI replaces the file in one step and makes it readable only by your user (`0600`)."
  - "**The file is normalized at startup.** When the CLI starts with a valid file, it rewrites the file in its own format, which also removes keys that are set to their default values."
  - "**Unknown keys are kept.**"
  - "saves a copy of the file next to it as `settings.json.corrupted.<timestamp>`"

## Libraries that preserve formatting

- [microsoft/node-jsonc-parser README](https://github.com/microsoft/node-jsonc-parser/blob/HEAD/README.md): "the *modify* API computes edits to insert, remove or replace a property or value in a JSON document." Also: "the *applyEdits* API applies edits to a document."
- [tailscale/hujson README](https://github.com/tailscale/hujson/blob/HEAD/README.md) is a Go library. "The `JWCC` format permits two things over standard JSON: 1. C-style line comments and block comments intermixed with whitespace," and trailing commas. "All JSON is valid JWCC." That it can patch a document in place without losing its comments is my understanding of the library, not something the README states (gap).
- [toml_edit README](https://github.com/toml-rs/toml/blob/HEAD/crates/toml_edit/README.md) is a Rust library: "...documents, while preserving comments, spaces *and relative order* of items."
- Codex's core crate depends on it: [codex-rs/core/Cargo.toml](https://github.com/openai/codex/blob/HEAD/codex-rs/core/Cargo.toml) lists `toml_edit = { workspace = true }`.
- [pelletier/go-toml v2 README](https://github.com/pelletier/go-toml/blob/HEAD/README.md): "go-toml can emit documents annotated with [comments and commented-out values]". It also has an "Unstable API ... Parser is the unstable API that allows iterative parsing of a TOML document at the AST level." The README does not describe reading a file and writing it back with its comments intact.

## Examples of tools that destroy formatting

- Docker MCP Toolkit: the Zed fixture [original.jsonc](https://github.com/docker/mcp-gateway/blob/HEAD/pkg/client/testdata/add_del/zed-append/original.jsonc) (nine `//` comment lines) becomes [after-add.json](https://github.com/docker/mcp-gateway/blob/HEAD/pkg/client/testdata/add_del/zed-append/after-add.json), a one-line minified JSON with no comments.
- Docker MCP Toolkit, Codex: [codex_handler.go](https://github.com/docker/mcp-gateway/blob/HEAD/pkg/client/codex_handler.go) does `toml.Unmarshal` into `map[string]any`, then `toml.Marshal`, then `os.WriteFile(configPath, output, 0o644)`.
- add-mcp ([formats/toml.ts](https://github.com/neon-solutions/add-mcp/blob/HEAD/src/formats/toml.ts)) and install-mcp ([client-config.ts](https://github.com/supermemoryai/install-mcp/blob/HEAD/src/client-config.ts)) both write with `TOML.stringify(...)`.
- Smithery: `fs.writeFileSync(configPath, JSON.stringify(finalConfig, null, 2))` for `.json` clients. Source: [client-config-io.ts](https://github.com/arcadeai-labs/smithery-cli/blob/HEAD/src/lib/client-config-io.ts).

## Files edited while the harness runs

- [anthropics/claude-code#40226](https://github.com/anthropics/claude-code/issues/40226), "Race condition: concurrent writes corrupt ~/.claude.json, recovery loop with no backoff". Opened 2026-03-28; closed 2026-06-11 as `not_planned`. The report says: "`~/.claude.json` got corrupted due to what appears to be concurrent writes from multiple Claude Code instances", and "Run multiple Claude Code instances simultaneously (normal workflow — CLI + IDE extension, multiple terminal tabs, etc.)", and "two JSON objects concatenated". This is a user report, not confirmed by Anthropic.
- [anthropics/claude-code#2810](https://github.com/anthropics/claude-code/issues/2810), "[BUG] Claude Code Configuration File Corruption", opened 2025-07-01 and still open: "Configuration/state files become corrupted (invalid JSON)".
- Copilot CLI, on `permissions-config.json`: "editing the file while a session is running may cause unexpected behavior." Source: [config dir reference](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference).
- Live reload means a harness can read a file mid-write:
  - Claude Code: "Direct edits to hooks in settings files are normally picked up automatically by the file watcher." ([Hooks](https://code.claude.com/docs/en/hooks))
  - Grok Build: "Grok Build watches hooks config files and reloads them automatically." ([Agents Window hooks](https://docs.grok.com/build/agents-window/hooks))
  - Codex: "Codex detects skill changes automatically." ([Build skills](https://learn.chatgpt.com/docs/build-skills))
  - Copilot: an MCP server added with `/mcp add` "is added and available immediately without restarting the CLI." ([Adding MCP servers](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers))
- Smithery checks whether the client is running (`pgrep`/`tasklist`) and prompts for a restart. Source: [utils/client.ts](https://github.com/arcadeai-labs/smithery-cli/blob/HEAD/src/utils/client.ts).

## Atomic writes, symlinks, permissions

- [google/renameio README](https://github.com/google/renameio/blob/HEAD/README.md), on what a naive temp-file-then-rename gets wrong:
  - "The temporary file should be removed when an error occurs, but a remove must not be attempted if the rename succeeded, as a new file might have been created with the same name."
  - "The temporary file must be created on the same file system (same mount point) for the rename to work"
  - "On POSIX operating systems, the `fsync` system call must be used to ensure that the `os.Rename()` call will not result in a 0-length file."
- Copilot CLI: "If `~/.copilot/settings.json` is a symlink—for example, to sync settings through a dotfiles repository—writes from the `/settings` command follow the symlink and update its target instead of replacing the symlink with a regular file." Source: [config dir reference](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference).
- Docker writes `0o644` ([global.go](https://github.com/docker/mcp-gateway/blob/HEAD/pkg/client/global.go)). Antigravity writes `0600` ([Settings](https://antigravity.google/docs/settings)).

## Encoding

- [about_Character_Encoding (PowerShell 5.1)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding?view=powershell-5.1):
  - "In Windows PowerShell, any Unicode encoding, except `UTF7`, always creates a BOM. PowerShell (v6 and higher) defaults to `utf8NoBOM` for all text output."
  - "`UTF8` Uses UTF-8 (with BOM)."
  - "For best overall compatibility, avoid using BOMs in UTF-8 files."
- add-mcp ([json.ts](https://github.com/neon-solutions/add-mcp/blob/HEAD/src/formats/json.ts)): "jsonc-parser reads a UTF-8 byte order mark as an invalid symbol; editors ..." so it strips `^﻿` before parsing.

## The Windows PATH registry value

- rustup ([windows.rs](https://github.com/rust-lang/rustup/blob/HEAD/src/cli/self_update/windows.rs)): "per issue #261, setting PATH should use REG_EXPAND_SZ." Also: "the registry key HKEY_CURRENT_USER\Environment\PATH is not a string. Not modifying the PATH variable".
- Bun ([install.ps1](https://bun.sh/install.ps1)): "They are used instead of `SetEnvironmentVariable` because of unwanted variable expansions."
- Grok ([unified install.ps1](https://x.ai/cli/unified/install.ps1)): "Prepends <dir> to the user PATH as stored (%VAR% entries stay unexpanded, ...". It sets and then clears the user variable `GROK_AGENT_HOST_PATH_UPDATED`.
- Microsoft ([Environment Variables](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables)): after changing the registry, "broadcast a WM_SETTINGCHANGE message with lParam set to the string "Environment"."

## Removing exactly your own lines and entries

- rustup ([unix.rs](https://github.com/rust-lang/rustup/blob/HEAD/src/cli/self_update/unix.rs)) removes the exact line it added. Its comment: "FIXME: This is whitespace sensitive where it should not be."
- The Codex installer wraps its rc-file lines in `# >>> Codex installer >>>` / `# <<< Codex installer <<<`. Source: [install.sh](https://chatgpt.com/codex/install.sh).
- Docker Desktop leaves keys behind and tells users to remove them by hand: "In `$HOME/.docker/config.json`, remove the `credsStore` and `currentContext` properties." Source: [Uninstall Docker Desktop](https://docs.docker.com/desktop/uninstall/).
- ruler keeps `.bak` backups by default and has a `revert` command that "restores files from backups (`.bak` files) when available, or removes generated files that didn't exist before." Source: [ruler README](https://github.com/intellectronica/ruler/blob/HEAD/README.md).

## Files shared between harnesses, and trust prompts

- add-mcp README: "`.mcp.json` is shared with Claude Code: removing a server from either agent removes it for both."
- Grok TUI: "Grok also loads MCP configurations from `~/.claude.json`, `.cursor/mcp.json`, and project `.mcp.json` files, merged below `config.toml` in priority." Source: [MCP servers](https://docs.grok.com/build/features/mcp-servers).
- Antigravity: "Use names that differ from your global servers: when two files use the same name, the server that is already running keeps it." Source: [Settings](https://antigravity.google/docs/settings).
- Codex: "Codex records trust against the hook's current hash, so new or changed hooks are marked for review and skipped until trusted." Source: [Hooks](https://learn.chatgpt.com/docs/hooks).
- Gemini CLI: "Gemini CLI **fingerprints** project hooks. If a hook's name or command changes (for example, via `git pull`), it is treated as a **new, untrusted hook**". Source: [hooks/index.md](https://github.com/google-gemini/gemini-cli/blob/main/docs/hooks/index.md).
- Grok TUI: "Project hooks require trust before they run". Source: [hooks](https://docs.grok.com/build/features/hooks).
