# Evidence for question 3: how respected tools uninstall themselves

Read on 2026-12-07. Scripts were read as source, never run.

## Homebrew `uninstall.sh`

Sources: [Homebrew/install uninstall.sh](https://github.com/Homebrew/install/blob/HEAD/uninstall.sh) and [README](https://github.com/Homebrew/install/blob/HEAD/README.md)
- Usage text:
  ```
  Usage: [NONINTERACTIVE=1] $0 [options]
      -p, --path=PATH  Sets Homebrew prefix. Defaults to ${homebrew_prefix_default}.
          --skip-cache-and-logs
                       Skips removal of HOMEBREW_CACHE and HOMEBREW_LOGS.
      -f, --force      Uninstall without prompting.
      -q, --quiet      Suppress all output.
      -n, --dry-run    Simulate uninstall but don't remove anything.
      -h, --help       Display this message.
      NONINTERACTIVE   Imply --force if NONINTERACTIVE is non-empty.
  ```
  The parser also accepts `-d` for dry run (`-d | -n | --dry-run`).
- The prompt runs only when stdin is a terminal. It does not open `/dev/tty`:
  ```
  if [[ -t 0 && -z "${opt_force}" && -z "${opt_dry_run}" ]]
  then
    read -rp "Are you sure you want to uninstall Homebrew? This will remove your installed packages! [y/N] "
    [[ "${REPLY}" == [yY]* ]] || abort
  fi
  ```
- The README's documented invocation keeps stdin on the terminal: `/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/uninstall.sh)"`. Non-interactive: `NONINTERACTIVE=1 /bin/bash -c "$(curl ...)"`. For another prefix: "download the uninstall script and run it with `--path`".
- What it removes:
  - `${HOMEBREW_PREFIX}/Cellar`, `Caskroom`, and the repository (with sudo where needed).
  - `/etc/paths.d/homebrew`, only if it contains the prefix's `bin`.
  - Unless `--skip-cache-and-logs`: `~/Library/Caches/Homebrew`, `~/Library/Logs/Homebrew`, `/Library/Caches/Homebrew`, `~/.cache/Homebrew`, `$HOMEBREW_CACHE` and `$HOMEBREW_LOGS`.
  - App links in `/Applications` and `~/Applications` that resolve into the Cellar.
- What it leaves, and says so: "The following possible Homebrew files were not deleted:" … "You may wish to remove them yourself."
- On failure: "Homebrew partially uninstalled (but there were steps that failed)!" and "To finish uninstalling rerun this script with `sudo`."
- A grep of the script for `shellenv`, `zprofile` or `profile` finds nothing, so it does not touch the `brew shellenv` line in shell profiles.
- It starts with "# Invalidate sudo timestamp before exiting" and runs `/usr/bin/sudo -k`.

## `rustup self uninstall`

Sources: [src/cli/self_update.rs](https://github.com/rust-lang/rustup/blob/HEAD/src/cli/self_update.rs) on the default branch, [the 1.29.0 tag](https://github.com/rust-lang/rustup/blob/1.29.0/src/cli/self_update.rs), [msg.rs](https://github.com/rust-lang/rustup/blob/HEAD/src/cli/self_update/msg.rs), [unix.rs](https://github.com/rust-lang/rustup/blob/HEAD/src/cli/self_update/unix.rs), [windows.rs](https://github.com/rust-lang/rustup/blob/HEAD/src/cli/self_update/windows.rs) and [CHANGELOG](https://github.com/rust-lang/rustup/blob/HEAD/CHANGELOG.md)
- The prompt (msg.rs): "# Thanks for hacking in Rust! This will uninstall all Rust toolchains and data, and remove `{cargo_bin_dir}` from your `PATH` environment variable." With `--no-modify-path`: "Your `PATH` environment variable will not be touched." It then asks `common::confirm("\nContinue? (y/N)", false, ...)`. `-y` (no_prompt) skips the question.
- Builds that ship without self-update refuse: "self-uninstall is disabled for this build of rustup" and "you should probably use your system package manager to uninstall rustup". It also errors with `NotSelfInstalled` when `$CARGO_HOME/bin/rustup` is absent.
- Order of steps: remove toolchains, then RUSTUP_HOME ("removing rustup home"), then the cargo home.
- In 1.29.0 (CHANGELOG `## [1.29.0] - 2026-03-05`), the code says "Delete everything in CARGO_HOME *except* the rustup bin", then "everything in bin except rustup and tools". Binaries the user installed with `cargo install` are deleted too.
- On the default branch, after 1.29.0 (`clean_cargo_home`): "This removes non-`bin` entries in `$CARGO_HOME`, removes rustup tool links and executable from `$CARGO_HOME/bin`, then removes `$CARGO_HOME/bin` and `$CARGO_HOME` only if they are empty. Nonempty directories are left in place." It warns "keeping non-empty cargo bin directory".
- 1.29.0 changelog: "cli: add `rustup self uninstall --no-modify-path`".
- Unix PATH cleanup (unix.rs `remove_source_command`) deletes the exact line it added from each rc file. The code carries the comment "FIXME: This is whitespace sensitive where it should not be." Legacy lines removed are `export PATH="{cargo_home}/bin:$PATH"` and `source "{cargo_home}/env"`.
- Windows (windows.rs):
  - PATH is set with `set_expand_hstring` ("per issue #261, setting PATH should use REG_EXPAND_SZ").
  - It then broadcasts `SendMessageTimeoutA(... WM_SETTINGCHANGE ... "Environment" ...)` with a 5000 ms timeout.
  - The Add/Remove Programs entry is `const RUSTUP_UNINSTALL_ENTRY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Rustup";` with an `UninstallString`, and is deleted on uninstall.
  - Self-deletion: "Spawn a temporary rustup-gc-$random.exe to finish Windows uninstall". The gc exe is opened with `FILE_FLAG_DELETE_ON_CLOSE` and waits for the original rustup.exe to exit.
- No `--dry-run` or `--purge`.

## k3s (`k3s-uninstall.sh`, written at install time)

Source: [k3s install.sh](https://github.com/k3s-io/k3s/blob/HEAD/install.sh), function `create_uninstall`
- Path: `UNINSTALL_K3S_SH=${UNINSTALL_K3S_SH:-${BIN_DIR}/${SYSTEM_NAME}-uninstall.sh}`. With the default `BIN_DIR`, that is `/usr/local/bin/k3s-uninstall.sh`.
- The generated script begins:
  ```
  #!/bin/sh
  set -x
  [ \$(id -u) -eq 0 ] || exec sudo --preserve-env=K3S_DATA_DIR \$0 \$@
  ```
  `set -x` echoes every command. There is no prompt, and it re-executes itself under sudo.
- It runs `k3s-killall.sh`, then `systemctl disable ${SYSTEM_NAME}`, `systemctl reset-failed ${SYSTEM_NAME}` and `systemctl daemon-reload` (or `rc-update delete` on OpenRC). It removes the unit and env files (`rm -f ${FILE_K3S_SERVICE}`, `rm -f ${FILE_K3S_ENV}`).
- It deletes itself: `remove_uninstall() { rm -f ${UNINSTALL_K3S_SH} }` with `trap remove_uninstall EXIT`.
- It checks for other installs first: "Additional k3s services installed, skipping uninstall of k3s".
- It removes `kubectl`, `crictl` and `ctr` only `if [ -L ${BIN_DIR}/\$cmd ]`, that is, only if they are symlinks.
- Data is always deleted: `rm -rf /etc/rancher/k3s`, `/run/k3s`, `/run/flannel`, `clean_mounted_directory ${K3S_DATA_DIR}` (default `/var/lib/rancher/k3s`, without crossing mounts), `/var/lib/kubelet`, and the `k3s` binary. It also removes the `k3s-selinux` package with zypper, dnf/yum or rpm-ostree.
- No dry-run, force or keep-data flags.

## Ollama: the documented Linux removal

Source: [docs/linux.mdx](https://github.com/ollama/ollama/blob/HEAD/docs/linux.mdx), published as [docs.ollama.com/linux](https://docs.ollama.com/linux)
- "Remove the ollama service:" `sudo systemctl stop ollama`, `sudo systemctl disable ollama`, `sudo rm /etc/systemd/system/ollama.service`.
- "Remove ollama libraries from your lib directory (either `/usr/local/lib`, `/usr/lib`, or `/lib`):" `sudo rm -r $(which ollama | tr 'bin' 'lib')`
- "Remove the ollama binary from your bin directory (either `/usr/local/bin`, `/usr/bin`, or `/bin`):" `sudo rm $(which ollama)`
- "Remove the downloaded models and Ollama service user and group:" `sudo userdel ollama`, `sudo groupdel ollama`, `sudo rm -r /usr/share/ollama`
- [scripts/install.sh](https://github.com/ollama/ollama/blob/HEAD/scripts/install.sh) is what these steps undo. It creates the user with `useradd -r -s /bin/false -U -m -d /usr/share/ollama ollama`, writes `/etc/systemd/system/ollama.service`, and runs `systemctl daemon-reload` and `systemctl enable ollama`.

## Tailscale

Paraphrase from a WebFetch extraction of [Uninstall Tailscale (KB 1069)](https://tailscale.com/kb/1069/uninstall):
- Windows: Settings > Apps > Tailscale > Uninstall. For a full wipe, delete `C:\ProgramData\Tailscale` and `C:\Users\%USERNAME%\AppData\Local\Tailscale`. The page gives no msiexec or winget command.
- macOS, App Store build: delete the app. Full wipe: remove files under `~/Library`, the "Tailscale Tunnel" VPN configuration, and the Keychain entries `tailscale-machinekey`, `tailscale-logdata` and `tailscale-preferences`.
- macOS, standalone build: drag to Trash and confirm the system extension is removed. Full wipe: remove the VPN configuration and `/Library/Tailscale`. Or run `brew uninstall --cask --zap --force tailscale`.
- Linux: use the package manager that installed it (`apt-get remove`, `yum remove`, `zypper rm`, `dnf remove`). Full wipe: delete `/var/lib/tailscale/tailscaled.state`.
- The page does not say whether the device is removed from the tailnet, and does not say to log out first.

## Docker Desktop

Source: [Uninstall Docker Desktop](https://docs.docker.com/desktop/uninstall/), from the repo file `content/manuals/desktop/uninstall.md`
- "Uninstalling Docker Desktop destroys Docker containers, images, volumes, and other Docker-related data local to the machine, and removes the files generated by the application."
- Windows CLI: `Start-Process 'Docker Desktop Installer.exe' -Wait uninstall` or `start /w "" "Docker Desktop Installer.exe" uninstall`. The installer is at `C:\Program Files\Docker\Docker\` or, for per-user installs, `%LOCALAPPDATA%\Programs\DockerDesktop\`. The page lists residual paths, including `C:\ProgramData\Docker` and `C:\Users\<you>\.docker`.
- Mac CLI: `/Applications/Docker.app/Contents/MacOS/uninstall`, then "You can then move the Docker application to the trash." Residuals: `rm -rf ~/Library/Group\ Containers/group.com.docker` and `rm -rf ~/.docker`. A known `operation not permitted` error on the `~/Library/Containers` metadata "can be ignored".
- Ubuntu and Debian: `sudo apt remove docker-desktop`, then `rm -r $HOME/.docker/desktop`, `sudo rm /usr/local/bin/com.docker.cli` and `sudo apt purge docker-desktop` ("purges the remaining systemd service files"). Then "In `$HOME/.docker/config.json`, remove the `credsStore` and `currentContext` properties. These entries tell Docker where to store credentials and which context is active. If they remain after uninstalling Docker Desktop, they may conflict with a future Docker setup."

## Deno

Sources: [Installation, Uninstalling](https://docs.deno.com/runtime/getting_started/installation/), [deno_install install.sh](https://github.com/denoland/deno_install/blob/HEAD/install.sh) and [install.ps1](https://github.com/denoland/deno_install/blob/HEAD/install.ps1)
- Uninstall is manual: `deno clean`, then `rm -rf ~/.deno`. "Finally, remove the line that sources Deno's env file from your shell config (`~/.bashrc`, `~/.zshrc`, `~/.profile`, etc.). The shell install script appends a line like `. "$HOME/.deno/env"` — delete that line. Fish users should additionally remove `~/.config/fish/conf.d/deno.fish`."
- On Windows: `Remove-Item -Recurse -Force "$env:USERPROFILE\.deno"`, "Then remove the Deno `bin` directory from your `PATH` environment variable via System Settings."
- Package-manager installs: "use that package manager's uninstall command instead (e.g. `brew uninstall deno`, `scoop uninstall deno`)."
- The installer's flags are "-y, --yes Skip interactive prompts and accept defaults" and "--no-modify-path Don't add deno to the PATH environment variable".
- The installer's `/dev/tty` pattern:
  ```
  # If stdout is a terminal, see if we can run shell setup script (which includes interactive prompts)
  if { [ -z "$CI" ] && [ -t 1 ]; } || $should_run_shell_setup; then
  ...
      if [ -t 0 ]; then
          run_shell_setup "$@"
      else
          # This script is probably running piped into sh, so we don't have direct access to stdin.
          # Instead, explicitly connect /dev/tty to stdin
          run_shell_setup "$@" </dev/tty
  ```
- install.ps1 sets the user PATH with `[System.Environment]::SetEnvironmentVariable('Path', "${Path};${BinDir}", $User)`.

## Bun

Sources: [Installation, Uninstall](https://bun.com/docs/installation), [bun.sh/install](https://bun.sh/install) and [bun.sh/install.ps1](https://bun.sh/install.ps1)
- macOS and Linux: `rm -rf ~/.bun`. Windows: `powershell -c ~\.bun\uninstall.ps1`. Package managers: `npm uninstall -g bun`, `brew uninstall bun`, `scoop uninstall bun`.
- The shell installer appends a `# bun` block to `~/.config/fish/config.fish`, `~/.zshrc`, or `~/.bash_profile` / `~/.bashrc` (also `$XDG_CONFIG_HOME` variants). The documented uninstall does not mention removing these lines.
- install.ps1:
  - "These three environment functions are roughly copied from https://github.com/prefix-dev/pixi/pull/692 / They are used instead of `SetEnvironmentVariable` because of unwanted variable expansions." It reads the registry with `[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames`.
  - It registers in Add/Remove Programs: `$RegistryKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Bun"`, `DisplayName` "Bun", `UninstallString` = `powershell -c "& '$BunRoot\uninstall.ps1' -PauseOnError" -ExecutionPolicy Bypass`.

## uv

Sources: [Installing uv, Uninstallation](https://docs.astral.sh/uv/getting-started/installation/#uninstallation), [astral.sh/uv/install.sh](https://astral.sh/uv/install.sh) and [install.ps1](https://astral.sh/uv/install.ps1)
- Step 1, "Clean up stored data (optional)": `uv cache clean`, `rm -r "$(uv python dir)"`, `rm -r "$(uv tool dir)"`.
- Step 2, "Remove the uv, uvx, and uvw binaries": `rm ~/.local/bin/uv ~/.local/bin/uvx`. On Windows: `rm $HOME\.local\bin\uv.exe`, `uvx.exe`, `uvw.exe`.
- "Prior to 0.5.0, uv was installed into `~/.cargo/bin`. ... Upgrading from an older version will not automatically remove the binaries from `~/.cargo/bin`."
- Windows install pattern: `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"`. For a pinned version, put it in the URL: `.../uv/0.13.13/install.ps1`. "The installation script may be inspected before use": `powershell -c "irm https://astral.sh/uv/install.ps1 | more"`.
- install.sh, a cargo-dist installer:
  - It writes a receipt to `RECEIPT_HOME="${XDG_CONFIG_HOME:-$INFERRED_HOME/.config}/uv"` (`$LOCALAPPDATA/uv` on Windows POSIX shells) as `$APP_NAME-receipt.json`.
  - It writes an `env` script into the install dir and adds a line sourcing it to `.profile`, `.bashrc`, `.bash_profile`, `.bash_login`, `.zshrc`, `.zshenv`, and `.config/fish/conf.d/$APP_NAME.env.fish`. It writes to `$GITHUB_PATH` when present.
  - `UV_NO_MODIFY_PATH` disables all of this; "--no-modify-path has been deprecated; please set UV_NO_MODIFY_PATH=1".
- install.ps1: "It will then add that dir to PATH by editing your Environment.Path registry key". It writes the receipt to `${env:LOCALAPPDATA}\uv`, or `XDG_CONFIG_HOME\uv` when that is set.
- The documented uninstall does not mention the receipt, the `env` scripts, or the rc-file lines. This is an inference from comparing the docs with the installer.

## Claude Code

Source: [setup: Uninstall Claude Code](https://code.claude.com/docs/en/setup#uninstall-claude-code). Quotes are in evidence-detection.md. In summary:
- Native: `rm -f ~/.local/bin/claude` and `rm -rf ~/.local/share/claude` (Windows `Remove-Item ...`).
- Package managers: `brew uninstall --cask claude-code` (or `claude-code@latest`), `winget uninstall Anthropic.ClaudeCode`, `sudo apt remove claude-code` plus removing the repo list and key, `sudo dnf remove claude-code` plus `/etc/yum.repos.d/claude-code.repo`, `apk del` plus the repo line and key, and `npm uninstall -g @anthropic-ai/claude-code`.
- "Removing configuration files will delete all your settings, allowed tools, MCP server configurations, and session history." That step (`rm -rf ~/.claude`, `rm ~/.claude.json`, project `.claude` and `.mcp.json`) is separate and optional.
- "If `claude` still runs afterward, you likely have a second installation or a leftover shell alias from an older installer."

## Removing a macOS `.pkg`

Sources: pkgutil(8) and installer(8) man pages, read locally on macOS (Darwin 27.2)
- "--forget package-id Discard all receipt data about package-id, but do not touch the installed files. DO NOT use this command from an installer package script to fix broken package design."
- "--files package-id List all of the files installed under the package-id." Also `--only-files` and `--only-dirs`; `--pkg-info package-id` prints extended information (including the install location); `--pkgs=REGEXP`.
- "The files and directories where receipts are stored are subject to change. Always use pkgutil to query or modify them."
- installer(8) has no uninstall option: the word "uninstall" does not appear in the man page.

## winget uninstall

Source: [winget uninstall command](https://learn.microsoft.com/en-us/windows/package-manager/winget/uninstall), from the repo file `hub/package-manager/winget/uninstall.md`
- Options: `--id`, `-e, --exact`, `--scope` (user or machine), `-i, --interactive`, `-h, --silent`, `--force`, "`--purge` | Deletes all files and directories in the package directory (portable).", "`--preserve` | Retains all files and directories created by the package (portable).", `--accept-source-agreements`, `--disable-interactivity`.
- "When using WinGet to uninstall a package, you may encounter a Microsoft Store agreement. ... you can add the `--source winget` WinGet flag".

## The Codex standalone installer, a model for prompts and rc blocks

Source: [chatgpt.com/codex/install.sh](https://chatgpt.com/codex/install.sh), read as source
- `prompt_yes_no` returns "no" when `CODEX_NON_INTERACTIVE` is `1`, `true` or `yes`. Otherwise:
  ```
  if ( : </dev/tty ) 2>/dev/null; then
    printf '%s [y/N] ' "$prompt" >/dev/tty
    if ! IFS= read -r answer </dev/tty; then
      return 1
  ...
  elif [ -t 0 ]; then
  ...
  else
    return 1
  ```
- PATH lines go inside a marked block, `# >>> Codex installer >>>` … `# <<< Codex installer <<<`, which a later run rewrites in place (`rewrite_path_block`).
