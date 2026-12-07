# Evidence for question 5: how `doctor` commands work in respected CLIs

Read on 2026-12-07 from each tool's source on its default branch and its docs.

## `brew doctor`

Sources: [Library/Homebrew/cmd/doctor.rb](https://github.com/Homebrew/brew/blob/HEAD/Library/Homebrew/cmd/doctor.rb) and the [Manpage](https://docs.brew.sh/Manpage)
- "Check your system for potential problems. Will exit with a non-zero status if any potential problems are found."
- "Please note that these warnings are just used to help the Homebrew maintainers with debugging if you file an issue. If everything you use Homebrew for is working fine: please don't worry or file an issue; just ignore this."
- Flags:
  - "`--list-checks` ... List all audit methods, which can be run individually if provided as arguments."
  - "`-D`, `--audit-debug` ... Enable debugging and profiling of audit methods."
  - A hidden `--json` ("Print a JSON representation.") outputs `{ tier:, findings: }`.
  - It also respects `--quiet`.
- In code:
  - The slow checks `check_for_broken_symlinks` and `check_missing_deps` run last.
  - Cask checks are skipped when no casks are installed.
  - Each finding sets `Homebrew.failed = true` and is printed with `opoo` (a "Warning:" line) to stderr.
  - The end shows either `Diagnostic::Finding.support_tier_message(tier:)` or "Your system is ready to brew."
- It only reports and never fixes. The fix text is part of each warning.

## `flutter doctor`

Sources: [commands/doctor.dart](https://github.com/flutter/flutter/blob/HEAD/packages/flutter_tools/lib/src/commands/doctor.dart), [doctor.dart](https://github.com/flutter/flutter/blob/HEAD/packages/flutter_tools/lib/src/doctor.dart), [doctor_validator.dart](https://github.com/flutter/flutter/blob/HEAD/packages/flutter_tools/lib/src/doctor_validator.dart) and [runner/flutter_command.dart](https://github.com/flutter/flutter/blob/HEAD/packages/flutter_tools/lib/src/runner/flutter_command.dart)
- Description: "Show information about the installed tooling."
- Flags:
  - `--android-licenses`: "Run the Android SDK manager tool to accept the SDK's licenses." It runs an interactive external tool. I found no other flag that fixes anything.
  - `--check-for-remote-artifacts` (hidden unless verbose).
  - `-v`.
- Per-validator status symbols: `ValidationType.crash => '[☠]'`, `missing => '[✗]'`, `success => '[✓]'`, `notAvailable || partial => '[!]'`. Message markers are `✗` for errors and `•` for information.
- Summary: "! Doctor found issues in $issues categor(y|ies)." or "• No issues found!"
- Each validator is capped: `static const doctorDuration = Duration(minutes: 4, seconds: 30);` and "`${validator.title} exceeded maximum allowed duration of $doctorDuration`". A validator that throws becomes a crash result (`validator.createCrashResult(exception, stackTrace)`).
- Exit status: the command returns `FlutterCommandResult(success ? ExitStatus.success : ExitStatus.warning)`. In flutter_command.dart I found that result used only for analytics (`_sendPostUsage`), and no code that turns `warning` into a non-zero exit. So it appears `flutter doctor` exits 0 even when it finds issues. This is an inference from the code that I did not test.

## `react-native doctor` (@react-native-community/cli-doctor)

Sources: [commands/doctor.ts](https://github.com/react-native-community/cli/blob/HEAD/packages/cli-doctor/src/commands/doctor.ts), [tools/printFixOptions.ts](https://github.com/react-native-community/cli/blob/HEAD/packages/cli-doctor/src/tools/printFixOptions.ts), [healthchecks/cocoaPods.ts](https://github.com/react-native-community/cli/blob/HEAD/packages/cli-doctor/src/tools/healthchecks/cocoaPods.ts), [healthchecks/androidSDK.ts](https://github.com/react-native-community/cli/blob/HEAD/packages/cli-doctor/src/tools/healthchecks/androidSDK.ts) and [cli-tools/src/runSudo.ts](https://github.com/react-native-community/cli/blob/HEAD/packages/cli-tools/src/runSudo.ts)
- Description: "Diagnose and fix common Node.js, iOS, Android & React Native issues."
- Options: "`--fix` ... Attempt to fix all diagnosed issues." and "`--contributor` ... Add healthchecks required to installations required for contributing to React Native."
- Interactive fix mode, when there are errors or warnings:
  - Keys: `FIX_ALL_ISSUES: 'f'`, `FIX_ERRORS: 'e'`, `FIX_WARNINGS: 'w'`, `EXIT: '\r'`.
  - The menu prints "Press f to try to fix issues.", "Press e to try to fix errors.", "Press w to try to fix warnings." and "Press Enter to exit."
  - It uses `process.stdin.setRawMode(true)` when available.
- Exit: Enter or Ctrl-C calls `process.exit(0)`. After running fixes it also exits with `process.exit(0)`. A fix that fails throws `CLIError('Failed to run automatic fixes.')`. I found no non-zero exit for checks that fail.
- Fixes can be platform-specific: `healthcheck.win32AutomaticFix || healthcheck.runAutomaticFix`, and likewise for darwin and linux.
- The CocoaPods fix runs `execa('gem', ['install', 'cocoapods', '--no-document'])`; if that fails, it runs `runSudo(...)` with the same command. runSudo uses `@vscode/sudo-prompt` (`sudo.exec(command, {name: 'React Native CLI'}, ...)`), which shows the OS's admin password dialog.
- The Android SDK fix calls `downloadAndUnzip(...)` into the SDK root and uses `setEnvironment` and `updateEnvironment` on Windows.

## `expo doctor` (`npx expo-doctor`)

Sources: [packages/expo-doctor/README.md](https://github.com/expo/expo/blob/HEAD/packages/expo-doctor/README.md), [src/doctor.ts](https://github.com/expo/expo/blob/HEAD/packages/expo-doctor/src/doctor.ts), [src/index.ts](https://github.com/expo/expo/blob/HEAD/packages/expo-doctor/src/index.ts) and [Expo CLI docs](https://docs.expo.dev/more/expo-cli/)
- Usage: `npx expo-doctor [path] [options]`. Options are `-h, --help`, `-v, --version` and "--verbose print all test results, including passing ones".
- Environment variables:
  - `EXPO_DOCTOR_SKIP_DEPENDENCY_VERSION_CHECK`
  - `EXPO_DOCTOR_ENABLE_DIRECTORY_CHECK`
  - `EXPO_DOCTOR_WARN_ON_NETWORK_ERRORS`, in code: "...is enabled, so these errors will not fail Doctor"
- Output:
  - `✔` or `✖` per check.
  - "`${passed}/${total} checks passed. ${failed} checks failed. Possible issues detected:`", followed by each failed check's issue and advice.
  - "Use the --verbose flag to see more details about passed checks."
- In a non-interactive environment it prints plain logs instead of spinners ("to avoid ORA console clutter in EAS build logs and other non-interactive environments").
- Failing checks end with `Log.exit(...)`: "N checks failed, indicating possible issues with the project."
- It needs the network: "This check requires a connection to the Expo API."
- The related fixer is separate. Expo CLI docs: "`npx expo install --check` prompts you about packages that are installed incorrectly ... It exits with non-zero in Continuous Integration (CI). ... In contrast, `npx expo install --fix` will always fix packages if needed, regardless of the environment." Also: "`CI` ... When enabled, the CLI will disable interactive functionality, skip optional prompts, and fail on non-optional prompts."

## `npm doctor`

Sources: [npm-doctor docs](https://docs.npmjs.com/cli/commands/npm-doctor) and [lib/commands/doctor.js](https://github.com/npm/cli/blob/latest/lib/commands/doctor.js)
- "`npm doctor` runs a set of checks to ensure that your npm installation has what it needs to manage your JavaScript packages." "By default npm runs all of these checks. You can limit what checks are ran by specifying them as extra arguments."
- Checks: "Connecting to the registry", "Checking npm version", "Checking node version", "Checking configured npm registry", "Checking for git executable in PATH", the permissions checks on the cache, local and global `node_modules` and bin folders, and "Verifying cache contents (this may take awhile)".
- Output: each title, then "Ok" or "Not ok" followed by the reason. At the end: "Some problems found. See above for recommendations." (or the silent-mode variant). The thrown error gives a non-zero exit.
- On a corrupt cache, the docs say: "In the event that there are corrupt packages in your cache, you should probably run `npm cache clean -f` and reset the cache."
- The code, though, runs `cacache.verify(...)` and logs "Corrupted content removed: ${badContentCount}" and "Content garbage-collected: ${reclaimedCount} (${reclaimedSize} bytes)". So this check changes the cache.
- The git check uses `which('git')`, which looks the program up without running it.

## `claude doctor` and `/doctor` (Claude Code)

Sources: [setup](https://code.claude.com/docs/en/setup), [troubleshooting](https://code.claude.com/docs/en/troubleshooting) and [troubleshoot-install](https://code.claude.com/docs/en/troubleshoot-install)
- "`claude doctor` prints read-only installation and settings diagnostics without starting a session, including install health, settings-file validation errors, and any warnings with suggested fixes."
- "run `/doctor` inside Claude Code for an automated check of your installation, settings, extensions, and context usage; it proposes fixes it can apply after you confirm. If `claude` won't start at all, run `claude doctor` from your shell instead."
- Example lines:
  - the `Auto-updates` line: "disabled (set by env: DISABLE_AUTOUPDATER)"
  - Search: "OK (bundled)"
  - "`Last update attempt: failed (install_failed)` line gives a date but no cause"
  - The launcher check: "`claude doctor` reports that the launcher `was not created by the native installer`."
- A lesson the docs record: "`claude update` and `claude doctor` scan your shell configuration files for an outdated `claude` alias: `~/.zshrc`, `~/.bashrc`, and `~/.config/fish/config.fish`, plus on macOS the first of `~/.bash_profile`, `~/.bash_login`, or `~/.profile` that exists. ... Before v2.1.214, a directory at one of those paths made both commands hang and left the System diagnostics section of `/status` blank. `claude doctor` hung with no output".
- No exit codes or flags for running without a terminal are documented (gap).

## `pnpm doctor`

Source: [pnpm doctor](https://pnpm.io/cli/doctor), from the repo file `pnpm/pnpm.io docs/cli/doctor.md`
- Usage: `pnpm doctor [--offline] [--benchmark] [--json]`.
- "Each check reports how to fix what it finds, and the command exits with a non-zero code when any check fails. Warnings do not fail the command."
- Sample output lines:
  - "✓ Install method: pnpm"
  - "✓ Registry connectivity: https://registry.npmjs.org/ (128ms)"
  - "✓ Install smoke test: offline "file:" install linked its dependency"
  - "✓ Lifecycle scripts: an install script ran /Users/example/.../bin/node"
  - "All checks passed"
- The install-method check "warns when the `pnpm` found on `PATH` is not the one in the global bin directory. This happens when a copy from another installer, such as npm, Homebrew, Volta, or Scoop, comes first on `PATH`."
- Global bin directory: "Checks that the directory pnpm links global executables into is on `PATH` and writable. If it is missing from `PATH`, the fix is to run `pnpm setup`."

## `mise doctor`

Source: [mise doctor](https://mise.jdx.dev/cli/doctor.html)
- "**Usage:** `mise doctor [-J --json] [SUBCOMMAND]`", "**Effect:** read-only"
- "Prints mise's version, whether shell activation and shims are set up, its directories, the config files, tools, and environment in use, and its settings, then lists any problems and warnings with a suggested fix. Exits with status 1 when it finds a problem. Include this output when you report a bug."
- Subcommands: `mise doctor path [-f --full]` and `mise doctor project`.

## `chezmoi doctor`

Sources: [chezmoi doctor](https://www.chezmoi.io/reference/commands/doctor/) and [internal/cmd/doctorcmd.go](https://github.com/twpayne/chezmoi/blob/HEAD/internal/cmd/doctorcmd.go)
- Flags: "`--check` *regexp* Only run checks with names matching *regexp*." and "`--no-network` Do not use any network connections."
- The results, as defined in the code:
  - `omitted`: "not relevant for this system"
  - `failed`: "The check ran, but could not be completed."
  - `skipped`: "a precondition was not met"
  - `ok`
  - `info`: "found something interesting, but not a problem"
  - `warning`: "might indicate a problem"
  - `error`: "found a definite problem"
- Output is a tab-aligned table with the header `RESULT\tCHECK\tMESSAGE`.
- Exit code: `if worstResult > checkResultWarning { return chezmoi.NewExitWithCodeError(1) }`.
- "A binaryCheck checks that a binary called name is installed and optionally at" a minimum version. Several entries set `versionArgs: []string{"--version"}`, so doctor runs those external binaries. I did not list which tools each entry covers.

## Doctor commands in the harnesses themselves

- Grok Build TUI: "`grok mcp doctor [name]` diagnoses configuration and connectivity. `list` and `doctor` take `--json` for machine-readable output." Source: [MCP servers](https://docs.grok.com/build/features/mcp-servers).
- None of the Codex, Copilot CLI, Antigravity or Gemini CLI docs that I fetched mention a `doctor` command. I searched those pages for "doctor".
