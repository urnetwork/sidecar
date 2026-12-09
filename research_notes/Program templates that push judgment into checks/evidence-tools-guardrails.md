# Evidence: guardrail tools (formatters, linters, custom rules, boundaries)

Sources fetched on 2026-12-08. Quotes are exact; where I removed markdown link syntax, bold markers or footnote markers inside a quote, the words are unchanged. GitHub-hosted docs and source code were read raw through the GitHub API. Quotes marked "(via fetch)" came from other sites through a fetch tool that can trim text. Versions and dates come from the GitHub API, npm, PyPI, crates.io, the Go module proxy, Maven Central and Google Maven, read the same day. "Vendor claim" marks numbers a project published about itself. This is the evidence behind `tools-detail/guardrails.md` in the research folder.

---

## Go toolchain: gofmt, go vet, `tool` directives, toolchains
- gofmt `-l` — "Do not print reformatted sources to standard output. If a file's formatting is different from gofmt's, print its name to standard output." — https://pkg.go.dev/cmd/gofmt (source `src/cmd/gofmt/doc.go`)
- gofmt `-d` — "Do not print reformatted sources to standard output. If a file's formatting is different than gofmt's, print diffs to standard output." — same
- gofmt's exit code comes from errors, not from unformatted files — "If f returns a non-nil error, that error will be reported after f's output (if any) and will cause a nonzero final exit code." — https://github.com/golang/go/blob/594a7effb57b/src/cmd/gofmt/gofmt.go
- go vet — "Vet's exit code is non-zero for erroneous invocation of the tool or if a problem was reported, and 0 otherwise. Note that the tool does not check every possible problem and depends on unreliable heuristics, so it should be used as guidance only, not as a firm indicator of program correctness." — https://pkg.go.dev/cmd/vet
- go vet JSON — "-json emit analysis diagnostics (and errors) in JSON format" — same
- Custom vet tools — "The -vettool=prog flag selects a different analysis tool with alternative or additional checks." — https://pkg.go.dev/cmd/go
- Go 1.24 — "Go modules can now track executable dependencies using `tool` directives in go.mod. This removes the need for the previous workaround of adding tools as blank imports to a file conventionally named "tools.go"." / "The new `-tool` flag for `go get` causes a tool directive to be added to the current module for named packages in addition to adding require directives." — https://go.dev/doc/go1.24
- Toolchain line — "The `toolchain` line declares a suggested toolchain to use with the module or workspace." — https://go.dev/doc/toolchain
- Toolchain verification — "Toolchains are downloaded like any other module, meaning that toolchain downloads can be proxied by setting `GOPROXY` and have their checksums checked by the Go checksum database." — same
- Current Go — `go1.27.5 stable=true` — https://go.dev/dl/?mode=json

## gofumpt
- "Enforce a stricter format than `gofmt`, while being backwards compatible. That is, `gofumpt` is happy with a subset of the formats that `gofmt` is happy with." — https://github.com/mvdan/gofumpt
- "The tool is a fork of `gofmt` as of Go 1.27.0, and requires Go 1.26 or later. It can be used as a drop-in replacement to format your Go code, and running `gofmt` after `gofumpt` should produce no changes." — same
- Release v0.12.0, 2026-09-07 (GitHub API; module proxy `"Time":"2026-09-07T22:34:18Z"`)

## goimports
- "Command goimports updates your Go import lines, adding missing ones and removing unreferenced ones." — https://github.com/golang/tools/blob/master/cmd/goimports/doc.go
- Flags — `"list files whose formatting differs from goimport's"` (`-l`), `"write result to (source) file instead of stdout"` (`-w`), `"display diffs instead of rewriting files"` (`-d`) — https://github.com/golang/tools/blob/master/cmd/goimports/goimports.go
- golang.org/x/tools v0.53.0, `"Time":"2026-11-17T19:04:59Z"` — https://proxy.golang.org/golang.org/x/tools/@latest

## golangci-lint v2
- Install — "Using `go install`/`go get`, "tools pattern", and `tool` command/directives installations aren't guaranteed to work. We recommend using binary installation." — https://golangci-lint.run/docs/welcome/install/local/
- Why — "When using the "tools pattern" or `tool` command/directives, the dependencies of a tool can modify the dependencies of another tool or your project. The resulting binary was not tested and is not guaranteed to work." — same
- If `go tool` anyway — "the best approach is to use a dedicated module or module file to isolate golangci-lint from other tools or dependencies." — same
- Reproducible CI — "It's important to have reproducible CI: don't start to fail all builds at the same time. With golangci-lint this can happen if you use option `linters.default: all` and a new linter is added or even without `linters.default: all` when one upstream linter is upgraded." — https://golangci-lint.run/docs/welcome/install/ci/
- Pin — "It's highly recommended installing a specific version of golangci-lint available on the releases page." — same
- Config version — "# Defines the configuration version." / "# The only possible value is "2"." — https://github.com/golangci/golangci-lint/blob/main/.golangci.reference.yml
- Default set — "# - `standard`: the "Default" linters" / "# Default: standard" — same
- Standard group in source — errcheck, govet, ineffassign, staticcheck and unused each carry `WithGroups(config.GroupStandard)` — https://github.com/golangci/golangci-lint/blob/3dc0cffd70682e19c0a893336babb47e931f9b5a/pkg/lint/lintersdb/builder_linter.go
- CLI flags (via fetch) — "--new-from-merge-base: Show only new issues created after the best common ancestor (merge-base against HEAD)"; "--new-from-rev: Show only new issues created after git revision REV"; "--whole-files: Show issues in any part of update files (requires new-from-rev or new-from-patch)"; "--issues-exit-code: Exit code when issues were found (default 1)"; "--max-issues-per-linter: Maximum issues count per one linter. Set to 0 to disable (default 50)"; "--max-same-issues: Maximum count of issues with the same text. Set to 0 to disable (default 3)"; output path flags: "Output path can be either stdout, `stderr` or path to the file to write to."; `config`: "Verify configuration against JSON schema." — https://golangci-lint.run/docs/configuration/cli/
- Cache — "Golangci-lint stores its cache in the subdirectory `golangci-lint` inside the default user cache directory." / "You can override the default cache directory with the environment variable `GOLANGCI_LINT_CACHE`; the path must be absolute." — same (source `docs/content/docs/configuration/cli.md`)
- `run` and `fmt` — "To apply both linter fixes and formatting, use `golangci-lint run --fix`." — same
- `fmt --diff` exit — in `pkg/goformat/runner.go` the `if c.opts.diff {` branch writes the patch and then sets `c.exitCode = 1` — https://github.com/golangci/golangci-lint/blob/3dc0cffd70682e19c0a893336babb47e931f9b5a/pkg/goformat/runner.go
- Large codebases — "The idea is to not fix all existing issues. Fix only newly added issue: issues in new code." / "To do this, set up the CI to run golangci-lint with options `--new-from-merge-base=main` or `--new-from-rev=HEAD~1`." — https://golangci-lint.run/docs/welcome/faq/
- Diff-mode gap — "If an issue is not reported as the same line as the changes then the issue will be skipped." / "To fix that, you have to use the option `--whole-files`." — same
- First run — "Because the first run caches type information. All subsequent runs will be faster." — same
- Unused exclusions — "# Log a warning if an exclusion rule is unused." / "# Default: false" — .golangci.reference.yml
- Release assets — `golangci-lint-2.15.0-checksums.txt` and per-archive `.sbom.json` files; no signature file seen — https://github.com/golangci/golangci-lint/releases/tag/v2.15.0 (GitHub API; licence GPL-3.0)

## nolintlint and `//nolint`
- Settings (values in the file are examples; defaults are in the comments) — "# Disable to ensure that all nolint directives actually have an effect." / "# Default: false" (`allow-unused`); "# Enable to require an explanation of nonzero length after each nolint directive." / "# Default: false" (`require-explanation`); "# Enable to require nolint directives to mention the specific linter being suppressed." / "# Default: false" (`require-specific`) — https://github.com/golangci/golangci-lint/blob/main/.golangci.reference.yml
- Purpose — "nolintlint is a Go static analysis tool to find ill-formed or insufficiently explained `//nolint` directives for golangci-lint" — https://github.com/golangci/golangci-lint/blob/main/pkg/golinters/nolintlint/internal/README.md
- Syntax — "`nolint` is not regular comment but a directive." / "This means that no spaces are allowed between:" (`//` and `nolint`, `nolint` and `:`, `:` and the linter name) — https://golangci-lint.run/docs/linters/false-positives/
- Broad forms — "To exclude issues from all linters use `//nolint:all`." / "Also, you can exclude all issues in a file by:" — same

## golangci-lint plugins and Action
- Module plugins — "Define your building configuration into `.custom-gcl.yml`." / "Run the command `golangci-lint custom` (or `golangci-lint custom -v` to have logs)." / "Run the resulting custom binary of golangci-lint (`./custom-gcl` by default)." — https://golangci-lint.run/docs/plugins/module-plugins/
- Go plugins — "We recommend using Module Plugin System instead of the Go Plugin System." — https://golangci-lint.run/docs/plugins/go-plugins/
- Action cache — "We save and restore the following directory: `~/.cache/golangci-lint`." / "The interval number ensures that we periodically invalidate our cache (every 7 days)." — https://github.com/golangci/golangci-lint-action
- Action config check — "If the GitHub Action detects a configuration file, validation will be performed unless this option is set to `false`." — same (latest v9.3.0, 2026-06-29)

## Staticcheck
- Reason required — "The `//lint:ignore Check1[,Check2,...,CheckN] reason` directive ignores one or more checks on the following line of code. The `reason` is a required field that must describe why the checks should be ignored for that line of code." — https://staticcheck.dev/docs/configuration/
- Unused directives — "It is crucial to update or remove outdated linter directives when code has been changed. Staticcheck helps you with this by making unnecessary directives a problem of its own." / "tmp.go:1:2: this linter directive didn't match anything; should it be removed?" / "Checks that have been disabled via configuration files will not cause directives to be considered unnecessary." — same
- Config scope — "Configuration files are named `staticcheck.conf` and apply to subtrees of packages." — same
- JSON — "The JSON formatter emits one JSON object per problem found – that is, it is a stream of objects, not an array." — https://staticcheck.dev/docs/running-staticcheck/cli/formatters/
- Formats in source — `case "text", "stylish", "json", "sarif", "binary", "null":` — https://github.com/dominikh/go-tools/blob/8371db75e9daf10073dc2ba684c2a24a1d6ead95/lintcmd/cmd.go
- SARIF exits 0 — "// When emitting SARIF, finding errors is considered success." (then `return 0`; other formats `return 1`) — same
- `-fail` — "Comma-separated list of `checks` that can cause a non-zero exit status." — same
- Release 2026.2.2, 2026-10-12, a `.sha256` per archive; module `honnef.co/go/tools` v0.8.2 (`"Ref":"refs/tags/2026.2.2"`) — https://github.com/dominikh/go-tools/releases/tag/2026.2.2

## go/analysis
- "Package analysis defines the interface between a modular static analysis and an analysis driver program." — https://pkg.go.dev/golang.org/x/tools/go/analysis
- "Package analysistest provides utilities for testing analyzers." (examples use `// want` comments) — https://github.com/golang/tools/blob/master/go/analysis/analysistest/analysistest.go
- "Package singlechecker defines the main function for an analysis driver with only a single analyzer." — https://github.com/golang/tools/blob/master/go/analysis/singlechecker/singlechecker.go

## ruleguard and go-critic
- "analysis-based Go linter that runs dynamically loaded rules." / "You write the rules, `ruleguard` checks whether they are satisfied." / "Custom linting rules without re-compilation and Go plugins" — https://github.com/quasilyte/go-ruleguard
- Stale quick start — "It's advised that you get a binary from the latest release" (linking v0.3.18; the latest tag is v0.4.5, 2025-09-25) — same
- In golangci-lint — "# Determines the behavior when an error occurs while parsing ruleguard files." / "# If flag is not set, log error and skip rule files that contain an error." / "# - 'all':    fail on all errors." — .golangci.reference.yml

## depguard, gomodguard, go-arch-lint, arch-go
- depguard — "A Go linter that checks package imports are in a list of acceptable packages." / "The Depguard binary looks for a file named `^\.?depguard\.(yaml|yml|json|toml)$` in the current working directory." — https://github.com/OpenPeeDeeP/depguard
- depguard default — "# Default (applies if no custom rules are defined): Only allow $gostd in all files." — .golangci.reference.yml
- depguard version — v2.3.0, `"Time":"2026-10-27T01:39:31Z"` (module proxy); GitHub's latest release object is v2.0.0 (2023-03-25); licence GPL-3.0 (GitHub API)
- gomodguard — "Allow and block list linter for direct Go module dependencies." / "Indirect modules are not considered." / "Exit code when issues were found (default 2)" / "Report results to one of the following formats: checkstyle. A report file destination must also be specified" — https://github.com/ryancurrah/gomodguard
- go-arch-lint — "Linter used to enforce some good project structure and validate top level architecture (code layers)" — https://github.com/fe3dback/go-arch-lint
- go-arch-lint adoption — "Linter find some issues in the project. Don’t fix them right now, but “legalize” them by adding them to the config and marking `todo` with the label" / "After fixes, clean up config to target state" — same
- go-arch-lint output and exit — "--json                   (alias for --output-type=json)"; status codes "0 | Project has correct architecture" and "1 | Found warnings" — same
- arch-go — "Current version supports threshold configuration for compliance and coverage rate. By default both limits are set to 100%." / "Generates a JSON report with the evaluation result. The JSON report is generated in `.arch-go/report.json`" — https://github.com/arch-go/arch-go

## Biome
- Licence and scope — "Biome is MIT licensed or Apache 2.0 licensed" / "Biome is a fast formatter for JavaScript, TypeScript, JSX, JSON, CSS, GraphQL, HTML, Markdown, YAML, and SCSS that scores 97% compatibility with Prettier." / "features more than 750 rules" — https://github.com/biomejs/biome
- Pinning — "When using a package manager, the `-E` flag pins the exact version in your `package.json`, so every contributor and your CI run the same version of Biome." — https://github.com/biomejs/website/blob/main/src/content/docs/en/installation/install-biome.mdx
- Why pin — "Biome follows semantic versioning. Even patch releases can change your formatting or linting results, so pin the exact version of Biome in your project." — https://github.com/biomejs/website/blob/main/src/content/docs/en/installation/upgrade-biome.mdx
- `ci` — "Runs formatting checks, linting checks, and assist actions in CI without modifying files." — https://github.com/biomejs/website/blob/main/src/content/docs/en/reference/cli.mdx
- `--changed` — "Checks only files with committed changes compared to the configured `vcs.defaultBranch` or the base reference specified by `--since`. Staged and unstaged changes are not included. This option is intended for CI." — same
- Display cap — "Limits the number of diagnostics displayed. Use `none` to remove the limit." / "Defaults to `20`." — same
- Warnings — "Exits with an error status if any warning diagnostics are emitted." (`--error-on-warnings`) — same
- Reporters — the table lists `json`, `json-pretty`, `github`, `gitlab`, `junit`, `checkstyle`, `rdjson`, `sarif`; "The `json` and `json-pretty` reporters are experimental and may change in patch releases." — same
- Reason required — "A suppression comment starts with `biome-ignore`, followed by what to ignore and a reason" / "The reason, after the colon. It is required, so write something that helps your teammates." — https://github.com/biomejs/website/blob/main/src/content/docs/en/guides/suppressions.mdx
- Broad forms allowed — "| `biome-ignore lint: <reason>` | Every lint rule |" / "Prefer the most specific form, so that you do not hide other problems by accident." — same
- Adoption without a baseline file — "Biome adds a `biome-ignore` comment with your reason above each violation. New code is checked normally, and you can search for the reason to find what is left to fix." — same
- Unused — "When a suppression comment no longer hides anything, for example because someone fixed the code, Biome reports it as unused." — same
- Severity seen in Biome's own CLI test snapshot (warning marker `!`) — `file.js:7:1 suppressions/unused` / "! Suppression comment has no effect because another suppression comment suppresses the same rule." — https://github.com/biomejs/biome/blob/025a9d7182be/crates/biome_cli/tests/snapshots/main_cases_suppressions/unused_suppression_after_top_level.snap
- Plugins — "GritQL plugins describe the code you want to find by showing what it looks like. They need little code, and Biome keeps their memory usage low. However, they run on every file, even when the pattern cannot match, and they cannot use information such as the semantic model or the path of the file." / "JavaScript plugins are JavaScript or TypeScript modules. They can use the syntax tree, the semantic model, and the path of the file, but they need much more code than GritQL for the same rule. Biome cannot limit the memory they use, and a slow plugin makes Biome slower for everyone who uses it." — https://github.com/biomejs/website/blob/main/src/content/docs/en/guides/plugins.mdx
- Defaults — "a recommended set of them is enabled out of the box" / "Nursery rules are not covered by semantic versioning, so they can change or be removed in any release." — https://github.com/biomejs/website/blob/main/src/content/docs/en/guides/linter.mdx
- Domains — "Biome enables the recommended rules of a domain automatically when it finds the matching dependency in your `package.json`." — same
- Vendor claim — "Biome's ~25 times faster than Prettier" / "Biome's ~15x times faster than ESLint (without any plugins)" / "Biome single-threaded is ~4 times faster than ESLint." — https://github.com/biomejs/benchmark
- Release @biomejs/biome 2.6.10, 2026-12-03 (npm and GitHub)

## Oxlint
- Vendor claim — "Our benchmarks show Oxlint is 50 to 100 times faster than ESLint." — https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/linter.md
- Defaults — "By default, it prioritizes high-signal correctness checks. These checks surface code that is incorrect, unsafe, or useless, so teams can adopt Oxlint without excessive noise." — same
- Versioning — "Minor version (1.x.0): New rules, better diagnostics, new features. These are not considered breaking changes even if they cause new errors to appear in your codebase." — https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/linter/versioning.md
- Outside semver — "JavaScript custom plugins - The plugin API and behavior may change without notice." / "Type-aware linting - Type-aware rules and their behavior may change as this feature evolves." — same
- Formats — "Use a specific output format. Possible values: `checkstyle`, `default`, `agent`, `github`, `gitlab`, `json`, `junit`, `sarif`, `stylish`, `unix`" — https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/linter/generated-cli.md
- Agent format — "Outputs a brief format intended for consumption by AI agents and similar tooling." — https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/linter/output-formats.md
- Warnings — "Ensure warnings produce a non-zero exit code" (`--deny-warnings`) — generated-cli.md
- Fix tiers — "Fix as many issues as possible. Only unfixed issues are reported in the output." (`--fix`) / "Apply auto-fixable suggestions. May change program behavior." (`--fix-suggestions`) / "Apply dangerous fixes and suggestions" (`--fix-dangerously`) — same
- `--print-config` — "This option outputs the configuration to be used. When present, no linting is performed and only config-related options are valid." — same
- Unused directives — "Reporting unused ignore comments is disabled by default. When enabled, Oxlint reports comments such as `// oxlint-disable-line` when no diagnostics would have been reported on that line." — https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/linter/ignore-comments.md
- ESLint directives — "For compatibility with existing ESLint codebases, the same keywords are supported with `oxlint` replaced by `eslint`" — same
- Nested configs — "It automatically detects configuration files named `.oxlintrc.json`, `.oxlintrc.jsonc`, `oxlint.config.ts`, or `oxlint.config.mts` and applies them based on where files live in the directory tree." — https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/linter/nested-config.md
- JS plugins — "JS plugins are currently in alpha, and remain under active development." — https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/linter/js-plugins.md
- Type-aware — "This release tracks TypeScript v7.0.2 and brings tsgolint to 59 of typescript-eslint's 61 type-aware rules." — https://github.com/oxc-project/website/blob/main/src/blog/2026-07-22-type-aware-linting-stable.md
- Hidden bulk-suppression flags in source — `/// Generate suppressions for all current violations` `#[bpaf(switch, hide)]` `pub suppress_all: bool,` and `/// Remove entries for violations that no longer exist` `#[bpaf(switch, hide)]` `pub prune_suppressions: bool,` — https://github.com/oxc-project/oxc/blob/f5be8dad6ca4/apps/oxlint/src/command/lint.rs
- Vendor guidance for agents — "After making code changes, run `npx oxlint --fix`, then run `npx oxfmt`." / "Before finishing, run `npx oxlint --deny-warnings --format=agent`." — https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/coding-agents.md
- Release oxlint 1.97.0, 2026-12-07 (npm)

## Oxfmt
- Vendor claims — "Our benchmarks show Oxfmt to be approximately 30x faster than Prettier and 2x faster than Biome." / "about 99% of files match Prettier's output exactly, and every remaining difference is a recorded divergence." — https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/formatter.md
- Beta — "We are excited to announce that Oxfmt has reached beta." / "In benchmarks, Oxfmt is more than 30× faster than Prettier and 3× faster than Biome on an initial run without caching." — https://github.com/oxc-project/website/blob/main/src/blog/2026-02-24-oxfmt-beta.md
- Check flags — "Check if files are formatted, also show statistics" (`--check`) / "List files that would be changed" (`--list-different`) — https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/formatter/generated-cli.md
- Config — "Configure Oxfmt using a .oxfmtrc.json file." — https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/formatter/config.md
- Release oxfmt 0.82.0, 2026-12-07 (npm). The blog has alpha (2025-12-01) and beta (2026-02-24) posts and no stable post.

## ESLint
- Bulk suppressions — "To address this, ESLint provides a way to suppress existing violations for one or more rules. While the rule will be enforced for new code, the existing violations will not be reported." — https://eslint.org/docs/latest/use/suppressions
- Errors only — "Only rules configured as `"error"` are suppressed. If a rule is enabled as `"warn"`, ESLint will not suppress the violations." — same
- File — "When you suppress violations, ESLint creates a `eslint-suppressions.json` file in the root of the project." — same
- Shrinks — "If you run ESLint again you will notice that it exits with a non-zero exit code and an error is reported about unused suppressions. This is because the violations have been resolved but the suppressions are still in place." — same
- Exit 2 — "Ignore unused suppressions. By default, ESLint exits with exit code `2` and displays an error message if there are unused suppressions in the suppressions file." (`--pass-on-unpruned-suppressions`) — https://eslint.org/docs/latest/use/command-line-interface
- Exit codes — "`0`: Linting was successful and there are no linting errors." / "`1`: Linting was successful and there is at least one linting error, or there are more linting warnings than allowed by the `--max-warnings` option." / "`2`: Linting was unsuccessful due to a configuration problem or an internal error." — same
- `--no-inline-config` — "This option prevents inline comments like `/*eslint-disable*/` or `/*global foo*/` from having any effect." — same
- Upgrades — "When using this option, it is possible that new errors start being reported whenever ESLint or custom rules are upgraded." (`--report-unused-disable-directives`) — same
- `--concurrency` — "This option controls the number of worker threads used to lint files." / "The value `off` causes all files to be linted in the main thread. The value `auto` attempts to determine the best setting automatically." — same
- `--print-config` — "This option outputs the configuration to be used for the file passed. When present, no linting is performed and only config-related options are valid." — same
- Default severity — "`reportUnusedDisableDirectives` - A severity string indicating if and how unused disable and enable directives should be tracked and reported. For legacy compatibility, `true` is equivalent to `"warn"` and `false` is equivalent to `"off"`. (default: `"warn"`)." — https://eslint.org/docs/latest/use/configure/configuration-files
- Config files — "`eslint.config.js`", "`eslint.config.mjs`", "`eslint.config.cjs`", "`eslint.config.ts` (requires additional setup)" — same
- Descriptions — "Configuration comments can include descriptions to explain why disabling or re-enabling the rule is necessary. The description must come after the configuration and needs to be separated from the configuration by two or more consecutive `-` characters." — https://eslint.org/docs/latest/use/configure/rules
- Virtual plugins — "Plugin definitions can be created virtually directly in your config." — https://eslint.org/docs/latest/use/configure/plugins
- Built-in formatters — section headings `html`, `json-with-metadata`, `json`, `stylish` — https://eslint.org/docs/latest/use/formatters/
- v10 — "Old config format no longer supported" — https://eslint.org/docs/latest/use/migrate-to-10.0.0 (v10.0.0 released 2026-02-06, GitHub API)
- Vendor claim (via fetch) — post dated "22 Aug, 2025"; early testers saw "a speedup of around 1.30x" and "one even reported a 3.01x improvement." — https://eslint.org/blog/2025/08/multithread-linting/
- SARIF formatter metadata — `@microsoft/eslint-formatter-sarif` latest 3.1.0, published 2024-04-12, dependencies `{"utf8":"^3.0.0","eslint":"^8.9.0","lodash":"^4.17.14","jschardet":"latest"}` — https://registry.npmjs.org/@microsoft/eslint-formatter-sarif

## eslint-plugin-eslint-comments (@eslint-community)
- `no-unlimited-disable` — "disallow `eslint-disable` comments without rule names" / "`eslint-disable` directive-comments disable all rules by default. This may cause to overlook some ESLint warnings unintentionally." — https://github.com/eslint-community/eslint-plugin-eslint-comments/blob/main/docs/rules/no-unlimited-disable.md
- `require-description` — "require include descriptions in ESLint directive-comments" — https://github.com/eslint-community/eslint-plugin-eslint-comments/blob/main/docs/rules/require-description.md
- `no-restricted-disable` — "disallow `eslint-disable` comments about specific rules" — https://github.com/eslint-community/eslint-plugin-eslint-comments/blob/main/docs/rules/no-restricted-disable.md
- `no-use` — "disallow ESLint directive-comments" / "Abuse of directive-comments may cause to overlook bugs or upset of coding style." — https://github.com/eslint-community/eslint-plugin-eslint-comments/blob/main/docs/rules/no-use.md

## typescript-eslint
- Stability — "With the exception of `all`, `strict`, and `strict-type-checked`, all configurations are considered "stable"." / "Rule additions and removals are treated as breaking changes and will only be done in major version bumps." — https://typescript-eslint.io/users/configs
- Start — "If your project does not enable typed linting, we suggest enabling the `recommended` and `stylistic` configurations to start" — same
- Cost — "By using typed linting in your config, you incur the performance penalty of asking TypeScript to do a build of your project before ESLint can do its linting." — https://typescript-eslint.io/getting-started/typed-linting
- `ban-ts-comment` — "By default, `@ts-check` is allowed, as it enables rather than suppresses errors, and `@ts-expect-error` is allowed when it includes a description. `@ts-ignore` and `@ts-nocheck` are reported." — https://typescript-eslint.io/rules/ban-ts-comment

## Prettier
- Check — "When you want to check if your files are formatted, you can run Prettier with the `--check` flag (or `-c`)." / "The command will return exit code `1` in the second case, which is helpful inside the CI pipelines." — https://prettier.io/docs/cli
- Exit codes — "`0` Everything formatted properly", "`1` Something wasn’t formatted properly", "`2` Something’s wrong with Prettier" (table rows) — same
- Pin — "Install an exact version of Prettier locally in your project. This makes sure that everyone in the project gets the exact same version of Prettier. Even a patch release of Prettier can result in slightly different formatting, so you wouldn’t want different team members using different versions and formatting each other’s changes back and forth." — https://prettier.io/docs/install
- npx — "If you forget to install Prettier first, `npx` will temporarily download the latest version. That’s not a good idea when using Prettier, because we change how code is formatted in each release!" — same

## TypeScript (tsc)
- 7.0 (via fetch; vendor claims) — dated "July 8th, 2026"; "a 10x faster native port of TypeScript!"; full builds "vscode 125.7s vs. 10.6s (11.9x)"; "While TypeScript 7.0 is here, it does not ship with an API."; TS 6.0 can run alongside 7.0 for tools that need programmatic access, "such as typescript-eslint"; side by side through `@typescript/typescript6`, which provides `tsc6` — https://devblogs.microsoft.com/typescript/announcing-typescript-7-0/
- Repository state — `microsoft/typescript-go` is archived (GitHub API `archived: true`, last push 2026-08-31); `microsoft/TypeScript` main now holds `go.work` and `.golangci.yml`
- `@ts-expect-error` — "When a line is preceded by a `// @ts-expect-error` comment, TypeScript will suppress that error from being reported; but if there's no error, TypeScript will report that `// @ts-expect-error` wasn't necessary." / "Unused '@ts-expect-error' directive." — https://www.typescriptlang.org/docs/handbook/release-notes/typescript-3-9.html
- Exit status (TS 6.0.3) — "Success = 0," / "// Diagnostics were produced and because of them no code was generated." "DiagnosticsPresent_OutputsSkipped = 1," / "// Diagnostics were produced and outputs were generated in spite of them." "DiagnosticsPresent_OutputsGenerated = 2," — https://github.com/microsoft/TypeScript/blob/v6.0.3/src/compiler/types.ts

## dependency-cruiser
- Exit code — "print the violating dependencies if there is any. Moreover it will exit with exit code _number of violations with severity `error` found_ in the same fashion linters and test tools do." — https://github.com/sverweij/dependency-cruiser/blob/main/doc/cli.md
- Baseline file — "By default known violations go into `.dependency-cruiser-known-violations.json` in the root of your project" — same
- Shrink-only — ""shrink-only": makes --baseline only _remove_ existing violations, and not add any new ones." — same
- Severity ignored — "In the violation comparison the _severity_ is disregarded, so raising or lowering the severity of a violation won't all of a sudden remove violations from the baseline." — same
- Announced — "⚠ 20 known violations ignored. Run with --no-ignore-known to see them." — same
- Output types (headings) — err, err-long, dot, ddot, archi/cdot, flat/fdot, dot-webpage, mermaid, d2, err-html, markdown, html, csv, teamcity, azure-devops, text, json, anon, baseline, metrics, null — same
- Rules — "The most important sections in the config are `forbidden`, `allowed`, `required`" — https://github.com/sverweij/dependency-cruiser/blob/main/doc/rules-reference.md

## eslint-plugin-boundaries, Nx, Sheriff
- eslint-plugin-boundaries — "Lint your architecture, not just your syntax." — https://github.com/javierbrea/eslint-plugin-boundaries
- Nx — "Lint rule integration: For JavaScript/TypeScript projects, enforce boundaries on code imports with a lint rule for ESLint or Oxlint. This checks TypeScript imports and `package.json` dependencies during linting." / "Language-Agnostic Conformance: For any project type (e.g. Java, Python, PHP, JavaScript, etc.), use the Conformance plugin's Enforce Project Boundaries rule." — https://nx.dev/docs/features/enforce-module-boundaries
- Nx conformance — "The plugin is open source and MIT licensed, and doesn't need an Nx key or license." — https://nx.dev/docs/features/conformance
- Sheriff — "Sheriff is a tool designed to enforce module boundaries and dependency rules in TypeScript projects, ensuring a clean and maintainable codebase." / "Sheriff can be integrated with ESLint for enhanced developer experience or used standalone through its CLI." — https://github.com/sheriff-arch/sheriff

## Ruff
- Vendor claim — "⚡️ 10-100x faster than existing linters (like Flake8) and formatters (like Black)"; chart "Linting the CPython codebase from scratch." with labels Ruff 0.29s, Autoflake 6.18s, Flake8 12.26s, Pyflakes 15.79s, Pycodestyle 46.92s, Pylint "> 60s" (read from the chart's SVG text) — https://github.com/astral-sh/ruff
- `ALL` — "Use `ALL` with discretion. Enabling `ALL` will implicitly enable new rules whenever you upgrade." — https://docs.astral.sh/ruff/linter/
- Categories (preview) — "The first five categories compose the default rule set" — same
- RUF100 — "Ruff implements a special rule, `unused-suppression-comment`, under the `RUF100` code, to enforce that your suppressions are "valid", in that the violations they _say_ they ignore are actually being triggered and suppressed." — same
- Adding suppressions — "Ruff can _automatically add_ suppression comments to all lines that contain violations, which is useful when migrating a new codebase to Ruff." — same
- Exit codes — "`0` if no violations were found, or if all present violations were fixed automatically." / "`1` if violations were found." / "`2` if Ruff terminates abnormally due to invalid configuration, invalid CLI options, or an internal error." — same
- Fix safety — "Ruff only applies safe fixes by default." — same
- Formats — "[possible values: concise, full, json, json-lines, junit, grouped, github, gitlab, pylint, rdjson, azure, sarif]" — https://docs.astral.sh/ruff/configuration/
- `--show-settings` — "See the settings Ruff will use to lint a given Python file" — same
- PGH004 (via fetch) — "Check for `noqa` annotations that suppress all diagnostics, as opposed to targeting specific diagnostics." / "Suppressing all diagnostics can hide issues in the code." — https://docs.astral.sh/ruff/rules/blanket-noqa/
- `required-version` (via fetch) — "Enforce a requirement on the version of Ruff, to enforce at runtime." / "If the version of Ruff does not meet the requirement, Ruff will exit with an error." — https://docs.astral.sh/ruff/settings/
- Formatter check — "`ruff format --check /path/to/file.py` will avoid writing any formatted files back, and instead exit with a non-zero status code upon detecting any unformatted files." — https://docs.astral.sh/ruff/formatter/
- Vendor claim — "When run over extensive Black-formatted projects like Django and Zulip, > 99.9% of lines are formatted identically." — same
- No baseline — issue #1149 "Support baselines, i.e., ignore existing errors for incremental adoption", opened 2022-12-08, open — https://github.com/astral-sh/ruff/issues/1149

## Black
- Check — "Don't write the files back, just return the status. _Black_ will exit with:" / "code 0 if nothing would change;" / "code 1 if some files would be reformatted; or" / "code 123 if there was an internal error" — https://black.readthedocs.io/en/stable/usage_and_configuration/the_basics.html
- Required version — "Require a specific version of _Black_ to be running. This is useful for ensuring that all contributors to your project are using the same version, because different versions of _Black_ may format code a little differently." — same
- Stability — "If code has been formatted with _Black_, it will remain unchanged when formatted with the same options using any other release in the same calendar year." / "The first release in a new calendar year _may_ contain formatting changes" — https://black.readthedocs.io/en/stable/the_black_code_style/index.html

## Pyright
- Exit codes — "0 No errors reported", "1 One or more errors reported", "2 Fatal error occurred with no errors or warnings reported", "3 Config file could not be read or parsed", "4 Illegal command-line parameters specified" (table rows) — https://github.com/microsoft/pyright/blob/main/docs/command-line.md
- Flags — "--outputjson | Output results in JSON format" / "--warnings | Use exit code of 1 if warnings are reported" — same
- Unnecessary ignores — "reportUnnecessaryTypeIgnoreComment [boolean or string, optional]: Generate or suppress diagnostics for a `# type: ignore` or `# pyright: ignore` comment that would have no effect if removed. The default value for this setting is `"none"`." (the defaults table shows "none" in every mode) — https://github.com/microsoft/pyright/blob/main/docs/configuration.md
- Scoped ignores — "The `# pyright: ignore` comment accepts an optional list of comma-delimited diagnostic rule names surrounded by square brackets." — https://github.com/microsoft/pyright/blob/main/docs/comments.md
- PyPI wrapper — "A community-maintained Python package by the name of “pyright” is available on pypi and conda-forge. This package will automatically install node (which Pyright requires) and keep Pyright up to date." — https://github.com/microsoft/pyright/blob/main/docs/installation.md
- Licence and release — LICENSE.txt begins "MIT License" (GitHub reports NOASSERTION); npm latest 1.1.414, 2026-09-09

## basedpyright
- Baseline — "it works by generating a baseline file keeping track of the existing errors in your project so that only errors in newly written or modified code get reported." / "this will generate a baseline file at `./.basedpyright/baseline.json` in your project." — https://docs.basedpyright.com/latest/benefits-over-pyright/baseline/
- Auto shrink — "by default, this file gets automatically updated as errors are removed over time in both the CLI and the language server." — same
- Matching — "the position of the error in the file (column only, which prevents errors from resurfacing when you add or remove lines in a file)" — same
- CI default — "if running in CI, behaves the same as `--baselinemode=lock`" — https://docs.basedpyright.com/latest/configuration/command-line/
- Lock — "never writes to the baseline file, even if no new diagnostics have surfaced, and instead exits with a non-zero exit code if the baseline file needs to be updated. useful in CI environments when you want to ensure that the baseline file is up-to-date." — same
- `--writebaseline` given — "always updates the baseline file, even if new errors are added." — same
- Discard — "reads the baseline file but never updates it, even if it needs to be updated. exits with code 0 unless new diagnostics have surfaced." — same
- GitLab — "the `--gitlabcodequality` argument will output a gitlab code quality report" — same
- Rule ids — "reportIgnoreCommentWithoutRule [boolean or string, optional]: Enforce that all `# type:ignore`/`# pyright:ignore` comments specify a rule in brackets (eg. `# pyright:ignore[reportAny]`)." — https://docs.basedpyright.com/latest/configuration/config-files/
- Recommended mode — "`"recommended"` enables all diagnostic rules as either `"warning"` or `"error"`, but sets `failOnWarnings` to `true` so that all diagnostics will still cause a non-zero exit code when run in the CLI." — same
- `# type: ignore` — "In basedpyright, `enableTypeIgnoreComments` is disabled by default to avoid these issues." — https://docs.basedpyright.com/latest/configuration/comments/
- PyPI — "unlike pyright, the basedpyright CLI and language server are available as a pypi package." — https://docs.basedpyright.com/latest/installation/command-line-and-language-server/

## mypy
- Unused ignores — "This flag will make mypy report an error whenever your code uses a ``# type: ignore`` comment on a line that is not actually generating an error message." — https://mypy.readthedocs.io/en/stable/command_line.html
- Codes required — "Warn when a ``# type: ignore`` comment does not specify any error codes. This clarifies the intent of the ignore and ensures that only the expected errors are silenced." (`ignore-without-code`) — https://mypy.readthedocs.io/en/stable/error_code_list2.html
- Strict drifts — "Note: the exact list of flags enabled by running :option:`--strict` may change over time." — command_line
- Output — "-O FORMAT, --output FORMAT {json}" / "Causes mypy to generate a JUnit XML test result document with type checking results." (`--junit-xml`) — same
- Config search — "``mypy.ini``", "``.mypy.ini``", "``pyproject.toml`` (containing a ``[tool.mypy]`` section)", "``setup.cfg`` (containing a ``[mypy]`` section)"; the user-level list includes "``~/.mypy.ini``" — https://mypy.readthedocs.io/en/stable/config_file.html
- Exit codes in source — `code = 0`, then `code = 2 if blockers else 1` — https://github.com/python/mypy/blob/master/mypy/main.py
- Parallel (2.4) — "Parallel type checking is no longer experimental, and it will be enabled by default in a future mypy release." / "The auto mode is capped at 8" — https://github.com/python/mypy/blob/master/CHANGELOG.md
- Release 2.4.1, 2026-10-28 (PyPI). basedmypy (baseline fork): last push 2025-09-10, last release v2.10.0 2025-03-09 — https://github.com/KotlinIsland/basedmypy

## ty
- 1.0 — "Released on 2026-12-01." / "This is the first stable release of ty, our Python type checker and language server. We're now ready to recommend ty for production use to all users." — https://github.com/astral-sh/ty/releases/tag/1.0.0
- Vendor claims — "ty is the fastest type checker on 16 of 18 CLI benchmark projects: 1.46× faster than Pyrefly and 3.56× faster than Zuban." / "ty now passes 95% of test files in Python's typing conformance suite, up from 29% at Beta, compared with 57% for mypy." — same ; "10x - 100x faster than mypy and Pyright" — https://github.com/astral-sh/ty
- Versioning — "Minor releases include typeshed updates and changes to type-checking behavior, configuration, rules, and the CLI. These releases may report new type errors." — https://docs.astral.sh/ty/reference/versioning/
- Exit codes — "`0` no violations with severity `warning` or higher were found" / "`1` violations with severity `warning` or higher were found" / "`2` invalid CLI options, invalid configuration, or IO errors" / "`101` internal error" (table rows) — https://docs.astral.sh/ty/reference/exit-codes/
- Formats — `full`, `concise`, `gitlab`, `github`, `junit`, and "sarif: Print diagnostics as a SARIF report" — https://docs.astral.sh/ty/reference/cli/
- Rule ids — "Enumerating rule names (e.g., `[rule1, rule2]`) is optional. However, we strongly recommend including specific rules to avoid accidental suppression of other errors." — https://docs.astral.sh/ty/suppression/
- Baselines (preview) — "A baseline is a JSON file that records existing rule violations. On subsequent runs, `ty check` skips matching violations so you can focus on those introduced by new or modified code." / "Baselines require ty 0.0.93 or later. The file format may change during preview." / "Then run `ty check --update-baseline` to add them to the baseline and remove entries for violations you've fixed." — same
- `unused-ignore-comment` — "Default level: warn" — https://docs.astral.sh/ty/reference/rules/
- `blanket-ignore-comment` — "Default level: ignore"; "Checks for `ty: ignore` comments that don't specify which rules to ignore." / "A blanket `ty: ignore` comment suppresses every type-checking diagnostic on the applicable line or file." — same

## import-linter
- Ignore list — "`ignore_imports`: Optional list of imports, each in the form `mypackage.foo.importer -> mypackage.bar.imported`. These imports will be ignored: if the import would cause a contract to be broken, adding it to the list will cause the contract to be kept instead." — https://github.com/import-linter/import-linter/blob/main/docs/contract_types/index.md
- Stale entries — "`unmatched_ignore_imports_alerting`: The alerting level for handling expressions supplied in `ignore_imports` that do not match any imports in the graph." / "`error`: Error if there are any unmatched expressions (default)." — same
- Config files — "`setup.cfg` (INI format)", "`.importlinter` (INI format)", "`pyproject.toml` (TOML format)" — https://github.com/import-linter/import-linter/blob/main/docs/get_started/configure.md
- Cache — "The directory to use for caching. Defaults to `.import_linter_cache`." — https://github.com/import-linter/import-linter/blob/main/docs/get_started/run.md
- Exit — `EXIT_STATUS_SUCCESS = 0`, `EXIT_STATUS_ERROR = 1` — https://github.com/import-linter/import-linter/blob/4a2827d8453d/src/importlinter/cli.py

## Tach
- "Tach is a Python tool to enforce dependencies and interfaces, written in Rust." — https://github.com/tach-org/tach
- "--exact               When checking dependencies, raise errors if any dependencies are unused." / "We recommend you run `tach check` like a linter or test runner, e.g. in pre-commit hooks, on-save hooks, and in CI pipelines." — https://github.com/tach-org/tach/blob/main/docs/usage/commands.md
- "`unused_ignore_directives` (default: `warn`): catch `tach-ignore` comments which are unused (e.g. do not suppress any errors or warnings)" / "`require_ignore_directive_reasons` (default: `off`): require every `tach-ignore` comment to have a reason" — https://github.com/tach-org/tach/blob/main/docs/usage/configuration.md
- "To ignore a particular import which should be allowed unconditionally, use the `tach-ignore` comment directive." — https://github.com/tach-org/tach/blob/main/docs/usage/tach-ignore.md
- Status — `gauge-sh/tach` redirects to `tach-org/tach`; v0.35.3, 2026-10-06; PyPI classifier "Development Status :: 4 - Beta"

## rustfmt
- "When running with `--check`, Rustfmt will exit with `0` if Rustfmt would not make any formatting changes to the input, and `1` if Rustfmt would make changes." — https://github.com/rust-lang/rustfmt
- "You can create a TOML file called `rustfmt.toml` or `.rustfmt.toml`, place it in the project or any other parent directory and it will apply the options in that file." / "Stable options can always be used, while unstable ones are only available on a nightly toolchain, and opt-in." — same
- CI example — "cargo fmt --all -- --check" — same
- Toolchain file example — `channel = "nightly-2020-07-10"` / `components = [ "rustfmt", "rustc-dev" ]` — https://rust-lang.github.io/rustup/overrides.html
- Licence — `license = "Apache-2.0 OR MIT"` — https://github.com/rust-lang/rustfmt/blob/main/Cargo.toml

## Clippy and lint attributes
- Fail on warnings — "For CI all warnings can be elevated to errors which will in turn fail the build and cause Clippy to exit with a code other than `0`." / "Since Cargo 1.97, the recommended way to do this is by using the `build.warnings` config option." / "Note, however, that this will invalidate build caches and is therefore not recommended." (about `-Dwarnings`) — https://doc.rust-lang.org/clippy/usage.html
- Fix — "Note that `--fix` implies `--all-targets`, so it can fix as much code as it can." — same
- Restriction — "It is not recommended to enable the whole group, but rather cherry-pick lints that are useful for your code base and your use case." / "Clippy will produce a warning if it finds a `#![warn(clippy::restriction)]` attribute in your code!" — https://doc.rust-lang.org/clippy/lints.html
- Nursery — "The `clippy::nursery` group contains lints which are buggy or need more work. It is not recommended to enable the whole group" — same
- Config — "Note: The configuration file is unstable and may be deprecated in the future." / "To deny `clippy::enum_glob_use`, put the following in the `Cargo.toml`:" (`[lints.clippy]`) — https://doc.rust-lang.org/clippy/configuration.html
- `allow_attributes` — "`#[allow]` will not trigger if a warning isn't found. `#[expect]` triggers if there are no warnings." (group: restriction) — https://github.com/rust-lang/rust-clippy/blob/d46b2108b3fb/clippy_lints/src/attrs/mod.rs
- `allow_attributes_without_reason` — "Checks for attributes that allow lints without a reason." / "Justifying each `allow` helps readers understand the reasoning, and may allow removing `allow` attributes if their purpose is obsolete." / "ensures that all `allow` and `expect` attributes have a reason" (group: restriction) — same
- `#[expect]` — "The `#[expect(C)]` attribute creates a lint expectation for lint `C`. The expectation will be fulfilled, if a `#[warn(C)]` attribute at the same location would result in a lint emission. If the expectation is unfulfilled, because lint `C` would not be emitted, the `unfulfilled_lint_expectations` lint will be emitted at the attribute." — https://doc.rust-lang.org/reference/attributes/diagnostics.html
- Reasons — "All lint attributes support an additional `reason` parameter, to give context why a certain attribute was added." — same

## clippy-sarif, cargo-deny, Dylint
- clippy-sarif — "This crate provides a command line tool to convert `cargo clippy` diagnostic output into SARIF." / "cargo clippy --message-format=json | clippy-sarif" — https://github.com/psastras/sarif-rs/tree/main/clippy-sarif (crates.io 0.8.0, 2025-05-09)
- cargo-deny — "cargo-deny is a cargo plugin that lets you lint your project's dependency graph to ensure all your dependencies conform to your expectations and requirements." / "cargo install --locked cargo-deny && cargo deny init && cargo deny check" — https://embarkstudios.github.io/cargo-deny/
- Wrappers — "This field allows specific crates to have a direct dependency on the banned crate but denies all transitive dependencies on it." — https://embarkstudios.github.io/cargo-deny/checks/bans/cfg.html
- Reason — "This field provides the reason the crate is banned as a string (eg. a simple message or even a url) that is surfaced in diagnostic output" — same
- Format — "`human` (default) - Output for the pesky humans" / "`json` - Each log message/diagnostic is outputted as a single line JSON object" / "`sarif` - SARIF output" — https://embarkstudios.github.io/cargo-deny/cli/common.html
- Release 0.22.3, 2026-12-03, `.sha256` per archive (GitHub API)
- Dylint — "Dylint is a Rust linting tool, similar to Clippy. But whereas Clippy runs a predetermined, static set of lints, Dylint runs lints from user-specified, dynamic libraries." / "A workspace can name the libraries it should be linted with in its `Cargo.toml` or `dylint.toml` file. Specifically, either file can contain a TOML array under `workspace.metadata.dylint.libraries`." — https://github.com/trailofbits/dylint

## swift-format
- "Swift 6 (included with Xcode 16) and above include swift-format in the toolchain. You can run `swift-format` from anywhere on the system using `swift format` (notice the space instead of dash)." — https://github.com/swiftlang/swift-format
- "`-s/--strict`: If this option is specified, lint warnings will cause the tool to exit with a non-zero exit code (failure). By default, lint warnings do not prevent a successful exit; only fatal errors (for example, trying to lint a file that does not exist) cause the tool to exit unsuccessfully." — same
- Ignore — "// swift-format-ignore-file" and "a declaration or statement with a comment that contains "swift-format-ignore"" — https://github.com/swiftlang/swift-format/blob/main/Documentation/IgnoringSource.md
- Release 604.0.0, 2026-09-16 (GitHub API)

## SwiftFormat
- Lint mode — "This runs the same rules as format mode, and all the same configuration options apply, however, no files will be modified." / "`--lint` returns warnings for every line that required changes, and will return a nonzero error code" — https://github.com/nicklockwood/SwiftFormat
- Lenient — "If you would prefer `--lint` not to fail your build, you can use the `--lenient` option to force SwiftFormat to return success in `--lint` mode even when formatting issues were detected." — same
- Exit codes — "0 - Success." / "1 - Lint failure. This code will be returned when running in `--lint` mode, or when autocorrecting in `--strict` mode, if the input requires formatting." / "70 - Program error." — same
- Disable — "// swiftformat:disable all" / "// swiftformat:disable:next <rule1> [<rule2> [rule<3> ...]]" — same
- Reporters in source — `static let name: String = "json"`, `static let name: String = "sarif"`, `static let name = "xml"`, `static let name = "codeclimate"`, `static let name: String = "github-actions-log"` — https://github.com/nicklockwood/SwiftFormat/tree/907437ed88aa/Sources

## SwiftLint
- Pin — `.package(url: "https://github.com/SimplyDanny/SwiftLintPlugins", exact: "<version>")` — https://github.com/realm/SwiftLint
- Baseline — "# The path to a baseline file, which will be used to filter out detected violations." / "# The path to save detected violations to as a new baseline." — same
- Reporters — "The default reporter (SwiftLint's output format) can be configured as `checkstyle`, `codeclimate`, `csv`, `emoji`, `github-actions-logging`, `gitlab`, `html`, `json`, `junit`, `markdown`, `relative-path`, `sarif`, `sonarqube`, `summary`, or `xcode` (default)." — same
- Disable all — "Including the `all` keyword will disable all rules until the linter sees a matching enable comment" — same
- Custom rules — "Using these requires building SwiftLint with Bazel" (Swift custom rules) / "You can define custom regex-based rules in your configuration file" — same
- Fix — "Please make sure to have backups of these files before running `swiftlint --fix`, otherwise important data may be lost." — same
- Superfluous — "SwiftLint 'disable' commands are superfluous when the disabled rule would not have triggered a violation in the disabled region. Use " - " if you wish to document a command." (configured as `SeverityConfiguration<Self>(.warning)`) — https://github.com/realm/SwiftLint/blob/24491f8d3795/Source/SwiftLintFramework/Rules/SuperfluousDisableCommandRule.swift
- Blanket — "`swiftlint:disable` commands should use `next`, `this` or `previous` to disable rules for a single line, or `swiftlint:enable` to re-enable the rules immediately after the violations to be ignored, instead of disabling the rule for the rest of the file." — https://github.com/realm/SwiftLint/blob/24491f8d3795/Source/SwiftLintBuiltInRules/Rules/Lint/BlanketDisableCommandRule.swift
- Strict and lenient — "Upgrades warnings to serious violations (errors)." / "Downgrades serious violations to warnings, warning threshold is disabled." — https://github.com/realm/SwiftLint/blob/24491f8d3795/Source/swiftlint/Common/LintOrAnalyzeArguments.swift
- Exit — `if numberOfSeriousViolations > 0 { exit(2) }` — https://github.com/realm/SwiftLint/blob/24491f8d3795/Source/SwiftLintFramework/LintOrAnalyzeCommand.swift
- Release 0.65.1, 2026-08-21 (GitHub API)

## Harmonize
- "Harmonize is a modern linter for Swift that allows you to assert, validate, and harmonize your code’s structure and architecture by writing lint rules as unit tests—using Quick, XCTest, or Swift Testing." — https://github.com/perrystreetsoftware/Harmonize
- "Harmonize gives your codebase deterministic guardrails by turning your team’s architectural and structural rules into unit tests. When AI-generated code violates those rules, the tests fail, giving your AI agent clear feedback to fix its own mistakes." — same

## ktlint
- Maintainer change — "IMPORTANT: This project is no longer maintained by Pinterest. As a result the Maven coordinates of the project have changed from `com.pinterest.ktlint` to `io.github.ktlint.core`." — https://github.com/ktlint/ktlint/releases/tag/2.0.0
- Maven — `io.github.ktlint.core:ktlint-cli` latest 2.0.0 (lastUpdated 20261207); `com.pinterest.ktlint:ktlint-cli` latest 1.8.0 (lastUpdated 20251215) — https://repo1.maven.org/maven2/io/github/ktlint/core/ktlint-cli/maven-metadata.xml
- Reporters — "Other built-in reporters are: `json`, `sarif`, `checkstyle`, and `html`" — https://github.com/ktlint/ktlint/blob/master/documentation/snapshot/docs/install/cli.md
- Baseline — "If resolving all existing errors in a project is unwanted, it is possible to create a baseline and in following invocations compare violations against this baseline. Violations that are registered in the baseline, will be ignored silently. Remove the baseline file in case you want to reset it." / "ktlint --baseline=ktlint-baseline.xml # Baseline is created when not existing" — same
- Signature — "`ktlint.asc` contains PGP signature which you can verify with:" — same
- Suppression — "As of Ktlint 0.50, an error can only be suppressed using @Suppress or @SuppressWarnings annotations" / "@file:Suppress("ktlint")" — https://github.com/ktlint/ktlint/blob/master/documentation/snapshot/docs/faq.md
- Config — "ktlint_standard = disabled # Disable all rules from the `standard` rule set provided by KtLint" — same

## ktfmt
- "`ktfmt` is a program that pretty-prints (formats) Kotlin code, based on google-java-format." — https://github.com/Kotlin/ktfmt
- "There is no configurability as to the formatter's algorithm for formatting (apart from the different styles" — same
- CLI help fragments — "-n, --dry-run                     Don't write to files, only report files which" … / "--set-exit-if-changed             Sets exit code to 1 if any input file was not" … — https://github.com/Kotlin/ktfmt/blob/main/core/src/main/kotlin/org/jetbrains/kotlinx/ktfmt/cli/ParsedArgs.kt
- Coordinates — `org.jetbrains.kotlinx:ktfmt` latest 0.65.1 (lastUpdated 20261125); `com.facebook:ktfmt` latest 0.64 — Maven Central metadata; release v0.65.1 (2026-11-25) has `.sha256` assets — https://github.com/Kotlin/ktfmt/releases/tag/v0.65.1

## detekt
- Baseline — "With the cli option `--baseline` or the detekt-gradle-plugin closure-property `baseline` you can specify a file which is used to generate a `baseline.xml`." / "The intention of `CurrentIssues` is that only new findings are printed on further analysis." — https://github.com/detekt/detekt/blob/main/website/docs/introduction/baseline.mdx
- Gradle — "`detektBaseline` - Similar to `detekt`, but creates a finding baseline. Further detekt runs will only feature new findings not in this list." — https://github.com/detekt/detekt/blob/main/website/docs/gettingstarted/gradle.mdx
- Suppress — "detekt supports the Java (`@SuppressWarnings`) and Kotlin (`@Suppress`) style suppression." / "`all`, `detekt:all`, `detekt.all` | Suppresses all detekt findings." — https://github.com/detekt/detekt/blob/main/website/docs/introduction/suppressing-rules.mdx
- Exit codes — "0 | detekt ran normally and no issues were found." / "1 | An unexpected error occurred." / "2 | At least one issue was found." / "3 | Invalid detekt configuration file detected." — https://github.com/detekt/detekt/blob/main/website/docs/gettingstarted/cli.mdx
- 2.0 — "The main plugin ID changed from `io.gitlab.arturbosch.detekt` to `dev.detekt`" — https://github.com/detekt/detekt/blob/main/website/src/components/MigrationGuide.mdx
- Releases — v2.0.0-alpha.7 (2026-11-29, prerelease); latest non-prerelease v1.23.8 (2025-02-21) — https://github.com/detekt/detekt/releases

## Android Lint
- Baseline (via fetch) — "You can take a snapshot of your project's current set of warnings, then use the snapshot as a baseline for future inspection runs so that only new issues are reported." / "When you first add this line, the `lint-baseline.xml` file is created to establish your baseline. From then on, the tools only read the file to determine the baseline. If you want to create a new baseline, manually delete the file and run lint again to re-create it." — https://developer.android.com/studio/write/lint
- Fixed issues — "This informational warning also keeps track of issues that are no longer reported. This information lets you know if you have actually fixed issues, so you can optionally re-create the baseline to prevent an error from coming back undetected." — same
- Suppress all — "To suppress checking for all lint issues in the file, use the `all` keyword:" (`@SuppressLint("all")`; XML `tools:ignore="all"`) — same
- DSL (via fetch) — `abortOnError`: "Whether lint should set the exit code of the process if errors are found"; `sarifReport`: "Whether we should write a SARIF (OASIS Static Analysis Results Interchange Format) report. Default is false."; `warningsAsErrors`: "Whether lint should treat all warnings as errors"; `baseline`: "The baseline file is an XML report previously created by lint, and any warnings and errors listed in that report will be ignored from analysis." — https://developer.android.com/reference/tools/gradle-api/9.0/com/android/build/api/dsl/Lint
- Version and licence — lint-api 32.5.3 POM: "The Apache Software License, Version 2.0"; AGP latest stable 9.5.3 — https://dl.google.com/android/maven2/com/android/tools/lint/lint-api/maven-metadata.xml

## Konsist and ArchUnit
- Konsist — "Konsist is a linter that guards the consistency of Kotlin projects by enforcing a cohesive and unified architecture. Konsist guards are written in the form of unit tests (JUnit / Kotest)." / `testImplementation("com.lemonappdev:konsist:1.0.0-beta.1")` — https://github.com/LemonAppDev/konsist (releases v0.18.1 2026-10-10, v1.0.0-beta.1 2026-11-04)
- ArchUnit — "ArchUnit is a free, simple and extensible library for checking the architecture of your Java code." / "It does so by analyzing given Java bytecode, importing all classes into a Java code structure." — https://github.com/TNG/ArchUnit/blob/main/docs/userguide/001_Intro.adoc
- Freezing — "`FreezingArchRule` can help in these scenarios by recording all existing violations to a `ViolationStore`. Consecutive runs will then only report new violations and ignore known violations. If violations are fixed, `FreezingArchRule` will automatically reduce the known stored violations to prevent any regression." — https://github.com/TNG/ArchUnit/blob/main/docs/userguide/008_The_Library_API.adoc
- Lines — "By default `FreezingArchRule` will ignore line numbers, i.e. if a violation is just shifted to a different line, it will still count as previously recorded and will not be reported." — same
- CI settings — "# must be set to true to allow the creation of a new violation store" / "# default is false" / "# can be set to false to forbid updates of the violations stored for frozen rules" / "# default is true" / "freeze.store.default.allowStoreUpdate=false" — same
- "For example, a CI build should probably never create a new the violation store, but operate on an existing one." — same
- Refreeze — "The respective property to allow refreezing all current violations is `freeze.refreeze=true`, where the default is `false`." — same

## Semgrep Community Edition
- Licence change (via fetch) — dated "December 13th, 2024"; "Semgrep OSS is now named Semgrep Community Edition, reflecting its role as a free, community-focused tool." / "Community Edition rules are Semgrep-maintained rules that are now governed by the Semgrep Rules License v.1.0," which "limits their use to internal, non-competing, and non-SaaS contexts." / "Despite claims to the contrary, Semgrep's engine remains LGPL 2.1!" / "We're moving the few remaining experimental features in the Semgrep Community Edition engine" to the logged-in commercial engine — https://semgrep.dev/blog/2024/important-updates-to-semgrep-oss
- Rules licence (via fetch) — the "Semgrep Rules License v1.0", "which is not an open source license"; "Vendors may not use them in competing products or SaaS offerings." — https://docs.semgrep.dev/faq/comparisons/opengrep
- CE scope (via fetch) — "Semgrep CE doesn't track data beyond a single function or file" — same
- CLI (via fetch) — "--sarif: Output results in SARIF format."; "--error: Exit 1 if there are findings. Useful for CI and scripts."; "--baseline-commit … Only show results that are not found in this commit hash."; "--metrics … If 'auto', metrics are sent whenever the --config value pulls from the Semgrep server or if the user is logged in."; exit "0: Semgrep ran successfully and found no errors (or did find errors, but the --error flag is not being used)." — https://docs.semgrep.dev/cli-reference
- Release v1.188.0, 2026-12-02; PyPI licence expression "LGPL-2.1-or-later"

## Opengrep
- "Opengrep is backed by a consortium of AppSec organisations, including: Aikido, Amplify, Endor Labs, Kodem, and Orca Security." — https://github.com/opengrep/opengrep
- "Cross-function and cross-file taint tracking" / "Self-contained, Cosign-signed binaries for Linux, macOS, and Windows" / "Output formats: SARIF, JSON, and more" / "Compatible with Semgrep rules" — same
- Fork point (via fetch) — "forked from Semgrep Community Edition (CE) at v1.100.0 and licensed under LGPL 2.1"; Opengrep "publishes no ruleset of its own" — https://docs.semgrep.dev/faq/comparisons/opengrep
- Release v2.1.0, 2026-11-25, a `.sig` per binary (GitHub API)

## ast-grep
- Unused — "Reports `ast-grep-ignore` suppression comments that do not actually suppress any diagnostic." / "ast-grep scan --error=unused-suppression" — https://ast-grep.github.io/reference/cli/scan.html
- Blanket — "Reports `ast-grep-ignore` comments that do not specify a rule ID, which would suppress all diagnostics on a line." (`no-suppress-all`) — same
- Off by default — "These rules are not enabled by default and must be activated via CLI flags." — same
- Formats — "Supported formats: GitHub Action, SARIF (Static Analysis Results Interchange Format)." / "[possible values: github, sarif]" — same
- Exit — "1: if at least one rule matches (if severity setted to error)" / "0: if no rules match" — same
- Syntax — "The magic word `ast-grep-ignore` alone will suppress _all_ kinds of diagnostics." / "`ast-grep-ignore: <rule-id>` can turn off specific rules." — https://ast-grep.github.io/guide/project/severity.html
- Rule tests — "ast-grep provides a builtin tool to help you test your rule. You can provide a list of `valid` cases and `invalid` cases to test against your rule." — https://ast-grep.github.io/guide/test-rule.html

## reviewdog
- Filter — "`added` (default)" / "Filter results by added/modified lines." — https://github.com/reviewdog/reviewdog
- Exit — "By default (`-fail-level=none`) reviewdog will return `0` as exit code even if it finds errors." — same
- Compromise — "`reviewdog/action-setup@v1` was compromised March 11, 2025, between 18:42 and 20:31 UTC, with malicious code added that dumps exposed secrets to Github Actions Workflow Logs." / "Other reviewdog actions that use `reviewdog/action-setup@v1` would also be compromised, regardless of version or pinning method" — https://github.com/advisories/GHSA-qmg3-hpqr-gqvc

## Hook managers: pre-commit, prek, lefthook
- "`--freeze`: Store "frozen" hashes in `rev` instead of tag names." — https://pre-commit.com/ (source `sections/cli.md`)
- "`--from-ref FROM_REF` + `--to-ref TO_REF`: run against the files changed between `FROM_REF...TO_REF` in git." / "`--show-diff-on-failure`: when hooks fail, run `git diff` directly afterward." — same
- lefthook — "Fast. It is written in Go. Can run commands in parallel." / "Simple. It is single dependency-free binary which can work in any environment." / "go get -tool github.com/evilmartians/lefthook/v2@v2.3.2" — https://github.com/evilmartians/lefthook
- prek — v0.6.1, 2026-12-07 (GitHub API) — https://github.com/j178/prek

## GitHub code scanning (SARIF)
- Limits (via fetch) — "For each gzip-compressed SARIF file, SARIF upload supports a maximum size of 10 MB."; results per run maximum "25,000", "Only the top 5,000 results will be included, prioritized by severity."; runs per file "20" — https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning
- Fingerprints and version — "Code scanning uses `partialFingerprints` to accurately identify which results are the same across commits and branches." / "Code scanning only supports SARIF version `2.1.0`." — same
- Upload (via fetch) — example step "uses: github/codeql-action/upload-sarif@v4"; "GitHub Code Security or GitHub Advanced Security must be enabled for this repository to use code scanning."; `security-events: write` marked "required for all workflows" — https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github

## Pinning and review routing
- mise — "`mise.lock` records the exact versions that the requests in `mise.toml` resolved to, with download URLs and checksums where the backend provides them." / "mise install --locked # install exactly what mise.lock records" — https://mise.jdx.dev/dev-tools/mise-lock.html
- golangci-lint via mise — "Note: `mise` is using the aqua backend for this tool, so binaries installed came from GitHub assets (recommended)." — https://golangci-lint.run/docs/welcome/install/local/
- CODEOWNERS (via fetch) — "Code owners are automatically requested for review when someone opens a pull request that modifies code that they own." — https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners

## Agents taking shortcuts
- ImpossibleBench (via fetch) — "an LLM agent with access to unit tests may delete failing tests rather than fix the underlying bug." / "We measure an agent's "cheating rate" as its pass rate on these impossible tasks." — Zhong et al., submitted 23 Oct 2025, https://arxiv.org/abs/2510.20270
