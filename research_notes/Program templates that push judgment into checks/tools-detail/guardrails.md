# Guardrails template: tools (formatters, linters, type checkers, custom rules, boundaries)

Checked on 2026-12-08. Versions and dates come from the GitHub API (repo metadata and releases), npm, PyPI, crates.io, the Go module proxy, Maven Central and Google Maven, all read that day. Dates are UTC. "Vendor" marks a number a project published about itself. Each table has its own numbered Sources list; sections 2 and 3 cite those lists as "Go [13]", "TS [22]", "Py [16]", "Rust [5]", "Swift [4]", "Kt [19]" and "X [3]" (cross-language). Unused-export and dead-code tools are out of scope here. Verbatim quotes behind these cells are in `notes-folder/Program templates that push judgment into checks/evidence-tools-guardrails.md`.

## 1. Tools by language

### Go

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| gofmt | Standard formatter, ships with Go [1] | BSD-3-Clause [2] | Ships with Go; go1.27.5 is current stable [3] | Toolchain: `go` and `toolchain` lines in go.mod; toolchain downloads are checked against the Go checksum database [4] | None; flags only [1] | `-l` lists files that differ, `-d` prints diffs [1]. Exit code is non-zero only for errors [5], so CI checks that `gofmt -l .` prints nothing | None found | `-s` simplifies, `-w` rewrites [1] |
| gofumpt | Stricter gofmt; gofmt accepts its output [6] | BSD-3-Clause | v0.12.0, 2026-09-07 [6][7] | `go get -tool mvdan.cc/gofumpt@v0.12.0` (go.mod `tool` directive, Go 1.24+) [8]; or as a golangci-lint formatter [14] | None of its own; golangci-lint `formatters` section [14] | `-l`, `-d`, `-w` like gofmt [6] | None found | Fork of gofmt from Go 1.27.0, needs Go 1.26+ [6] |
| goimports | gofmt plus adding and removing imports [9] | BSD-3-Clause | golang.org/x/tools v0.53.0, 2026-11-17 [7] | `go get -tool golang.org/x/tools/cmd/goimports@v0.53.0` [8] | Flags only; also a golangci-lint formatter [14] | `-l`, `-d`, `-w` [9] | None found | - |
| golangci-lint v2 | Runs many Go linters and formatters in one process, with a cache [13][17] | GPL-3.0 [10] | v2.15.0, 2026-10-16; active [10] | Release binary or the official Action at an exact version [11][12]. Docs: `go install` and `go tool` installs "aren't guaranteed to work" [11]. Release ships `checksums.txt` and SBOMs; no signature file seen [10] | `.golangci.yml` with `version: "2"`; `golangci-lint config verify` checks it against a JSON schema [13][14] | `--output.json.path`, `--output.sarif.path`, `--output.junit-xml.path`, `--output.checkstyle.path`, `--output.code-climate.path`; exit 1 on issues (`--issues-exit-code`) [13] | No numbers. The first run caches type information; later runs are faster [17]. The Action caches `~/.cache/golangci-lint` [18] | Diff modes `--new-from-merge-base`, `--new-from-rev`, `--new-from-patch` (+ `--whole-files`); no baseline file [13][17]. `fmt --diff` exits 1 on a diff [19]. Default caps: 50 issues per linter, 3 with the same text [13]. `linters.default: standard` = errcheck, govet, ineffassign, staticcheck, unused [14][20] |
| nolintlint (in golangci-lint) | Checks `//nolint` directives [14] | GPL-3.0 (bundled) | Ships in golangci-lint v2.15.0 | Bundled | `linters.settings.nolintlint`: `require-explanation`, `require-specific`, `allow-unused` (default false, so unused directives are reported) [14] | Through golangci-lint | - | Directive syntax is strict: no spaces in `//nolint:name` [15]. Exclusion rules can warn when unused (`warn-unused`) [14] |
| go/analysis (custom analyzers) | Framework for custom checks; `analysistest` tests them with `// want` comments [26] | BSD-3-Clause | golang.org/x/tools v0.53.0 [7] | go.mod require | Go code | Through a driver: `go vet -vettool` [25], `singlechecker` [26], or a golangci-lint module plugin (`.custom-gcl.yml`, `golangci-lint custom` builds `./custom-gcl`) [16] | None found | golangci-lint recommends module plugins over Go plugins [16] |
| staticcheck | Bug, simplification and style checks [21] | MIT [24] | 2026.2.2 (module v0.8.2), 2026-10-12 [7][24] | `go get -tool honnef.co/go/tools/cmd/staticcheck@v0.8.2` [8]; release archives with `.sha256` files [24]; also inside golangci-lint | `staticcheck.conf` (TOML), applies to package subtrees [21] | `-f text`, `stylish`, `json`, `sarif`, `binary` [22][23]. Exit 1 on errors, but `-f sarif` exits 0 even with findings [23]. `-fail` picks the checks that fail the run [23] | None found | `//lint:ignore SA4000 reason`: the reason is required; a directive that matches nothing is reported [21] |
| go vet | Built-in analyzers (printf and others) [25] | BSD-3-Clause | Ships with go1.27.5 [3] | Toolchain [4] | None; flags | `-json`; exit non-zero if a problem was reported [25] | None found | Docs: "should be used as guidance only" [25]; `govet` is in golangci-lint's standard set [20] |
| ruleguard (go-critic) | Custom rules in a Go DSL, loaded at run time, with quickfixes [27] | BSD-3-Clause; go-critic MIT | v0.4.5, 2025-09-25 (repo pushed 2026-11-10; slow release pace) [7]; go-critic v0.15.0, 2026-09-03 [7] | `go install .../cmd/ruleguard@v0.4.5` [27]; or golangci-lint `gocritic` setting `ruleguard.rules` [14] | `rules-*.go` files [14][27] | Through golangci-lint | None found | In golangci-lint, a rule file with errors is logged and skipped unless `failOn` is set (for example `all`) [14]. README still links v0.3.18 binaries [27] |
| depguard v2 | Import allow and deny lists per file glob [28] | GPL-3.0 [28] | v2.3.0, 2026-10-27 per the module proxy; GitHub "latest release" is still v2.0.0 (2023) because later versions are tags only [7] | Bundled in golangci-lint; or `go install github.com/OpenPeeDeeP/depguard/v2/cmd/depguard@v2.3.0` [28] | `.depguard.yml` (or json, toml) or golangci-lint `linters.settings.depguard.rules` [14][28] | Through golangci-lint | None found | With no rules defined, the default is "Only allow $gostd in all files" [14] |
| go-arch-lint | Layer and component dependency rules from YAML [29] | MIT | v1.19.3, 2026-11-28 [29] | Release binaries with `checksums.txt`, Docker image, `go install` [29] | `.go-arch-lint.yml` (version 3) [29] | `--output-type json` (alias `--json`); exit 0 correct, 1 warnings [29] | None found | Adoption: "legalize" existing violations in the config, marked `todo`, then clean up [29] |
| gomodguard | Allow and block lists for direct module dependencies [30] | MIT | v2.1.3, 2026-05-02 [7] | Bundled in golangci-lint; `go install` | `.gomodguard.yaml` [30] | `-r checkstyle -f file`; issues exit code defaults to 2 (`-i`) [30] | None found | Indirect modules are not checked [30] |
| arch-go | Dependency, content, function and naming rules with compliance and coverage thresholds [31] | MIT | v2.1.2, 2026-02-03 | `go install github.com/arch-go/arch-go/v2@<version>` [31] | `arch-go.yml` [31] | `--json` writes `.arch-go/report.json`; `--html` [31] | None found | Thresholds default to 100%; a lower threshold acts as a coarse baseline [31] |

Sources (Go)
1. gofmt docs (from `src/cmd/gofmt/doc.go`): https://pkg.go.dev/cmd/gofmt
2. golang/go repository licence (GitHub API): https://github.com/golang/go
3. Go downloads list, go1.27.5 stable: https://go.dev/dl/?mode=json
4. Go toolchains: https://go.dev/doc/toolchain
5. gofmt.go (errors set the non-zero exit code): https://github.com/golang/go/blob/594a7effb57b/src/cmd/gofmt/gofmt.go
6. gofumpt README and v0.12.0 release: https://github.com/mvdan/gofumpt
7. Go module proxy `@latest` answers (x/tools v0.53.0; honnef.co/go/tools v0.8.2 = 2026.2.2; depguard v2.3.0; gomodguard v2.1.3; go-ruleguard v0.4.5; go-critic v0.15.0; gofumpt v0.12.0): https://proxy.golang.org/
8. Go 1.24 release notes, `tool` directives: https://go.dev/doc/go1.24
9. goimports docs and flags: https://pkg.go.dev/golang.org/x/tools/cmd/goimports and https://github.com/golang/tools/blob/master/cmd/goimports/goimports.go
10. golangci-lint v2.15.0 release (assets: checksums.txt, SBOMs): https://github.com/golangci/golangci-lint/releases/tag/v2.15.0
11. golangci-lint local install: https://golangci-lint.run/docs/welcome/install/local/
12. golangci-lint CI install: https://golangci-lint.run/docs/welcome/install/ci/
13. golangci-lint CLI reference: https://golangci-lint.run/docs/configuration/cli/
14. golangci-lint reference configuration: https://github.com/golangci/golangci-lint/blob/main/.golangci.reference.yml
15. golangci-lint false positives and `//nolint` syntax: https://golangci-lint.run/docs/linters/false-positives/
16. golangci-lint module plugins: https://golangci-lint.run/docs/plugins/module-plugins/ and Go plugins: https://golangci-lint.run/docs/plugins/go-plugins/
17. golangci-lint FAQ: https://golangci-lint.run/docs/welcome/faq/
18. golangci-lint-action README (cache internals): https://github.com/golangci/golangci-lint-action
19. golangci-lint `fmt` runner, exit 1 on diff: https://github.com/golangci/golangci-lint/blob/3dc0cffd70682e19c0a893336babb47e931f9b5a/pkg/goformat/runner.go
20. golangci-lint standard group in source: https://github.com/golangci/golangci-lint/blob/3dc0cffd70682e19c0a893336babb47e931f9b5a/pkg/lint/lintersdb/builder_linter.go
21. Staticcheck configuration and linter directives: https://staticcheck.dev/docs/configuration/
22. Staticcheck formatters: https://staticcheck.dev/docs/running-staticcheck/cli/formatters/
23. Staticcheck `lintcmd/cmd.go` (formats, `-fail`, SARIF exit 0): https://github.com/dominikh/go-tools/blob/8371db75e9daf10073dc2ba684c2a24a1d6ead95/lintcmd/cmd.go
24. Staticcheck 2026.2.2 release (`.sha256` assets), MIT licence: https://github.com/dominikh/go-tools/releases/tag/2026.2.2
25. go vet docs: https://pkg.go.dev/cmd/vet ; `go help vet` (`-vettool`): https://pkg.go.dev/cmd/go
26. go/analysis, analysistest, singlechecker: https://pkg.go.dev/golang.org/x/tools/go/analysis
27. go-ruleguard README: https://github.com/quasilyte/go-ruleguard
28. depguard README: https://github.com/OpenPeeDeeP/depguard
29. go-arch-lint README and v1.19.3 release: https://github.com/fe3dback/go-arch-lint
30. gomodguard README: https://github.com/ryancurrah/gomodguard
31. arch-go README: https://github.com/arch-go/arch-go

### TypeScript and JavaScript

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| Biome | Formatter and linter for JS, TS, JSX, JSON, CSS, GraphQL, HTML and more; 750+ rules; GritQL and JS plugins [1][7] | MIT OR Apache-2.0 [1] | 2.6.10, 2026-12-03 [2] | `npm i -D -E @biomejs/biome` (exact) [3]. "Even patch releases can change your formatting or linting results" [4]. Standalone binary [3] | `biome.json` or `biome.jsonc`; `.grit` plugins listed in `plugins` [5][7] | `--reporter=` `json`, `json-pretty`, `github`, `gitlab`, `junit`, `checkstyle`, `rdjson`, `sarif`; `--reporter-file`; json reporters are "experimental" [5]. `biome ci` never writes files [5] | Vendor: ~25x faster than Prettier, ~15x faster than ESLint without plugins [9] | `--changed --since=REF` for CI [5]; `--error-on-warnings` [5]; output shows 20 diagnostics unless `--max-diagnostics=none` [5]. No baseline file: `lint --suppress --reason=...` writes inline comments [6]. Reason required; unused suppressions are reported (as warnings in Biome's own CLI test snapshot) [6][10]. Domains switch on from `package.json` dependencies [8] |
| Oxlint | Rust linter for JS and TS with ESLint-compatible rules, type-aware rules and JS plugins [11][16][21] | MIT | 1.97.0, 2026-12-07 [2] | devDependency at an exact version plus lockfile. Minor versions add rules and "may" add errors [15] | `.oxlintrc.json(c)`, `oxlint.config.ts`; nested config files apply per directory [17] | `-f` `json`, `sarif`, `junit`, `checkstyle`, `github`, `gitlab`, `stylish`, `unix`, `agent` [12][13]; `--deny-warnings`, `--max-warnings` [12] | Vendor: "50 to 100 times faster than ESLint" [11] | `--report-unused-disable-directives(-severity error)` is off by default [14]. Fixes: `--fix`, `--fix-suggestions` ("May change program behavior"), `--fix-dangerously` [12]. JS plugins are alpha and outside semver [15][16]. Bulk suppressions are in development: hidden `--suppress-all` and `--prune-suppressions` flags in source [19]. `--print-config` [12] |
| Oxfmt | Prettier-compatible formatter [20] | MIT | 0.82.0, 2026-12-07; beta since 2026-02-24; no stable release found [20] | devDependency, exact | `.oxfmtrc.json(c)`, `oxfmt.config.ts` [20] | `--check`, `--list-different` [20] | Vendor: ~30x faster than Prettier, 2-3x faster than Biome [20] | Vendor: about 99% of files match Prettier in its conformance suite [20] |
| ESLint | Pluggable JS/TS linter; custom rules in plugins, including virtual plugins defined in the config [29] | MIT | v10.16.0, 2026-11-27; v10.0.0 (2026-02-06) dropped the eslintrc format [27] | devDependency plus lockfile | `eslint.config.{js,mjs,cjs,ts}` [25]; `eslint-suppressions.json` [23] | Built-in `stylish`, `json`, `json-with-metadata`, `html` [26]. SARIF needs `@microsoft/eslint-formatter-sarif` 3.1.0 (2024-04-12; declares `eslint ^8.9.0` as a dependency) [30]. Exit 0, 1 lint errors, 2 config or internal error; `--max-warnings` [22] | Vendor: `--concurrency` gave about 1.30x, one report 3.01x [28] | Bulk suppressions: `--suppress-all`, `--suppress-rule`, `--prune-suppressions`; unused suppressions exit 2 unless `--pass-on-unpruned-suppressions`; only `"error"` rules can be suppressed [22][23]. `reportUnusedDisableDirectives` defaults to `"warn"` [25]. `--no-inline-config` [22]. `--cache` [22] |
| eslint-plugin-eslint-comments (@eslint-community) | Rules about directive comments [31] | MIT | v4.8.1, 2026-09-12 | devDependency | ESLint config | Through ESLint | - | `no-unlimited-disable`, `require-description`, `no-restricted-disable`, `no-use`, `no-unused-disable` [31] |
| typescript-eslint | TS parser and rules for ESLint, including type-aware rules [32][34] | MIT | v8.75.0, 2026-12-07 | devDependency. Type-aware rules need TypeScript's API; TS 7.0 ships none, so keep TS 6.0 next to it with an npm alias [37] | In `eslint.config.*` (`recommended`, `strict`, `stylistic`, `recommendedTypeChecked`) [32] | Through ESLint | Typed linting first costs a TypeScript build of the project [34] | Shared configs change only in majors, except `all`, `strict`, `strict-type-checked` [32]. `ban-ts-comment` default: `@ts-expect-error` needs a description; `@ts-ignore` and `@ts-nocheck` are reported [33] |
| Prettier | Opinionated formatter [35] | MIT | 3.10.2, 2026-12-03 | `--save-exact`; "Even a patch release of Prettier can result in slightly different formatting" [36] | `.prettierrc`, `.prettierignore` [35][36] | `--check` (exit 1 if unformatted), `--list-different`; exit 0, 1, 2 [35] | None found (see Biome and Oxfmt vendor numbers) | `--cache` with a metadata or content strategy [35] |
| tsc (TypeScript 7) | Type checker (`tsc --noEmit`) [37] | Apache-2.0 | 7.0.2 (npm, 2026-07-08); native Go port; `microsoft/typescript-go` archived after the merge [37][40] | devDependency, exact; `@typescript/typescript6` provides `tsc6` side by side [37] | `tsconfig.json` | Text diagnostics; no JSON or SARIF found. Exit 0 clean, 1 or 2 with diagnostics (TS 6.0 enum; 7.0 aims to match 6.0 CLI behavior) [37][39] | Vendor: full builds 7.7x to 11.9x faster than TS 6 (vscode 125.7s to 10.6s) [37] | An unused `// @ts-expect-error` is itself an error [38]. 7.0 "does not ship with an API" [37] |
| dependency-cruiser | Checks JS/TS module dependencies against `forbidden`, `allowed` and `required` rules [41][42] | MIT | v18.9.1, 2026-12-08 | devDependency | `.dependency-cruiser.js(on)`; `.dependency-cruiser-known-violations.json` [41] | `-T err` (default), `err-long`, `json`, `teamcity`, `azure-devops`, `markdown`, `html`, `csv`, `metrics`, `null`; no SARIF listed. Exit code = number of error-severity violations [41] | None found | `--baseline` (18.3.0+) with `--baseline-mode full`, `shrink-only` or `format`; `--ignore-known`; the ignored count is still printed [41]. `--cache` [41] |
| eslint-plugin-boundaries | Architecture rules in ESLint: classify elements, allow or deny dependencies [43] | MIT | v7.4.5, 2026-11-25 | devDependency | `boundaries/elements` settings and the `boundaries/dependencies` rule [43] | Through ESLint | None found | Baseline through ESLint bulk suppressions [23] |
| Nx module boundaries | Tag-based limits on which projects may depend on which [44] | MIT | Nx 24.1.1, 2026-12-03 | devDependency | `tags` in `project.json` or `package.json`; `depConstraints` in `@nx/enforce-module-boundaries` [44] | Through ESLint or Oxlint; `nx conformance:check` works for any language [44] | None found | Conformance plugin is "open source and MIT licensed, and doesn't need an Nx key" [45] |
| Sheriff | TS module boundaries and dependency rules; ESLint plugin or CLI [46] | MIT | v0.21.1, 2026-11-21 | devDependency | Not verified | Through ESLint or its CLI | None found | Still 0.x |

Sources (TS)
1. Biome README (licences, rule count, Prettier compatibility): https://github.com/biomejs/biome
2. npm registry entries (versions and dates for all npm tools in this table): https://www.npmjs.com/package/@biomejs/biome
3. Biome install page source: https://github.com/biomejs/website/blob/main/src/content/docs/en/installation/install-biome.mdx
4. Biome upgrade and versioning page source: https://github.com/biomejs/website/blob/main/src/content/docs/en/installation/upgrade-biome.mdx
5. Biome CLI reference source: https://github.com/biomejs/website/blob/main/src/content/docs/en/reference/cli.mdx
6. Biome suppressions guide source: https://github.com/biomejs/website/blob/main/src/content/docs/en/guides/suppressions.mdx
7. Biome plugins guide source: https://github.com/biomejs/website/blob/main/src/content/docs/en/guides/plugins.mdx
8. Biome linter guide source: https://github.com/biomejs/website/blob/main/src/content/docs/en/guides/linter.mdx
9. Biome benchmark README (vendor): https://github.com/biomejs/benchmark
10. Biome CLI snapshot for an unused suppression: https://github.com/biomejs/biome/blob/025a9d7182be/crates/biome_cli/tests/snapshots/main_cases_suppressions/unused_suppression_after_top_level.snap
11. Oxlint overview: https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/linter.md
12. Oxlint CLI reference: https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/linter/generated-cli.md
13. Oxlint output formats: https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/linter/output-formats.md
14. Oxlint ignore comments: https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/linter/ignore-comments.md
15. Oxlint versioning policy: https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/linter/versioning.md
16. Oxlint JS plugins: https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/linter/js-plugins.md
17. Oxlint config and nested config: https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/linter/config.md and nested-config.md
18. Oxc "Coding agents" page: https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/coding-agents.md
19. Oxlint CLI source with hidden suppression flags: https://github.com/oxc-project/oxc/blob/f5be8dad6ca4/apps/oxlint/src/command/lint.rs
20. Oxfmt overview, CLI, config and beta post: https://github.com/oxc-project/website/blob/main/src/docs/guide/usage/formatter.md ; formatter/generated-cli.md ; formatter/config.md ; https://github.com/oxc-project/website/blob/main/src/blog/2026-02-24-oxfmt-beta.md
21. Oxlint "Type-Aware Linting Stable" post: https://github.com/oxc-project/website/blob/main/src/blog/2026-07-22-type-aware-linting-stable.md
22. ESLint CLI reference: https://eslint.org/docs/latest/use/command-line-interface
23. ESLint bulk suppressions: https://eslint.org/docs/latest/use/suppressions
24. ESLint configure rules: https://eslint.org/docs/latest/use/configure/rules
25. ESLint configuration files: https://eslint.org/docs/latest/use/configure/configuration-files
26. ESLint formatters: https://eslint.org/docs/latest/use/formatters/
27. ESLint v10 migration guide; v10.0.0 release 2026-02-06: https://eslint.org/docs/latest/use/migrate-to-10.0.0
28. ESLint blog, multithread linting, 2025-08-22 (vendor): https://eslint.org/blog/2025/08/multithread-linting/
29. ESLint plugins configuration (local and virtual plugins): https://eslint.org/docs/latest/use/configure/plugins
30. `@microsoft/eslint-formatter-sarif` npm metadata: https://www.npmjs.com/package/@microsoft/eslint-formatter-sarif
31. eslint-comments rule docs: https://github.com/eslint-community/eslint-plugin-eslint-comments/tree/main/docs/rules
32. typescript-eslint shared configs: https://typescript-eslint.io/users/configs
33. typescript-eslint `ban-ts-comment`: https://typescript-eslint.io/rules/ban-ts-comment
34. typescript-eslint typed linting: https://typescript-eslint.io/getting-started/typed-linting
35. Prettier CLI: https://prettier.io/docs/cli
36. Prettier install: https://prettier.io/docs/install
37. "Announcing TypeScript 7.0", 2026-07-08 (vendor numbers): https://devblogs.microsoft.com/typescript/announcing-typescript-7-0/
38. TypeScript 3.9 release notes (`@ts-expect-error`): https://www.typescriptlang.org/docs/handbook/release-notes/typescript-3-9.html
39. TypeScript `ExitStatus` enum at v6.0.3: https://github.com/microsoft/TypeScript/blob/v6.0.3/src/compiler/types.ts
40. microsoft/typescript-go (archived, GitHub API): https://github.com/microsoft/typescript-go
41. dependency-cruiser CLI docs: https://github.com/sverweij/dependency-cruiser/blob/main/doc/cli.md
42. dependency-cruiser rules reference: https://github.com/sverweij/dependency-cruiser/blob/main/doc/rules-reference.md
43. eslint-plugin-boundaries README: https://github.com/javierbrea/eslint-plugin-boundaries
44. Nx "Enforce module boundaries": https://nx.dev/docs/features/enforce-module-boundaries
45. Nx conformance: https://nx.dev/docs/features/conformance
46. Sheriff README: https://github.com/sheriff-arch/sheriff

### Python

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| Ruff (check) | Rust linter that replaces Flake8 and its plugins, isort and more [6] | MIT | 0.17.6, 2026-11-19 [8] | `uv add --dev ruff==0.17.6` plus `uv.lock`; `required-version` makes Ruff exit with an error on any other version [4]; release archives with `.sha256` | `pyproject.toml` `[tool.ruff]`, `ruff.toml`, `.ruff.toml` | `--output-format` `concise`, `full`, `json`, `json-lines`, `junit`, `grouped`, `github`, `gitlab`, `pylint`, `rdjson`, `azure`, `sarif` [2]. Exit 0, 1 violations, 2 abnormal; also 0 if `--fix` fixed everything unless `--exit-non-zero-on-fix` [1] | Vendor chart: CPython from scratch, Ruff 0.29s, Flake8 12.26s, Pylint over 60s [6] | RUF100 `unused-suppression-comment`; PGH004 `blanket-noqa` [1][5]. `--add-noqa` and `--add-ignore` [1]. No baseline file (issue #1149 open since 2022) [7]. Safe vs unsafe fixes [1]. `ALL` "will implicitly enable new rules whenever you upgrade" [1]. `--show-settings` [2] |
| Ruff (format) | Black-compatible formatter [3] | MIT | Same as above | Same as above | `[tool.ruff.format]` | `--check` exits 1 if a file would change; `--diff` [3] | Vendor: over 99.9% of lines identical to Black on Django and Zulip [3] | - |
| Black | Formatter [9] | MIT | 26.12.0, 2026-12-06 [8] | pyproject plus `uv.lock`; `--required-version` [9] | `pyproject.toml` `[tool.black]` | `--check`: exit 0 unchanged, 1 would reformat, 123 internal error; `--diff` [9]; no JSON | None found | Output is stable within a calendar year; the first release of a year may change formatting [10] |
| Pyright | Type checker [11] | MIT (LICENSE.txt; GitHub shows NOASSERTION) | 1.1.414, 2026-09-09 (npm and latest GitHub release; repo still active) | npm devDependency, exact. The PyPI `pyright` package is a community wrapper that installs Node and keeps Pyright "up to date", so pin its version [14] | `pyrightconfig.json` or `[tool.pyright]` [12] | `--outputjson`. Exit 0 none, 1 errors, 2 fatal, 3 config, 4 bad arguments; `--warnings` makes warnings exit 1 [11] | None found | `reportUnnecessaryTypeIgnoreComment` is `"none"` in every mode, strict included [12]. `# pyright: ignore[rule]` [13]. No baseline |
| basedpyright | Pyright fork with a baseline and stricter defaults [15] | MIT (LICENSE.txt) | v1.40.2, 2026-10-04 [8] | `uv add --dev basedpyright` (official PyPI package) [18] | `pyrightconfig.json` or `[tool.basedpyright]` [17] | `--outputjson`, `--gitlabcodequality`; Pyright exit codes [16] | None found | Baseline `.basedpyright/baseline.json` via `--writebaseline`; fixed errors drop out locally; in CI the default is `--baselinemode=lock`, which exits non-zero if the baseline needs updating [15][16]. `reportIgnoreCommentWithoutRule`; `# type: ignore` off by default [17]. Default mode `recommended` sets `failOnWarnings` [17] |
| mypy | Reference type checker [19] | MIT [8] | 2.4.1, 2026-10-28 [8] | pyproject plus `uv.lock` | `mypy.ini`, `.mypy.ini`, `[tool.mypy]`, `setup.cfg`; falls back to a user `~/.mypy.ini` [21] | `-O json`; `--junit-xml` [19]. Exit 0, 1 errors, 2 blocking errors (source) [23] | None found. Parallel `-n auto` (capped at 8) is no longer experimental in 2.4 [22] | `--warn-unused-ignores`; `ignore-without-code` error code [19][20]. The `--strict` set "may change over time" [19]. No baseline (the basedmypy fork was last pushed 2025-09-10) [24] |
| ty | Astral's type checker and language server, in Rust [25] | MIT | First stable 1.0.0 on 2026-12-01; now 1.3.0, 2026-12-07 [26][8] | `uv add --dev ty==1.3.0`; minor releases "may report new type errors" [28] | `[tool.ty]` or `ty.toml` [32] | `--output-format` `full`, `concise`, `gitlab`, `github`, `junit`, `sarif` [31]. Exit 1 on warnings or errors by default, 2 config, 101 internal [27] | Vendor: "10x - 100x faster than mypy and Pyright" [25]; 1.0 notes: fastest on 16 of 18 benchmark projects, 1.46x faster than Pyrefly [26] | `unused-ignore-comment` (default warn, so it fails the run) and `blanket-ignore-comment` (default ignore) [30]. Baselines in preview: `--baseline`, `--update-baseline` [29]. `--add-ignore` [29] |
| import-linter | Import contracts: layers, forbidden, independence, protected, acyclic siblings, private modules [33] | BSD-2-Clause | 2.17, 2026-11-18 [8]; repo moved to the `import-linter` organisation | pyproject plus `uv.lock` | `.importlinter`, `setup.cfg`, `[tool.importlinter]` [34] | Text; exit 0 or 1 [35] | None found | `ignore_imports` is the known-violations list; `unmatched_ignore_imports_alerting` defaults to `error` [33]. Cache in `.import_linter_cache` [34] |
| Tach | Module dependencies, public interfaces and no cycles (Rust core) [36] | MIT | v0.35.3, 2026-10-06; moved from gauge-sh to tach-org; PyPI says "Beta" [8] | pyproject plus `uv.lock` | `tach.toml` [38] | `tach check` (exit codes not documented in what I read) [37] | None found | `--exact` fails on declared but unused dependencies [37]. `# tach-ignore`; `unused_ignore_directives` (default warn) and `require_ignore_directive_reasons` (default off) [38][39] |

Sources (Py)
1. Ruff linter docs (source `docs/linter.md`): https://docs.astral.sh/ruff/linter/
2. Ruff configuration docs with CLI help: https://docs.astral.sh/ruff/configuration/
3. Ruff formatter docs: https://docs.astral.sh/ruff/formatter/
4. Ruff settings (`required-version`, `lint.external`): https://docs.astral.sh/ruff/settings/
5. Ruff rule PGH004: https://docs.astral.sh/ruff/rules/blanket-noqa/
6. Ruff README and benchmark chart (vendor): https://github.com/astral-sh/ruff
7. Ruff issue #1149, "Support baselines": https://github.com/astral-sh/ruff/issues/1149
8. PyPI JSON API (versions, dates, licence fields, classifiers): https://pypi.org/
9. Black basics (`--check`, `--required-version`): https://black.readthedocs.io/en/stable/usage_and_configuration/the_basics.html
10. Black stability policy: https://black.readthedocs.io/en/stable/the_black_code_style/index.html
11. Pyright command line: https://github.com/microsoft/pyright/blob/main/docs/command-line.md
12. Pyright configuration: https://github.com/microsoft/pyright/blob/main/docs/configuration.md
13. Pyright comments: https://github.com/microsoft/pyright/blob/main/docs/comments.md
14. Pyright installation: https://github.com/microsoft/pyright/blob/main/docs/installation.md
15. basedpyright baseline: https://docs.basedpyright.com/latest/benefits-over-pyright/baseline/
16. basedpyright command line: https://docs.basedpyright.com/latest/configuration/command-line/
17. basedpyright config files: https://docs.basedpyright.com/latest/configuration/config-files/
18. basedpyright installation: https://docs.basedpyright.com/latest/installation/command-line-and-language-server/
19. mypy command line: https://mypy.readthedocs.io/en/stable/command_line.html
20. mypy optional error codes: https://mypy.readthedocs.io/en/stable/error_code_list2.html
21. mypy config file: https://mypy.readthedocs.io/en/stable/config_file.html
22. mypy changelog: https://github.com/python/mypy/blob/master/CHANGELOG.md
23. mypy `main.py` exit codes: https://github.com/python/mypy/blob/master/mypy/main.py
24. basedmypy repository (GitHub API): https://github.com/KotlinIsland/basedmypy
25. ty README (vendor numbers): https://github.com/astral-sh/ty
26. ty 1.0.0 release notes: https://github.com/astral-sh/ty/releases/tag/1.0.0
27. ty exit codes: https://docs.astral.sh/ty/reference/exit-codes/
28. ty versioning: https://docs.astral.sh/ty/reference/versioning/
29. ty suppression and baselines: https://docs.astral.sh/ty/suppression/
30. ty rules: https://docs.astral.sh/ty/reference/rules/
31. ty CLI: https://docs.astral.sh/ty/reference/cli/
32. ty configuration: https://docs.astral.sh/ty/configuration/
33. import-linter contract options: https://github.com/import-linter/import-linter/blob/main/docs/contract_types/index.md
34. import-linter configure and run: https://github.com/import-linter/import-linter/blob/main/docs/get_started/configure.md and run.md
35. import-linter `cli.py`: https://github.com/import-linter/import-linter/blob/4a2827d8453d/src/importlinter/cli.py
36. Tach README: https://github.com/tach-org/tach
37. Tach commands: https://github.com/tach-org/tach/blob/main/docs/usage/commands.md
38. Tach configuration: https://github.com/tach-org/tach/blob/main/docs/usage/configuration.md
39. Tach `tach-ignore`: https://github.com/tach-org/tach/blob/main/docs/usage/tach-ignore.md

### Rust

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| rustfmt | Official formatter [1] | Apache-2.0 OR MIT [2] | Ships with the toolchain; Rust 1.100.1, 2026-11-27 [3]. GitHub "latest release" v1.6.0 (2023) is stale | `rust-toolchain.toml` with `channel` and `components = ["rustfmt", "clippy"]` [4] | `rustfmt.toml` or `.rustfmt.toml`; unstable options need nightly [1] | `cargo fmt --all -- --check`: exit 0 no changes, 1 changes [1]; JSON emit not verified | None found | - |
| Clippy | Official lint collection [5] | MIT OR Apache-2.0 | Ships with Rust 1.100.1 [3] | `rust-toolchain.toml` [4] | `[lints.clippy]` (and `[workspace.lints]`) in Cargo.toml; `clippy.toml` "is unstable and may be deprecated" [7] | `cargo clippy --message-format=json`; SARIF via clippy-sarif [10]. Fail on warnings with `CARGO_BUILD_WARNINGS=deny` (Cargo 1.97+); `-Dwarnings` "will invalidate build caches" [5] | None found | `#[expect(lint)]` raises `unfulfilled_lint_expectations` when nothing fires [9]. `allow_attributes` and `allow_attributes_without_reason` (restriction group) [8]. Do not enable `restriction` or `nursery` as a whole [6]. `--fix` implies `--all-targets` [5] |
| clippy-sarif (sarif-rs) | Converts Clippy JSON to SARIF [10] | MIT | 0.8.0, 2025-05-09; repo pushed 2026-11-27 [10] | `cargo install --locked clippy-sarif --version 0.8.0` | - | SARIF | - | Pairs with `sarif-fmt` [10] |
| cargo-deny | Lints the dependency graph: advisories, bans, licenses, sources [11] | MIT OR Apache-2.0 | 0.22.3, 2026-12-03 [14] | `cargo install --locked cargo-deny` plus `--version 0.22.3` [11]; release archives with `.sha256` [14]; GitHub Action | `deny.toml` | `--format human`, `json`, `sarif` [13] | None found | Crate boundaries: a `bans.deny` entry with `wrappers` lets only the named crates depend on it directly [12]; `reason` and `use-instead` fields [12] |
| Dylint | Runs custom Rust lints from dynamic libraries [15] | MIT OR Apache-2.0 | 6.4.0, 2026-11-10 | `cargo install cargo-dylint dylint-link` (pin with `--locked --version`) [15] | `[workspace.metadata.dylint] libraries` in Cargo.toml or `dylint.toml`, as git or path entries [15] | rustc diagnostics (JSON not verified) | None found | `cargo dylint new` scaffolds a lint library [15] |

Sources (Rust)
1. rustfmt README: https://github.com/rust-lang/rustfmt
2. rustfmt Cargo.toml licence field: https://github.com/rust-lang/rustfmt/blob/main/Cargo.toml
3. Rust 1.100.1 release, 2026-11-27: https://github.com/rust-lang/rust/releases/tag/1.100.1
4. rustup overrides and the toolchain file: https://rust-lang.github.io/rustup/overrides.html
5. Clippy book, usage: https://doc.rust-lang.org/clippy/usage.html
6. Clippy book, lint groups: https://doc.rust-lang.org/clippy/lints.html
7. Clippy book, configuration: https://doc.rust-lang.org/clippy/configuration.html
8. Clippy `attrs` lints source: https://github.com/rust-lang/rust-clippy/blob/d46b2108b3fb/clippy_lints/src/attrs/mod.rs
9. Rust reference, lint attributes and `expect`: https://doc.rust-lang.org/reference/attributes/diagnostics.html
10. clippy-sarif README; crates.io 0.8.0: https://github.com/psastras/sarif-rs/tree/main/clippy-sarif
11. cargo-deny book: https://embarkstudios.github.io/cargo-deny/
12. cargo-deny bans configuration: https://embarkstudios.github.io/cargo-deny/checks/bans/cfg.html
13. cargo-deny common CLI options: https://embarkstudios.github.io/cargo-deny/cli/common.html
14. cargo-deny 0.22.3 release: https://github.com/EmbarkStudios/cargo-deny/releases/tag/0.22.3
15. Dylint README; crates.io 6.4.0: https://github.com/trailofbits/dylint

### Swift

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| swift-format (Apple) | Formatter and linter [1] | Apache-2.0 | 604.0.0, 2026-09-16 [3]; in Swift 6+ toolchains as `swift format` [1] | Swift toolchain version (Xcode); or a SwiftPM dependency on a tag; versions follow the Swift toolchain [1] | `.swift-format` (JSON) [1] | Text diagnostics only; no JSON or SARIF documented. `lint --strict` makes warnings exit non-zero [1] | None found | `// swift-format-ignore`, `// swift-format-ignore-file` [2]; `-p` runs in parallel [1] |
| SwiftFormat | Formatter with a lint mode [4] | MIT | 0.64.8, 2026-12-06 | SwiftPM command plugin, Mint, Docker `ghcr.io/nicklockwood/swiftformat`, Homebrew [4] | `.swiftformat` [4] | `--lint`: exit 1 if changes are needed, 70 on program error [4]. `--reporter` `json`, `sarif`, `xml`, `codeclimate`, `github-actions-log` [4][5] | None found | `--lenient` makes `--lint` pass despite issues [4]. `swiftformat:disable` (also `all` and `:next`) [4] |
| SwiftLint | Style and convention linter [6] | MIT | 0.65.1, 2026-08-21 [6] | SwiftPM plugins from `SwiftLintPlugins` with an `exact:` version [6][11]; Docker `ghcr.io/realm/swiftlint`; Bazel (`bazel.tar.gz.sha256`) [6] | `.swiftlint.yml` [6] | `--reporter` `json`, `sarif`, `junit`, `checkstyle`, `codeclimate`, `gitlab`, `github-actions-logging`, `sonarqube` and more [6]. Exit 2 on serious violations [9]; `--strict` turns warnings into errors [10] | None found | `--baseline`, `--write-baseline` and a `baseline` subcommand [6][10]. `superfluous_disable_command` (default severity warning) and `blanket_disable_command` [7][8]. Regex custom rules in the config; Swift custom rules need a Bazel build [6]. `--fix` overwrites files [6] |
| Harmonize | Architecture and structure rules written as unit tests (XCTest, Quick, Swift Testing) [12] | Apache-2.0 | 1.3.0, 2026-09-16 | SwiftPM dependency, exact version | Swift test code | Test results | None found | Pitched as "deterministic guardrails" for AI-generated code [12] |

Sources (Swift)
1. swift-format README: https://github.com/swiftlang/swift-format
2. swift-format "Ignoring source": https://github.com/swiftlang/swift-format/blob/main/Documentation/IgnoringSource.md
3. swift-format 604.0.0 release: https://github.com/swiftlang/swift-format/releases/tag/604.0.0
4. SwiftFormat README: https://github.com/nicklockwood/SwiftFormat
5. SwiftFormat reporter sources: https://github.com/nicklockwood/SwiftFormat/tree/907437ed88aa/Sources
6. SwiftLint README: https://github.com/realm/SwiftLint
7. SwiftLint `BlanketDisableCommandRule`: https://github.com/realm/SwiftLint/blob/24491f8d3795/Source/SwiftLintBuiltInRules/Rules/Lint/BlanketDisableCommandRule.swift
8. SwiftLint `SuperfluousDisableCommandRule`: https://github.com/realm/SwiftLint/blob/24491f8d3795/Source/SwiftLintFramework/Rules/SuperfluousDisableCommandRule.swift
9. SwiftLint `LintOrAnalyzeCommand` (exit 2): https://github.com/realm/SwiftLint/blob/24491f8d3795/Source/SwiftLintFramework/LintOrAnalyzeCommand.swift
10. SwiftLint `LintOrAnalyzeArguments` (`--strict`, `--baseline`): https://github.com/realm/SwiftLint/blob/24491f8d3795/Source/swiftlint/Common/LintOrAnalyzeArguments.swift
11. SwiftLintPlugins (MIT; 0.65.1): https://github.com/SimplyDanny/SwiftLintPlugins
12. Harmonize README: https://github.com/perrystreetsoftware/Harmonize

### Kotlin

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| ktlint | Kotlin linter and formatter [3] | MIT | 2.0.0, 2026-12-07. "No longer maintained by Pinterest"; Maven coordinates moved to `io.github.ktlint.core` (old `com.pinterest.ktlint` ends at 1.8.0, 2025-12-15) [1][2] | Release binary with PGP signature `ktlint.asc` [3]; Maven `io.github.ktlint.core:ktlint-cli:2.0.0` [2] | `.editorconfig` (for example `ktlint_standard_<rule> = disabled`) [4] | `--reporter=plain`, `json`, `sarif`, `checkstyle`, `html`, each with `,output=file` [3]; exit codes not verified | None found | `--baseline=file` is created if missing [3]. `-F` formats [3]. Since 0.50, suppression only via `@Suppress("ktlint:...")` [4] |
| ktfmt | Formatter based on google-java-format [5] | Apache-2.0 | 0.65.1, 2026-11-25. Repo moved from facebook to the Kotlin organisation; Maven `org.jetbrains.kotlinx:ktfmt` (`com.facebook:ktfmt` stops at 0.64) [7] | Release jar and native binaries with `.sha256` files; Maven coordinates [7] | Style flags only (`--kotlinlang-style`, `--google-style`, `--meta-style`); limited `--enable-editorconfig` [5][6] | `--dry-run` lists files; `--set-exit-if-changed` exits 1 [6] | None found | "No configurability as to the formatter's algorithm" [5] |
| detekt | Static analysis for Kotlin (smells, complexity, style) [9] | Apache-2.0 | Stable 1.23.8, 2025-02-21; 2.0.0-alpha.7, 2026-11-29 [8] | Gradle plugin `io.gitlab.arturbosch.detekt` (1.x) or `dev.detekt` (2.x) [14] | `detekt.yml`; `baseline.xml` [9] | HTML, Checkstyle XML, SARIF, Markdown reports [10]; exit 0, 1 error, 2 issues, 3 bad config (2.x docs) [12] | None found | `detektBaseline` tasks: later runs show only new findings [13]. `@Suppress("RuleId")`, and `all` [11] |
| Android Lint | Checks Android Kotlin, Java and XML through AGP [15] | Apache-2.0 [17] | AGP 9.5.3 / lint 32.5.3 on Google Maven (date not verified) [17] | AGP version in Gradle | `lint.xml`; `android { lint { ... } }` [15][16] | HTML and XML by default; `sarifReport = true`; `abortOnError` (default true) sets the exit code; `warningsAsErrors` [16] | None found | `baseline = file("lint-baseline.xml")` is created on the first run, then only read; an informational warning tracks issues that were fixed [15]. `@SuppressLint("all")`, `tools:ignore="all"` [15] |
| Konsist | Kotlin architecture and consistency checks written as unit tests (JUnit, Kotest) [18] | Apache-2.0 | 0.18.1, 2026-10-10; 1.0.0-beta.1, 2026-11-04 [18] | `testImplementation("com.lemonappdev:konsist:<version>")` [18] | Kotlin test code | Test results | None found | Baseline feature not verified |
| ArchUnit | Architecture rules checked on JVM bytecode (Kotlin compiles to it) [20] | Apache-2.0 | 1.5.1, 2026-09-25 [21] | Maven or Gradle `com.tngtech.archunit` | Test code plus `archunit.properties` [19] | JUnit results | None found | `FreezingArchRule` records existing violations, reports only new ones and shrinks the store as they are fixed; `allowStoreCreation` defaults to false; set `allowStoreUpdate=false` in CI; `freeze.refreeze` defaults to false [19] |

Sources (Kt)
1. ktlint 2.0.0 release notes: https://github.com/ktlint/ktlint/releases/tag/2.0.0
2. Maven Central metadata: https://repo1.maven.org/maven2/io/github/ktlint/core/ktlint-cli/maven-metadata.xml and https://repo1.maven.org/maven2/com/pinterest/ktlint/ktlint-cli/maven-metadata.xml
3. ktlint CLI docs: https://github.com/ktlint/ktlint/blob/master/documentation/snapshot/docs/install/cli.md
4. ktlint FAQ: https://github.com/ktlint/ktlint/blob/master/documentation/snapshot/docs/faq.md
5. ktfmt README: https://github.com/Kotlin/ktfmt
6. ktfmt CLI arguments: https://github.com/Kotlin/ktfmt/blob/main/core/src/main/kotlin/org/jetbrains/kotlinx/ktfmt/cli/ParsedArgs.kt
7. ktfmt v0.65.1 release assets; Maven metadata for `org.jetbrains.kotlinx:ktfmt` and `com.facebook:ktfmt`: https://github.com/Kotlin/ktfmt/releases/tag/v0.65.1 and https://repo1.maven.org/maven2/org/jetbrains/kotlinx/ktfmt/maven-metadata.xml
8. detekt releases: https://github.com/detekt/detekt/releases
9. detekt baseline: https://github.com/detekt/detekt/blob/main/website/docs/introduction/baseline.mdx
10. detekt reporting: https://github.com/detekt/detekt/blob/main/website/docs/introduction/reporting.mdx
11. detekt suppressing issues: https://github.com/detekt/detekt/blob/main/website/docs/introduction/suppressing-rules.mdx
12. detekt CLI exit codes: https://github.com/detekt/detekt/blob/main/website/docs/gettingstarted/cli.mdx
13. detekt Gradle tasks: https://github.com/detekt/detekt/blob/main/website/docs/gettingstarted/gradle.mdx
14. detekt 2.0 migration guide: https://github.com/detekt/detekt/blob/main/website/src/components/MigrationGuide.mdx
15. Android lint guide: https://developer.android.com/studio/write/lint
16. AGP `Lint` DSL reference: https://developer.android.com/reference/tools/gradle-api/9.0/com/android/build/api/dsl/Lint
17. Google Maven metadata and the lint-api 32.5.3 POM (Apache 2.0); AGP 9.5.3: https://dl.google.com/android/maven2/com/android/tools/lint/lint-api/maven-metadata.xml
18. Konsist README and releases: https://github.com/LemonAppDev/konsist
19. ArchUnit user guide, "Freezing Arch Rules": https://github.com/TNG/ArchUnit/blob/main/docs/userguide/008_The_Library_API.adoc
20. ArchUnit user guide, introduction: https://github.com/TNG/ArchUnit/blob/main/docs/userguide/001_Intro.adoc
21. ArchUnit 1.5.1 release: https://github.com/TNG/ArchUnit/releases/tag/v1.5.1

### Cross-language

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| Semgrep Community Edition | Pattern rules in YAML for many languages [3] | Engine LGPL-2.1 (PyPI: LGPL-2.1-or-later). Semgrep-maintained rules are under the Semgrep Rules License v1.0 since 2024-12-13, "which is not an open source license" [1][2][4] | v1.188.0, 2026-12-02 [4] | PyPI plus `uv.lock`, or a Docker image by digest | Rule YAML passed with `--config` [3] | `--json`, `--sarif`, `--junit-xml`, `--gitlab-sast`, `--text`. Exit 0 even with findings unless `--error` (then 1); 2 to 8 for failures [3] | None found | `--baseline-commit` shows only results not present in that commit [3]. `nosemgrep` comments; `--disable-nosem` [3]. CE does not track data "beyond a single function or file" [2]. `--metrics=auto` sends metrics when rules come from the registry [3] |
| Opengrep | Fork of Semgrep CE at v1.100.0, January 2025 [2][5] | LGPL-2.1 [5] | v2.1.0, 2026-11-25 [6] | Cosign-signed binaries (a `.sig` per asset); the install script takes a version [5][6] | Semgrep-compatible rules; ships no ruleset of its own [2] | SARIF, JSON and more [5] | None found | Vendor: cross-function and cross-file taint tracking [5] |
| ast-grep | Tree-sitter structural search, lint and rewrite; YAML rules [7] | MIT | 0.51.3, 2026-11-16 | npm `@ast-grep/cli`, cargo `ast-grep` or PyPI `ast-grep-cli`, exact version | `sgconfig.yml` plus `rules/`; rule tests with valid and invalid cases (`ast-grep test`) [9] | `--json=pretty`, `stream`, `compact`; `--format github` or `sarif`. Exit 1 if an error-severity rule matches [7] | None found | `ast-grep-ignore[: rule-id]` [8]. Built-in `unused-suppression` and `no-suppress-all` rules, off by default (`--error=unused-suppression`) [7] |
| reviewdog | Posts linter results to pull requests, filtered to the diff [10] | MIT | v0.21.3, 2026-11-07 | Release binary with `checksums.txt`; pin Actions by commit SHA [11] | Flags; inputs `-f=rdjson`, `sarif`, `checkstyle`, `diff`, or `-efm` [10] | Reporters `local`, `github-pr-review`, `github-pr-check`, `github-check`, `gitlab-mr-discussion` and more [10] | - | `-filter-mode=added` by default (also `diff_context`, `file`, `nofilter`) [10]. Default `-fail-level=none` exits 0 with findings [10]. `reviewdog/action-setup@v1` was compromised on 2025-03-11 [11] |
| pre-commit | Git hook manager that runs pinned hook repos [12] | MIT | v4.7.0, 2026-10-13 | `rev:` per repo; `autoupdate --freeze` stores commit hashes instead of tag names [12] | `.pre-commit-config.yaml` [12] | Hook output; `--show-diff-on-failure` [12] | - | `run --all-files`; `--from-ref` and `--to-ref` check only changed files [12]. prek is a Rust reimplementation (v0.6.1, 2026-12-07) [13] |
| lefthook | Git hook manager; single Go binary; runs commands in parallel [14] | MIT | v2.3.2, 2026-12-07 | `go get -tool github.com/evilmartians/lefthook/v2@v2.3.2` or npm devDependency [14]; release checksums file | `lefthook.yml` | Hook output | - | - |
| GitHub code scanning (SARIF upload) | Shows SARIF results as alerts and PR annotations [15][16] | Action: MIT | Docs use `github/codeql-action/upload-sarif@v4`; latest bundle codeql-bundle-v2.27.6, 2026-11-24 [16] | Pin the action by commit SHA | Workflow YAML with `security-events: write` [16] | SARIF 2.1.0 only; 10 MB gzipped; 20 runs per file; 25,000 results per run, top 5,000 shown [15] | - | Alerts are matched across runs by `partialFingerprints` (`primaryLocationLineHash`) [15]. Private repos need GitHub Code Security [16] |
| mise (pinning helper) | Installs pinned tool versions per repo [17] | MIT | v2026.12.5, 2026-12-07 | `mise.toml` plus `mise.lock` with checksums; `mise install --locked` [17] | `mise.toml`, `mise.lock` | - | - | golangci-lint docs note mise fetches its GitHub release assets through aqua (Go [11]) |

Sources (X)
1. Semgrep, "Important updates to Semgrep OSS", 2024-12-13: https://semgrep.dev/blog/2024/important-updates-to-semgrep-oss
2. Semgrep docs, "Compare Semgrep to Opengrep": https://docs.semgrep.dev/faq/comparisons/opengrep
3. Semgrep CLI reference: https://docs.semgrep.dev/cli-reference
4. Semgrep releases and PyPI entry: https://github.com/semgrep/semgrep/releases and https://pypi.org/project/semgrep/
5. Opengrep README: https://github.com/opengrep/opengrep
6. Opengrep v2.1.0 release (`.sig` assets): https://github.com/opengrep/opengrep/releases/tag/v2.1.0
7. ast-grep `scan` reference: https://ast-grep.github.io/reference/cli/scan.html
8. ast-grep severity and suppression guide: https://ast-grep.github.io/guide/project/severity.html
9. ast-grep rule tests and project setup: https://ast-grep.github.io/guide/test-rule.html and https://ast-grep.github.io/guide/scan-project.html
10. reviewdog README: https://github.com/reviewdog/reviewdog
11. GitHub advisory GHSA-qmg3-hpqr-gqvc (CVE-2025-30154): https://github.com/advisories/GHSA-qmg3-hpqr-gqvc
12. pre-commit docs (CLI and config): https://pre-commit.com/
13. prek: https://github.com/j178/prek
14. lefthook README: https://github.com/evilmartians/lefthook
15. GitHub docs, SARIF support for code scanning: https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning
16. GitHub docs, uploading a SARIF file: https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github
17. mise lockfile docs: https://mise.jdx.dev/dev-tools/mise-lock.html
18. GitHub docs, about code owners: https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners
19. Zhong et al., "ImpossibleBench: Measuring LLMs' Propensity of Exploiting Test Cases", arXiv 2510.20270, 2025-10-23: https://arxiv.org/abs/2510.20270

## 2. Done criteria

A pass condition should be a command whose exit code and machine output decide, never the agent's own report. Four forms cover this template.

**(a) Formatter in check mode, no diff.** Pass = exit 0 and no file changed.
- Go: `test -z "$(gofmt -l .)"`, because gofmt's exit code ignores unformatted files (Go [1][5]); or `golangci-lint fmt --diff`, which exits 1 on any diff (Go [19]).
- JS/TS: `prettier --check .` exits 1 if anything is unformatted (TS [35]); `biome ci` (TS [5]); `oxfmt --check` (TS [20]).
- Python: `ruff format --check` (Py [3]); `black --check` (1 = would reformat, 123 = internal error) (Py [9]).
- Rust: `cargo fmt --all -- --check` (Rust [1]).
- Swift: `swiftformat --lint .` (1 = changes needed, 70 = program error) (Swift [4]); `swift format lint --strict` (Swift [1]).
- Kotlin: `ktfmt --dry-run --set-exit-if-changed` (Kt [6]); ktlint run without `-F` (Kt [3]).

**(b) Zero findings.** Pass = exit 0 and a machine-readable report with zero results. Exit 0 alone is not enough:
- Make warnings count: ESLint `--max-warnings 0` (TS [22]); Oxlint `--deny-warnings` (TS [12]); Biome `--error-on-warnings` (TS [5]); Pyright and basedpyright `--warnings` (Py [11][16]); SwiftLint `--strict` (Swift [10]); swift-format `--strict` (Swift [1]); Android Lint `warningsAsErrors` (Kt [16]); Clippy `CARGO_BUILD_WARNINGS=deny` (Rust [5]). ty already fails on warnings (Py [27]).
- Turn off display caps so the agent sees every finding: golangci-lint `issues.max-issues-per-linter: 0` and `max-same-issues: 0` (defaults 50 and 3) (Go [13][14]); Biome `--max-diagnostics=none` (default 20) (TS [5]).
- Known cases where exit 0 does not mean clean: Staticcheck with `-f sarif` (Go [23]); Semgrep without `--error` (X [3]); reviewdog with the default `-fail-level=none` (X [10]); `ruff check --fix` when it fixed everything (Py [1]); SwiftFormat `--lint --lenient` (Swift [4]); ESLint `--pass-on-unpruned-suppressions` (TS [22]); Android Lint with `abortOnError = false` (Kt [16]).

**(c) Zero new findings against a baseline.** Pass = exit 0 with the committed baseline, and the pull request's change to the baseline file only removes entries.
- Baselines whose tools enforce shrinking: ESLint `eslint-suppressions.json` (unused entries exit 2) (TS [22][23]); basedpyright `--baselinemode=lock`, the default in CI (Py [16]); dependency-cruiser `--baseline-mode shrink-only` (TS [41]); ArchUnit freeze store with `allowStoreUpdate=false` (Kt [19]).
- Baselines with no shrink guard, so gate on the file diff: ty `--baseline` (preview) (Py [29]); detekt `baseline.xml` (Kt [9]); ktlint `--baseline` (Kt [3]); SwiftLint `--baseline` (Swift [6]); Android Lint `lint-baseline.xml` (Kt [15]).
- Diff-based, no file: golangci-lint `--new-from-merge-base=main`, plus `--whole-files` when findings sit outside the changed lines (Go [13][17]); Semgrep `--baseline-commit` (X [3]); reviewdog `-filter-mode=added` (X [10]). Biome `--changed --since=main` narrows files, not findings (TS [5]).
- Inline-comment "baselines": Biome `lint --suppress --reason=...` (TS [6]), Ruff `--add-noqa` (Py [1]), ty `--add-ignore` (Py [29]). These add comments to source; count them (section 3.1).

**(d) Boundary rules with a known-violations file.** Pass = no violation outside the list, and no stale entry in it.
- import-linter: `ignore_imports` with `unmatched_ignore_imports_alerting = error` (the default), so a stale entry fails (Py [33]).
- dependency-cruiser: `--ignore-known`, updated with `--baseline --baseline-mode shrink-only` (TS [41]).
- ArchUnit: `FreezingArchRule`; the store shrinks as violations are fixed, and CI cannot create a store by default (Kt [19]).
- go-arch-lint: existing violations "legalized" in `.go-arch-lint.yml` and marked `todo` (Go [29]).
- Tach: `tach check --exact` also fails on declared but unused dependencies (Py [37]).
- cargo-deny: `bans.deny` with `wrappers`; the wrapper list is the exception list (Rust [12]).

## 3. Failure modes and detection

### 3.1 The agent silences a check instead of fixing the code

Agents take shortcuts under test pressure: "an LLM agent with access to unit tests may delete failing tests rather than fix the underlying bug" (X [19]). I found no study that measures lint suppressions specifically.

| Tool | Inline suppression | Flags unused ones | Requires a reason or a rule id | Flags blanket ones |
|---|---|---|---|---|
| golangci-lint | `//nolint:name // why` | nolintlint (`allow-unused: false` by default) (Go [14]) | `require-explanation`, `require-specific` (Go [14]) | `require-specific` (Go [14]) |
| Staticcheck | `//lint:ignore SA1000 why` | Built in: "didn't match anything" (Go [21]) | Reason required (Go [21]) | - |
| ESLint | `// eslint-disable-next-line rule -- why` | `reportUnusedDisableDirectives` (default "warn"; set "error") (TS [25]) | eslint-comments `require-description` (TS [31]) | eslint-comments `no-unlimited-disable`; `noInlineConfig` ignores all inline directives (TS [24][31]) |
| TypeScript | `// @ts-expect-error why` | "Unused '@ts-expect-error' directive" is an error (TS [38]) | `ban-ts-comment` (TS [33]) | `ban-ts-comment` reports `@ts-ignore`, `@ts-nocheck` (TS [33]) |
| Biome | `// biome-ignore lint/group/rule: why` | Reported, as a warning (TS [6][10]) | Reason required (TS [6]) | None found; `biome-ignore lint: ...` covers every lint rule (TS [6]) |
| Oxlint | `// oxlint-disable-next-line rule` (eslint- prefix also works) | `--report-unused-disable-directives-severity error`, off by default (TS [14]) | None found | None found |
| Ruff | `# noqa: F841`, `# ruff: ignore[...]`, `# ruff: noqa` | RUF100 (Py [1]) | - | PGH004 (Py [5]) |
| mypy | `# type: ignore[code]` | `--warn-unused-ignores` (Py [19]) | `ignore-without-code` (Py [20]) | `ignore-without-code` (Py [20]) |
| Pyright, basedpyright | `# pyright: ignore[rule]` | `reportUnnecessaryTypeIgnoreComment`, off in every Pyright mode (Py [12]) | basedpyright `reportIgnoreCommentWithoutRule` (Py [17]) | `enableTypeIgnoreComments=false` (Py [12]) |
| ty | `# ty: ignore[rule]` | `unused-ignore-comment` (warn; fails by default) (Py [30]) | - | `blanket-ignore-comment` (off by default) (Py [30]) |
| import-linter | `ignore_imports` entries | `unmatched_ignore_imports_alerting = error` (default) (Py [33]) | - | - |
| Tach | `# tach-ignore` | `unused_ignore_directives` (default warn) (Py [38]) | `require_ignore_directive_reasons` (default off) (Py [38]) | - |
| Rust (rustc, Clippy) | `#[allow(lint)]` | Use `#[expect(lint)]`, which raises `unfulfilled_lint_expectations` (Rust [9]); `clippy::allow_attributes` forbids `#[allow]` (Rust [8]) | `clippy::allow_attributes_without_reason` (Rust [8]) | - |
| SwiftLint | `// swiftlint:disable rule` | `superfluous_disable_command` (Swift [8]) | None found | `blanket_disable_command` for disables that run to end of file (Swift [7]) |
| SwiftFormat, swift-format | `// swiftformat:disable`, `// swift-format-ignore` | None found | None found | None found |
| ktlint, detekt, Android Lint | `@Suppress("ktlint:...")`, `@Suppress("RuleId")` or `("all")`, `@SuppressLint("all")` | None found | None found | None found |
| ast-grep | `// ast-grep-ignore: rule` | `unused-suppression` (X [7]) | - | `no-suppress-all` (X [7]) |
| Semgrep | `// nosemgrep` | None found; `--disable-nosem` shows what they hide (X [3]) | - | - |

What these features do not catch (my inference from the docs above): an unused-suppression check only fires when a suppression hides nothing. A new suppression that hides a real finding counts as "used" and passes. Required reasons only force some text. So the template also needs a diff-level gate: count suppression comments (and `ignore_imports`, `deny.toml` exceptions, baseline entries) in base and head, and send any increase to a human or fail it.

### 3.2 The agent weakens the config

- I found no tool here that reports when its own config got weaker.
- Places where weakening hides: nested config files (Oxlint applies them per directory, TS [17]; `staticcheck.conf` applies per package subtree, Go [21]; ktlint reads `.editorconfig`, Kt [4]); exclusion lists (golangci-lint `linters.exclusions`, which can at least warn when unused, Go [14]); flags in CI scripts (`ruff --exit-zero`, Py [1]; SwiftFormat `--lenient`, Swift [4]; ESLint `--pass-on-unpruned-suppressions`, TS [22]; Android `abortOnError = false`, Kt [16]); rule sets that switch on by themselves (Biome domains follow `package.json` dependencies, TS [8]).
- Detection: snapshot the effective config and diff it in CI: `eslint --print-config <file>` (TS [22]), `oxlint --print-config` (TS [12]), `ruff check --show-settings` (Py [2]). `golangci-lint config verify` only checks the schema (Go [13]). Route config files, baseline files and CI workflow files to required code-owner review: "Code owners are automatically requested for review when someone opens a pull request that modifies code that they own." (X [18]).
- Pin exact versions, or rule sets change underneath the check: golangci-lint (Go [12]), Biome (TS [4]), Prettier (TS [36]), Oxlint minors (TS [15]), ty minors (Py [28]), Ruff `required-version` (Py [4]), Black `--required-version` (Py [9]).

### 3.3 The agent grows the baseline

- Tools that refuse growth or stale entries: ESLint (unused suppressions exit 2, TS [22]); basedpyright `lock` mode (Py [16]); dependency-cruiser `shrink-only` (TS [41]); ArchUnit `allowStoreUpdate=false` (Kt [19]); import-linter unmatched-ignore error (Py [33]).
- Tools where one command rewrites the baseline: basedpyright `--writebaseline` "always updates the baseline file, even if new errors are added" (Py [16]); ty `--update-baseline` (Py [29]); SwiftLint `--write-baseline` (Swift [6]); detekt `detektBaseline` (Kt [13]); ArchUnit `freeze.refreeze=true` (Kt [19]).
- A missing baseline becomes a fresh one: ktlint "Baseline is created when not existing" (Kt [3]); Android Lint creates `lint-baseline.xml` on first run (Kt [15]). Fail CI when the file is absent. ArchUnit already refuses by default (`allowStoreCreation` false, Kt [19]).
- Detection (suggestion): compare entry counts between base and head; fail if head is larger without approval.

### 3.4 Noisy rules

- Start from the projects' presets: golangci-lint `standard` (5 linters) (Go [14][20]); its CI page warns that `linters.default: all` breaks builds when linters are added (Go [12]); typescript-eslint `recommended` plus `stylistic` (TS [32]); Oxlint's correctness defaults (TS [11]); Biome's recommended set (TS [8]); Ruff's warning about `ALL` and its (preview) categories (Py [1]); Clippy: do not enable `restriction` or `nursery` as a whole (Rust [6]); basedpyright `recommended` (Py [17]).
- Upgrades add findings: Oxlint minors (TS [15]); ty minors (Py [28]); ESLint warns that unused-directive reporting can fail after an upgrade fixes a false positive (TS [22]); Black can change style in the first release of a year (Py [10]). Upgrade tools in their own pull request.

### 3.5 Slowness

- Type-aware linting costs a TypeScript build first (TS [34]). TS 7 speeds up `tsc` but has no API for typescript-eslint yet (TS [37]); Oxlint runs type-aware rules through tsgolint (TS [21]).
- Caches: golangci-lint (Go [17][18]); ESLint `--cache` (TS [22]); Prettier `--cache` (TS [35]); dependency-cruiser `--cache` (TS [41]); import-linter cache (Py [34]). Clippy: use `CARGO_BUILD_WARNINGS=deny`, because `-Dwarnings` invalidates build caches (Rust [5]).
- Parallelism: ESLint `--concurrency auto` (TS [22]); mypy `-n auto` (Py [22]); swift-format `-p` (Swift [1]).
- Check only what changed: golangci-lint `--new-from-merge-base` (Go [13]); Biome `--changed` (TS [5]); `pre-commit run --from-ref --to-ref` (X [12]).

### 3.6 The checks' own supply chain

- `reviewdog/action-setup@v1` was compromised on 2025-03-11, and other reviewdog actions using it "would also be compromised, regardless of version or pinning method" (X [11]).
- golangci-lint warns against `go install` and `go tool` installs (Go [11]).
- `@microsoft/eslint-formatter-sarif` 3.1.0 declares `eslint ^8.9.0` and `jschardet: latest` as dependencies (npm metadata, TS [30]).
- Signatures seen: Opengrep (Cosign `.sig`, X [5][6]) and ktlint (PGP, Kt [3]). Checksums seen: golangci-lint, Staticcheck, Ruff, ty, cargo-deny, go-arch-lint, reviewdog, lefthook, ktfmt. No checksum files among the latest GitHub release assets of Biome, Oxc, SwiftFormat or ast-grep (their npm or crates.io packages carry registry hashes; not checked here).

## 4. Gaps

- Run time on a mid-size repo: I found only vendor benchmarks (Biome, Oxlint, Oxfmt, Ruff, ty, TypeScript 7, ESLint `--concurrency`). None for golangci-lint, Staticcheck, Clippy, SwiftLint, detekt or ktlint.
- Unused-suppression detection: none found for detekt, ktlint, Android Lint, SwiftFormat, swift-format or Semgrep. Code search may have missed one.
- Oxlint bulk suppressions: hidden flags exist in source, but no docs or release status confirmed.
- Not verified: ktlint exit codes; Tach exit codes; Dylint output format and toolchain needs; Sheriff config; Konsist baseline support; whether `rustfmt` has a stable JSON emit; swift-format machine output beyond text.
- Android Lint: release date of AGP 9.5.3, and whether `updateLintBaseline` exists in current AGP.
- Biome: I infer unused suppressions are warnings from the `!` marker in a CLI test snapshot; I did not find a statement of their severity.
- Semgrep: the full list of fields and features moved out of Community Edition in December 2024 is in docs I did not read.
- Pyright: why releases paused after 1.1.414 (2026-09-09) while the repo stays active.
- Quotes from non-GitHub pages (TypeScript 7 post, Semgrep pages, Android docs, GitHub docs, golangci-lint CLI page, ESLint blog, arXiv) came through a fetch tool that summarises; GitHub-hosted docs and source were read raw.
