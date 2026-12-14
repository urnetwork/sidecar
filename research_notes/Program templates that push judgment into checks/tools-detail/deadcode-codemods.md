# Tools for templates 1 and 5: dead code, legacy APIs and codemods ("deadcode-codemods")

Researched 2026-12-08. Versions, dates and licences come from the GitHub API (`repos/OWNER/REPO`, `releases/latest`, tags), the Go module proxy, npm, PyPI, crates.io, Maven Central and the Gradle Plugin Portal, all read that day. Every other fact comes from the project's own docs or source. Nothing was installed or run. The quotes behind each row are in `notes-folder/Program templates that push judgment into checks/evidence-tools-deadcode-codemods.md`.

Conventions:

- **Vendor** marks a claim a maker published about its own product. **Maintainer benchmark** marks numbers an open-source maintainer published about their own tool.
- **Source-read** marks a fact I took from source code because the docs don't say it.
- **Inference** marks my own conclusion from the cited facts.
- **Not checked** means I did not verify it.
- Sources are numbered per table.

---

## 0. Read this first

1. **Go `go fix` is new.** Go 1.26 (Feb 2026) rewrote `go fix` as "the home of Go's modernizers" plus a source-level inliner driven by `//go:fix inline`. `go fix -diff` changes nothing and exits non-zero when it would edit code, so it is a ready-made legacy-API gate. Go 1.25 shipped no `go fix` change. Go 1.27 (Aug 2026) added four modernizers and dropped one. (Part 2, Go.)
2. **Go gates that look green when they are not.** `deadcode` exits 0 even when it finds dead code (source-read), so gate on its `-json` output. staticcheck exits 0 with `-f sarif`. U1000 treats every exported name as used, so it never finds unused exports. golangci-lint hides findings past 50 per linter by default.
3. **Cargo 1.100 (2026-11-12) has a built-in `cargo::unused_dependencies` lint** (warn by default). It never checks dev-dependencies. cargo-shear covers those, and its README compares the two. cargo-machete's `--fix` also deletes its false positives.
4. **TypeScript 7.0 (2026-07-08) ships no compiler API.** typescript-eslint 8.75 (which includes `no-deprecated`) declares `typescript <6.1.0`, and ts-morph 28 is built on TS 6.0, so type-aware lint and codemods need TS 6 kept for tooling. knip v6 parses with oxc and does not depend on `typescript`. ts-prune is in maintenance mode (last npm release 2021), and tsr is archived.
5. **Periphery (Swift) went commercial.** The open-source repo is archived (3.8.0, MIT, still usable). Periphery Pro is in a free open beta and stays free for "small indie and hobby projects" and open source; pricing is unpublished. The open-source baseline never shrinks: writing it unions the old entries (source-read). Pro's baseline prunes stale entries.
6. **OpenRewrite releases left Maven Central** around August 2026. Central stops at rewrite 8.90.4; GitHub is at v8.129.2. New releases come from the Code Genome Project repository, which "requires authentication", and its MSAL and proprietary recipes are "available to customers only". The core and the Java and Kotlin parsers are Apache-2.0. The most-used recipe modules (`rewrite-static-analysis`, `rewrite-migrate-java`, `rewrite-spring`) are Moderne Source Available.
7. **Licence and privacy surprises:** golangci-lint is GPL-3.0, and Python's `deadcode` is AGPL-3.0. Semgrep's own rules are under a non-OSI licence. Its LGPL fork Opengrep ships Cosign-signed binaries. The Codemod CLI sends telemetry by default.
8. **Shrink-only baselines exist natively in only a few places:** ESLint bulk suppressions fail the run when a suppression is no longer needed. knip can fail on "Remove from knip.json → ignore…" hints. cargo-shear and cargo-machete report stale ignores, and Rust `#[expect]` reports unfulfilled expectations. staticcheck, golangci-lint `nolintlint`, Ruff `RUF100`, ast-grep `unused-suppression` and SwiftLint `superfluous_disable_command` all report suppressions that suppress nothing. Everything else (vulture whitelists, detekt `baseline.xml`, SwiftLint and Periphery open-source baselines) needs a wrapper check that the count did not grow (inference).
9. **Archived or inactive:** Bowler, tsr, `openrewrite/rewrite-kotlin` (merged into the main repo), the Periphery open-source repo. Comby has had no release since 2022-06. ts-unused-exports has had no push since 2024-11. GritQL now lives in the Biome organisation.
10. **Public-API deletion guards exist for every language:** cargo-semver-checks (exit 100), `gorelease` (experimental), API Extractor reports, `griffe check`, the Kotlin Gradle plugin's `checkKotlinAbi` (experimental opt-in), and `swift package diagnose-api-breaking-changes`.

---

## Part 1: Unused code and dependencies

### 1.1 Go

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| deadcode | Functions unreachable from any `main`, found by Rapid Type Analysis; exported functions included [1] | BSD-3-Clause [2] | Ships in `golang.org/x/tools` v0.53.0, 2026-11-17 [3] | `go get -tool golang.org/x/tools/cmd/deadcode@v0.53.0` adds a `tool` line; go.sum holds hashes. Tool requirements join the module's version selection [4] | None. Flags: `-test`, `-tags`, `-filter`, `-generated` [1] | `-json` (packages with dead funcs: name, position, `Generated`, `Marker`), `-f` Go template, `-whylive=F` (call path to F) [1]. Exits 0 even when dead code is found (source-read) [5] | None published [6] | Only `main` packages are roots, so a library needs `-test` [1]. One GOOS/GOARCH/tags set per run [1]. `//go:linkname` targets can be false positives; reflection is handled soundly [1][6]. "Some judgement is required" [1] |
| staticcheck `U1000` | Unused code inside each package [7] | MIT [8] | 2026.2.2, 2026-10-12 [8] | `go install honnef.co/go/tools/cmd/staticcheck@2026.2.2` [9] or a `tool` line [4]. Release archives ship `.sha256` files [8] | `staticcheck.conf` (TOML, per subtree). `//lint:ignore U1000 <reason>` (reason required), `//lint:file-ignore` [10] | `-f text`, `stylish`, `json` (one object per line), `sarif` [11][12]. Exit 1 on findings, but 0 with `-f sarif` (source-read) [12] | None published | "Exported package-level declarations are treated as used, even in main packages", so it never finds unused exports [7]. An unneeded line `//lint:ignore` is itself reported; file-level ones are not [10] |
| unparam | Unused parameters and results; parameters that always get the same value [13] | BSD-3-Clause [2] | No tags. Newest pseudo-version v0.0.0-20261102141913-394cd0a56cd5 (2026-11-02) [14] | `go install mvdan.cc/unparam@<pseudo-version>`, a `tool` line, or inside golangci-lint [4][15] | Flags: `-tests`, `-exported` [16] | Text `file:line:col: message` only. Exit 1 if it warns (source-read) [16] | None published | Skips exported funcs (unless `-exported`), funcs that may satisfy an interface or func type, stubs, build-tag variants and linkname [13]. "False positives can still occur by design" [13]. golangci-lint warns that `check-exported` gives false positives in editors [15] |
| gopls `unusedfunc`, `unusedparams` | Editor-time unused unexported funcs, methods, types, vars, consts and fields [17] | BSD-3-Clause [2] | gopls v0.24.0, 2026-10-15 [18] | Editor. The `gopls` CLI is "experimental and subject to change" [19] | gopls settings | LSP diagnostics | n/a | "not as precise as" deadcode, but near real time [17]. Skips the standard library. Linkname, assembly and unselected build tags cause false positives [17] |
| golangci-lint | Runs `unused` (staticcheck), `unparam` and many others; can report only new issues [20] | GPL-3.0 [21] | v2.15.0, 2026-10-16 [21] | Install script with an exact version; release has `checksums.txt` and SBOMs [21][22]. Docs: `go install` and the `tool` directive "aren't guaranteed to work" [22] | `.golangci.yml` [15] | `--output.json.path`, `--output.sarif.path`, checkstyle, junit-xml and others. `--issues-exit-code` (default 1) [20] | None published | `--new-from-merge-base` and `--new-from-rev` give a git-based baseline [20]. Defaults hide findings: 50 per linter, 3 with the same text; set both to 0 [20]. `nolintlint` with `allow-unused: false` fails stale `//nolint` [15] |
| `go mod tidy -diff` | Removes unused module requirements. `-diff` edits nothing and exits non-zero if go.mod or go.sum would change [23] | BSD-3-Clause [2] | Go 1.27.5 and 1.26.12 are current [24] | `go` and `toolchain` lines in go.mod [25] | go.mod | Unified diff plus exit code [23] | n/a | — |

Sources:
1. deadcode documentation (doc.go): https://github.com/golang/tools/blob/master/cmd/deadcode/doc.go
2. GitHub API licence fields, read 2026-12-08: https://github.com/golang/tools, https://github.com/mvdan/unparam, https://github.com/golang/go
3. Go module proxy, `golang.org/x/tools@latest` = v0.53.0, 2026-11-17: https://proxy.golang.org/golang.org/x/tools/@latest
4. "Managing dependencies", tools section: https://go.dev/doc/modules/managing-dependencies#tools
5. deadcode source; `main` ends by printing and has no exit status for findings: https://github.com/golang/tools/blob/master/cmd/deadcode/deadcode.go
6. "Finding unreachable functions with deadcode", 12 Dec 2023: https://go.dev/blog/deadcode
7. U1000 documentation text in source: https://github.com/dominikh/go-tools/blob/master/unused/unused.go
8. staticcheck 2026.2.2 release and assets: https://github.com/dominikh/go-tools/releases/tag/2026.2.2
9. https://staticcheck.dev/docs/getting-started/
10. https://staticcheck.dev/docs/configuration/
11. https://staticcheck.dev/docs/running-staticcheck/cli/formatters/
12. staticcheck CLI source (formatters, exit status): https://github.com/dominikh/go-tools/blob/master/lintcmd/cmd.go
13. unparam README: https://github.com/mvdan/unparam
14. https://proxy.golang.org/mvdan.cc/unparam/@latest
15. golangci-lint reference config: https://github.com/golangci/golangci-lint/blob/HEAD/.golangci.reference.yml
16. unparam main.go: https://github.com/mvdan/unparam/blob/HEAD/main.go
17. gopls analyzers: https://github.com/golang/tools/blob/master/gopls/doc/analyzers.md
18. https://github.com/golang/tools/releases/tag/gopls%2Fv0.24.0
19. https://github.com/golang/tools/blob/master/gopls/doc/command-line.md
20. https://golangci-lint.run/docs/configuration/cli/
21. https://github.com/golangci/golangci-lint/releases/tag/v2.15.0
22. https://golangci-lint.run/docs/welcome/install/local/
23. `go help mod tidy` text in https://github.com/golang/go/blob/release-branch.go1.27/src/cmd/go/alldocs.go
24. https://go.dev/dl/?mode=json
25. https://go.dev/doc/toolchain

### 1.2 TypeScript and JavaScript

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| knip | Unused files, exports, types, enum and namespace members, dependencies and binaries; unlisted dependencies [1][2] | ISC [3] | 6.54.0, 2026-12-08 [3] | npm devDependency, pinned by the lockfile. v6 needs Node 20.19.0 or newer [4] | `knip.json`, `knip.jsonc`, `.knip.json`, `.knip.jsonc`, `knip.ts`, `knip.js`, `knip.config.ts`, `knip.config.js`, or `package.json` key `knip`. Schema `https://unpkg.com/knip@6/schema.json` [5] | `--reporter` json, sarif, codeclimate, github-actions, markdown, codeowners, compact, disclosure, symbols (default). Exit 0 clean, 1 findings, 2 bad input or crash. `--max-issues` (default 0). `--max-show-issues` limits display only [1] | Maintainer benchmark, v5.88 → v6.0: sentry 11.0 → 4.0 s, astro 4.0 → 2.0 s, TypeScript repo 3.7 → 0.9 s [6]. `--cache`: reruns "10-40% faster" [1] | v6 parses with oxc-parser, not the TypeScript API [6][3]. Framework plugins supply entry points. Dynamic import specifiers are not resolved [7]. `--production` (`pattern!`) and `--strict` [8]. Unused exports of entry files are not reported unless `includeEntryExports` [9]. JSDoc `@public` hides an export; `@internal` is reported in production mode [10] |
| ts-prune | Unused exports, from tsconfig [11] | MIT [3] | npm 0.10.3, 2021-12-12 [3]. 2025 README: "now in maintenance mode", recommends knip [12]. Main branch reworked to 0.11.0 in 2026-09, not published [11][3] | npm devDependency | `.ts-prunerc*` or `package.json` key `ts-prune` [11] | Text `file:line - name`. `-e` exits 1 on findings [11] | None published | Do not adopt; use knip [12]. npm 0.10.3 depends on ts-morph ^13 [3] |
| ts-unused-exports | Unused exported symbols; files whose exports are all unused [13] | MIT [3] | 11.0.1, 2024-11-25; no push since 2024-11 [3] | npm devDependency. Imports the TypeScript API (peer `typescript >=3.8.3`) [3] | CLI flags. `// ts-unused-exports:disable-next-line` [13] | Text. `--exitWithCount`, `--maxIssues=n` [13] | None published | Low activity. Needs a TS 6 install, since TS 7.0 ships no API [14] (inference) |
| TypeScript `noUnusedLocals`, `noUnusedParameters` | Compile errors for unused locals and parameters (not exports) [15] | Apache-2.0 [3] | npm `latest` = 7.0.2 (2026-07-08); 6.0.2 (2026-03-23); 7.1 in beta and rc [3] | npm devDependency | `tsconfig.json` | tsc diagnostics, non-zero exit (not checked for TS 7) | n/a | Parameters starting with `_` are exempt [15]. TS 7.0 "does not ship with an API"; `@typescript/typescript6` keeps the 6.0 API for tools [14] |
| ESLint bulk suppressions | Baseline for any ESLint rule: old violations recorded, new ones fail [16] | MIT [3] | ESLint 10.16.0 (npm latest); feature since 9.24.0, 2025-04-04 [3][17] | npm devDependency | `eslint-suppressions.json`, committed [16] | ESLint formatters (`--format json`). Non-zero exit when a recorded suppression no longer occurs, unless `--pass-on-unpruned-suppressions` [16] | n/a | `--suppress-all`, `--suppress-rule`, `--prune-suppressions` [16]. Unused `eslint-disable` comments are reported, default `"warn"` [18] |
| tsr (TypeScript Remove) | Removed unused code from TS projects [3] | Apache-2.0 [19] | Archived; last 1.3.4, 2025-01-08 [19][3] | — | — | — | — | Do not adopt [19] |

Sources:
1. knip CLI reference: https://knip.dev/reference/cli
2. https://github.com/webpro-nl/knip (GitHub description)
3. npm registry metadata (version, publish time, licence, dependencies, dist-tags), read 2026-12-08: https://registry.npmjs.org/knip, https://registry.npmjs.org/ts-prune, https://registry.npmjs.org/ts-unused-exports, https://registry.npmjs.org/typescript, https://registry.npmjs.org/eslint, https://registry.npmjs.org/tsr
4. knip 6.0.0 release notes: https://github.com/webpro-nl/knip/releases/tag/knip%406.0.0
5. https://knip.dev/overview/configuration
6. "Announcing Knip v6": https://knip.dev/blog/knip-v6
7. https://knip.dev/guides/handling-issues
8. https://knip.dev/features/production-mode
9. https://knip.dev/reference/configuration
10. https://knip.dev/reference/jsdoc-tsdoc-tags
11. ts-prune README and package.json on main: https://github.com/nadeesha/ts-prune
12. ts-prune README before the 2026 rework: https://github.com/nadeesha/ts-prune/blob/1e3c510b7c22745d838b89aab8eff177c158babf/README.md
13. https://github.com/pzavolinsky/ts-unused-exports
14. "Announcing TypeScript 7.0", 2026-07-08: https://devblogs.microsoft.com/typescript/announcing-typescript-7-0/
15. https://www.typescriptlang.org/tsconfig/#noUnusedLocals
16. https://eslint.org/docs/latest/use/suppressions
17. https://eslint.org/blog/2025/04/eslint-v9.24.0-released/
18. https://eslint.org/docs/latest/use/configure/rules#report-unused-eslint-disable-comments
19. https://github.com/line/tsr (GitHub API: archived, Apache-2.0, last push 2025-10-23)

### 1.3 Python

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| vulture | Unused functions, classes, methods, attributes, variables and imports, plus unreachable code, each with a 60–100% confidence [1] | MIT [2] | 2.16, 2026-03-25 [2] | PyPI dev dependency, locked (for example in `uv.lock`) | `[tool.vulture]` in pyproject.toml (`paths`, `min_confidence`, `make_whitelist` and others). Whitelist `.py` file from `--make-whitelist` [1] | Text only, `file:line: message (NN% confidence)`; no JSON option (source-read) [3]. Exit 0 none, 1 bad input, 2 bad arguments, 3 dead code found [1] | None published (README: "fast") [1] | "likely to miss some dead code", and implicitly called code "may be reported as unused" [1]. `--ignore-names`, `--ignore-decorators "@app.route"`. Whitelists are preferred: they are syntax-checked and can be run to prove the names still exist [1]. `--min-confidence 100` reports only certain cases [1] |
| deptry | Dependency issues: DEP001 missing, DEP002 unused, DEP003 transitive, DEP004 dev dependency in production code, DEP005 standard-library module listed [4] | MIT [2] | 0.25.1, 2026-03-18. Repo moved to `osprey-oss/deptry` [2] | PyPI dev dependency | `[tool.deptry]`: `ignore`, `per_rule_ignores`, `exclude`, `package_module_name_map`, `known_first_party` [5] | `--json-output FILE` [5]. Exit 1 on any violation (source-read) [6] | None published | Dynamic imports are seen only with a string literal argument [5]. Package names that differ from module names cause unused and missing reports; fix with `package_module_name_map` [5]. Inline ignores work only for DEP001, DEP003, DEP004 [5] |
| Ruff `F401`, `F841`, `RUF100` | Unused imports and variables; `RUF100` flags `noqa` comments that suppress nothing [7][8] | MIT [2] | 0.17.6, 2026-11-19 [2] | PyPI dev dependency. `required-version` in config makes any other version exit with an error [9]. Release binaries ship `.sha256` [10] | `[tool.ruff]` in pyproject.toml, or `ruff.toml` | `--output-format` concise, full, json, json-lines, junit, grouped, github, gitlab, pylint, rdjson, azure, sarif (source-read) [11]. Exit 0 clean, 1 findings, 2 abnormal [7] | Vendor: "10-100x faster than existing linters" [12] | F401's fix is safe except in `__init__.py` [8]. `--add-noqa` adds a suppression to every finding: a mass-silencing switch the program should block (inference) [7] |
| autoflake | Removes unused imports and variables [13] | MIT [2] | 2.4.0, 2026-08-22 [2] | PyPI | `[tool.autoflake]` in pyproject.toml, or `setup.cfg` [13] | `--check` and `--check-diff` return an error code if changes are needed [13] | None published | By default removes only unused standard-library imports, since others "may have side effects" [13]. Overlaps Ruff F401 |
| deadcode (albertas) | Unused-code finder with `--fix` and `--dry` [14] | AGPL-3.0 [14] | 2.7.0, 2026-11-16 [2] | PyPI | pyproject.toml; `# noqa: DCxx` comments [14] | Exit 1 if dead code found, 2 bad usage. A `--fix` run exits 1, the next clean run 0 [14] | None published | AGPL: get a licence review before vendoring or redistributing (inference) |

Sources:
1. vulture README: https://github.com/jendrikseipp/vulture
2. PyPI JSON API, read 2026-12-08 (for example https://pypi.org/pypi/vulture/json); GitHub API for licences and repo moves
3. vulture CLI options: https://github.com/jendrikseipp/vulture/blob/HEAD/vulture/config.py
4. https://deptry.com/rules-violations/
5. https://deptry.com/usage/
6. https://github.com/osprey-oss/deptry/blob/HEAD/python/deptry/core.py
7. https://docs.astral.sh/ruff/linter/
8. https://docs.astral.sh/ruff/rules/unused-import/
9. `required-version` option text in source: https://github.com/astral-sh/ruff/blob/HEAD/crates/ruff_workspace/src/options.rs
10. https://github.com/astral-sh/ruff/releases/tag/0.17.6
11. `OutputFormat` enum: https://github.com/astral-sh/ruff/blob/HEAD/crates/ruff_linter/src/settings/types.rs
12. Ruff README: https://github.com/astral-sh/ruff
13. autoflake README: https://github.com/PyCQA/autoflake
14. deadcode README and licence: https://github.com/albertas/deadcode

### 1.4 Rust

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| rustc `dead_code`, `unused_*`, `unreachable_pub` | Compiler lints. `dead_code` covers "unused, unexported items"; `unreachable_pub` flags `pub` items other crates cannot reach [1][2] | Apache-2.0 (GitHub detection for rust-lang/rust) [3] | Rust 1.100.1, 2026-11-27 [3] | `rust-toolchain.toml` | `[lints.rust]` in Cargo.toml (MSRV 1.74) [4]. `#[expect(lint, reason = "...")]` since 1.81 [5][6] | `cargo check --message-format=json`: one JSON object per line, warnings as `"compiler-message"` [7] | n/a | `unreachable_pub` is allow-by-default [2]. Public items of a library are not dead to `dead_code` (inference from "unexported"). An `#[expect]` that stops firing raises `unfulfilled_lint_expectations` [5] |
| Cargo `unused_dependencies` lint | Built-in check for dependencies no built target uses [8] | Apache-2.0 (GitHub detection for rust-lang/cargo) [3] | Stable since Cargo 1.100, 2026-11-12 [9] | Toolchain | `[lints.cargo]`; default `warn` [8] | Cargo diagnostics (JSON form not checked) | n/a | Checks only the tables of the targets being built. Dev-dependencies are never checked. False positives when a dependency only switches on a feature of a transitive one [8][10] |
| cargo-machete | Unused dependencies by searching the source text: "fast (yet imprecise)" [11] | MIT [12] | v0.10.1, 2026-11-15 (crates.io 2026-11-16) [12] | `cargo install cargo-machete --version 0.10.1` (Cargo uses the package's own lockfile by default) [11][13]. Release has `.sha256` files [12] | `[package.metadata.cargo-machete]` `ignored = [...]` and a `renamed` table; workspace variants [11] | `--json`. Exit 0 none, 1 found, 2 error [11] | None published | `--fix` removes "all dependencies flagged … including false positives" (source-read) [14]. Warns "was marked as ignored, but is actually used!" (source-read) [15]. `--with-metadata` is more accurate but "may modify your Cargo.lock files" [15] |
| cargo-shear | Unused and misplaced dependencies by parsing source; unlinked and empty files [16] | MIT [12] | v1.14.1, 2026-11-13. "considered feature-complete" [12][16] | `cargo binstall cargo-shear`, `cargo install cargo-shear --locked`, or brew [16] | `[package.metadata.cargo-shear]` `ignored`, `ignored-paths`; workspace variants [16] | `--format=json`. Exit 0 none, 1 issues (or fixed), 2 error. `--deny-warnings` [16] | None published | Checks dev-dependencies, which Cargo's lint skips [16]. Misses macro-generated uses unless `--expand` (nightly, slower) [16]. Reports an ignore that suppresses nothing as redundant [16] |
| cargo-udeps | Unused dependencies from compiler output [17] | MIT OR Apache-2.0 [12] | v0.1.61, 2026-04-29 [12] | `cargo install cargo-udeps --locked`; runs on nightly [17] | `[package.metadata.cargo-udeps.ignore]` [17] | `--output human` or `json`. Non-zero exit on findings (source-read) [18] | None published | Needs nightly and a full build [17] |

Sources:
1. https://doc.rust-lang.org/rustc/lints/listing/warn-by-default.html
2. https://doc.rust-lang.org/rustc/lints/listing/allowed-by-default.html
3. GitHub API: https://github.com/rust-lang/rust/releases (1.100.1, 2026-11-27), licence fields of rust-lang/rust and rust-lang/cargo
4. https://doc.rust-lang.org/cargo/reference/manifest.html#the-lints-section
5. https://doc.rust-lang.org/reference/attributes/diagnostics.html
6. "Announcing Rust 1.81.0": https://blog.rust-lang.org/2024/09/05/Rust-1.81.0/
7. https://doc.rust-lang.org/cargo/reference/external-tools.html
8. https://doc.rust-lang.org/cargo/reference/lints.html
9. Cargo changelog, Cargo 1.100: https://doc.rust-lang.org/nightly/cargo/CHANGELOG.html
10. "Announcing Rust 1.100.0": https://blog.rust-lang.org/2026/11/12/Rust-1.100.0/
11. cargo-machete README: https://github.com/bnjbvr/cargo-machete
12. GitHub API and crates.io API (https://crates.io/api/v1/crates/cargo-machete and the others), read 2026-12-08
13. https://doc.rust-lang.org/cargo/commands/cargo-install.html
14. https://github.com/bnjbvr/cargo-machete/blob/HEAD/src/main.rs
15. https://github.com/bnjbvr/cargo-machete/blob/HEAD/src/printers/stdout.rs
16. cargo-shear README: https://github.com/Boshen/cargo-shear
17. cargo-udeps README: https://github.com/est31/cargo-udeps
18. https://github.com/est31/cargo-udeps/blob/HEAD/src/lib.rs

### 1.5 Swift

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| Periphery 3.8.0 (open source) | Unused declarations, parameters, protocols, assign-only properties, redundant `public`, unused imports [1] | MIT [2] | 3.8.0, 2026-07-25. Repo archived: Periphery "has transitioned from an open-source project to a commercial product" [1][2] | `brew install periphery`, `mint install peripheryapp/periphery`, Bazel `bazel_dep`. Release has an `.artifactbundle.zip` [1][2] | `.periphery.yml` (copy it from `--verbose` output) [1] | `--format` xcode, csv, json, checkstyle, codeclimate, github-actions, github-markdown, gitlab-codequality (source-read) [3]. `--strict` exits non-zero on findings [4] | None published | Builds the project to read the index store [1]. `--baseline` and `--write-baseline` key entries by USR. Writing a baseline unions the old one, so stale entries never drop (source-read) [4]. False-positive switches: `--retain-public`, `--retain-objc-accessible`, `--retain-codable-properties`, `--external-test-case-classes` [1]. `// periphery:ignore` comments [1]. Linux: SwiftPM only [1] |
| Periphery Pro | Commercial successor | Commercial. Free for "Small indie and hobby projects" and open source; free licence during the open beta [5] | 1.0.0.beta.11, 2026-11-06 [6] | `brew install periphery-pro/tap/periphery-cli`; Bazel `rules_periphery` (you supply the `sha256`). No published checksums or signatures [7] | Not checked | `--format agent-prompt` lists results "in the order they can be removed without breaking the build" [6] | Vendor: "Up to 3× reduction in scan time" [5] | Baseline updates "automatically prune stale entries" (beta.10) [6]. Bazel `scan_test` fails `bazel test` on unused code [5]. Pricing not published [5] |
| SwiftLint `unused_declaration`, `unused_import` | Analyzer rules on the type-checked AST [8][9] | MIT [2] | 0.65.1, 2026-08-21 [2] | brew or other channels (not checked) | `.swiftlint.yml`: `analyzer_rules`, `baseline`, `write_baseline` [8] | `reporter`: json, sarif, checkstyle, codeclimate, junit, github-actions-logging, gitlab and others [8] | "Analyzer rules tend to be considerably slower than lint rules" [8] | Needs `swiftlint analyze --compiler-log-path` from a clean build [8]. `superfluous_disable_command` flags disables that suppress nothing [10] |

Sources:
1. Periphery README (archived repo): https://github.com/peripheryapp/periphery
2. GitHub API, read 2026-12-08 (peripheryapp/periphery, realm/SwiftLint)
3. https://github.com/peripheryapp/periphery/blob/master/Sources/Configuration/OutputFormat.swift
4. https://github.com/peripheryapp/periphery/blob/master/Sources/Frontend/Commands/ScanCommand.swift
5. https://periphery.pro/ and https://periphery.pro/a-new-chapter
6. https://periphery.pro/release-notes
7. https://periphery.pro/docs/installation
8. SwiftLint README: https://github.com/realm/SwiftLint
9. https://github.com/realm/SwiftLint/blob/main/Source/SwiftLintBuiltInRules/Rules/Lint/UnusedDeclarationRule.swift
10. https://github.com/realm/SwiftLint/blob/main/Source/SwiftLintFramework/Rules/SuperfluousDisableCommandRule.swift

### 1.6 Kotlin and the JVM

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| detekt `Unused*` rules | UnusedPrivateClass, UnusedPrivateFunction, UnusedPrivateProperty, UnusedParameter, UnusedVariable, UnusedImport [1] | Apache-2.0 [2] | Stable 1.23.8, 2025-02-21. 2.0.0-alpha.7, 2026-11-29: README calls 2.0 "recommended" but "still available only as a pre-release" [2][3] | Gradle plugin `io.gitlab.arturbosch.detekt` 1.23.8 or `dev.detekt` 2.0.0-alpha.7; CLI jar on GitHub releases [3] | detekt YAML config (`--config`), `baseline.xml` [3][4] | Reports `checkstyle`, `html`, `md`, `sarif`. Exit 0 none, 2 issues, 1 error, 3 bad config (2.0 docs) [5] | None published | Private declarations, parameters and locals only; most rules need type resolution [1]. 1.23.8 targets Kotlin 2.0.21; 2.0.0-alpha.7 targets Kotlin 2.4.21 [6]. Baseline holds `CurrentIssues` and `ManuallySuppressedIssues`; pruning of stale entries is not documented [4] |
| OpenRewrite unused-code recipes | `RemoveUnusedImports` (rewrite-java, Apache-2.0); `RemoveUnusedPrivateMethods`, `RemoveUnusedPrivateFields`, `RemoveUnusedLocalVariables` (rewrite-static-analysis, Moderne Source Available) [7][8] | See 2.6 | See 2.6 | See 2.6: new releases need an authenticated repository | `rewrite.yml` | `rewrite.patch` from dry runs | — | Fix-only recipes, not a finder for unused public API |

Sources:
1. https://detekt.dev/docs/rules/style
2. GitHub API (licence, releases), read 2026-12-08: https://github.com/detekt/detekt/releases
3. detekt README: https://github.com/detekt/detekt
4. https://detekt.dev/docs/introduction/baseline
5. https://detekt.dev/docs/gettingstarted/cli
6. https://detekt.dev/docs/introduction/compatibility
7. Source trees: https://github.com/openrewrite/rewrite/tree/main/rewrite-java/src/main/java/org/openrewrite/java and https://github.com/openrewrite/rewrite-static-analysis/tree/main/src/main/java/org/openrewrite/staticanalysis
8. Licence elements in the Maven Central POMs: https://repo1.maven.org/maven2/org/openrewrite/rewrite-java/ and https://repo1.maven.org/maven2/org/openrewrite/recipe/rewrite-static-analysis/

---

## Part 2: Legacy APIs and codemods

### 2.1 Go

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| `go fix` (Go 1.26 and later) | "the home of Go's modernizers": dozens of fixers to current idioms and APIs, plus a source-level inliner [1] | BSD-3-Clause | Rewritten in Go 1.26 (Feb 2026). Go 1.25 made no `go fix` change. Go 1.27 (Aug 2026) added `atomictypes`, `embedlit`, `slicesbackward`, `unsafefuncs`, removed `fmtappendf`, renamed `waitgroup` to `waitgroupgo` [1][2][3] | Toolchain; `go` and `toolchain` lines in go.mod [4] | None. One flag per fixer (`-any`, `-any=false`); `-fixtool=prog` for your own fixer binary [5][6] | `-diff` prints a unified diff and exits non-zero if it is not empty [6] | None published | Fixes "should not change the behavior of your program" [1]. Conflicting edits are dropped with a warning; run until a fixed point, "twice is usually enough" [5]. Skips generated files; fixes only where the file's Go version allows [5]. Same analysis framework as `go vet` [1] |
| `//go:fix inline` | A library author marks a function, constant or type alias; `go fix` rewrites every caller [7][8] | BSD-3-Clause | In Go 1.26+ `go fix`; gopls analyzer `inline` [1][8] | — | The directive, next to a `// Deprecated:` comment [8] | `go fix -inline ./...` applies only inlining [8] | Vendor (Go team): used "to prepare more than 18,000 changelists to Google's monorepo" [7] | Preserves behaviour, so it may add a `var params = args` "binding declaration" (turn off with `-inline.allow_binding_decl=false`); "literalized" calls are discarded [8] |
| staticcheck `SA1019` | Use of an API marked `Deprecated:` [9] | MIT | 2026.2.2 (see 1.1) | See 1.1 | `staticcheck.conf` | See 1.1 | — | Since 2017.1. Takes the targeted Go version into account for standard-library deprecations [9] |
| gopls `deprecated` | Editor diagnostics for deprecated symbols and package imports [8] | BSD-3-Clause | gopls v0.24.0 | Editor | gopls settings | LSP | — | On by default [8] |
| `gofmt -r` | Syntactic rewrite `pattern -> replacement`; single lowercase letters are wildcards [10] | BSD-3-Clause | Ships with Go | Toolchain | Rule string | `-d` diff, `-l` file list [10] | — | Pattern and replacement are plain expressions with no type check (inference) [10] |
| eg | Example-based, type-aware refactoring from a template with `before` and `after` functions [11] | BSD-3-Clause | In x/tools v0.53.0 | `go install golang.org/x/tools/cmd/eg@v0.53.0` (not checked beyond source) | Template `.go` file | `-w` rewrites files; otherwise prints [12] | — | Identifiers match only if they denote the same object. A parameter repeated in `after` is duplicated, "possibly changing the side-effects" [11] |
| rsc.io/rf | Scripted refactoring for Go [13] | BSD-3-Clause [13] | No releases; last commit 2026-07-10 [14] | Pseudo-version with `go install` | rf script | — | — | README: "experimental" and "incredibly rough and likely to be buggy and change incompatibly" [13] |

Sources:
1. Go 1.26 release notes: https://go.dev/doc/go1.26
2. Go 1.25 release notes: https://go.dev/doc/go1.25
3. Go 1.27 release notes: https://go.dev/doc/go1.27
4. https://go.dev/doc/toolchain
5. "Using go fix to modernize Go code", 17 Feb 2026: https://go.dev/blog/gofix
6. `go help fix` text in https://github.com/golang/go/blob/release-branch.go1.27/src/cmd/go/alldocs.go
7. "//go:fix inline and the source-level inliner", 10 Mar 2026: https://go.dev/blog/inliner
8. gopls analyzers (`inline`, `deprecated`): https://github.com/golang/tools/blob/master/gopls/doc/analyzers.md
9. https://staticcheck.dev/docs/checks/#SA1019
10. https://github.com/golang/go/blob/release-branch.go1.27/src/cmd/gofmt/doc.go
11. https://github.com/golang/tools/blob/master/refactor/eg/eg.go
12. https://github.com/golang/tools/blob/master/cmd/eg/eg.go
13. rf README and licence: https://github.com/rsc/rf
14. https://proxy.golang.org/rsc.io/rf/@latest

### 2.2 TypeScript and JavaScript

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| `@typescript-eslint/no-deprecated` | Reports any use of code marked JSDoc `@deprecated` [1] | MIT [2] | typescript-eslint 8.75.0, 2026-12-07. Rule added in 8.3.0, 2024-08-26 [2][3] | npm devDependency; peer `typescript >=4.8.4 <6.1.0` [2] | ESLint flat config; `allow` option; on in `strict-type-checked` [1] | ESLint formatters (`--format json`) | n/a | "requires type information" [1]. Given the peer range it cannot run on TS 7.0; keep TS 6.0 or `@typescript/typescript6` for lint (inference) [2][4] |
| TypeScript 7.0 itself | Rejects old flags and syntax: "hard errors in the face of any flags and constructs deprecated in TypeScript 6.0" [4] | Apache-2.0 | 7.0.2 (npm `latest`), 2026-07-08 [2] | npm devDependency | `tsconfig.json` | tsc diagnostics | n/a | A TS 6 → 7 upgrade is itself a legacy-API migration |
| jscodeshift | Codemod runner; transforms over recast ASTs [5] | MIT [2] | 17.4.1, 2026-12-07. Repo now `meta/jscodeshift`, with commits that week [2][5] | npm devDependency | Transform module | `--dry`, `--print`. `--fail-on-error` exits 1 [5] | None published | Parsers `babel`, `babylon`, `flow`, `ts`, `tsx` [5]. Recast "tries to preserve the style of original code as much as possible" [5]. Test helpers such as `defineInlineTest` [5] |
| ts-morph | Library over the TypeScript compiler API for type-aware edits [6] | MIT [2] | 28.0.0, 2026-04-12, built on TypeScript 6.0 [6] | npm devDependency | Code | — | — | No CLI; you write a script. Tied to the TS 6 API [6] |
| Codemod CLI (codemod.com) | Build, test, publish and run codemod packages and multi-step workflows; ast-grep based transforms [7][8] | Apache-2.0 [2] | 2.1.2, 2026-12-08 [2] | `npx codemod@2.1.2`, or the install script with `--version 2.1.2`, which checks a SHA-256. Release has `SHA256SUMS` [9][10] | Package made by `codemod init` (format not checked) [7] | `workflow run --format jsonl`. Exit 0 done, 1 failed or paused, 2 finished with failures, 3 needs input. `--dry-run`. Unattended with `--no-interactive` or `CI` set [8] | None published | Sends telemetry to PostHog by default. Turn off with `DO_NOT_TRACK=1`, `DISABLE_ANALYTICS=1`, `--disable-analytics` or `codemod telemetry off` [11]. Won't change a dirty tree without `--allow-dirty` [8] |
| Biome GritQL plugins | Custom rules in GritQL that can rewrite with `=>` [12] | MIT OR Apache-2.0 [2] | Biome 2.6.10, 2026-12-03 [2] | npm devDependency `@biomejs/biome` | `plugins` list in `biome.json` naming `.grit` files [12] | Biome diagnostics | None published | A plugin fix is unsafe unless it sets `fix_kind` [12]. GritQL plugins see no semantic model or file path and run on every file [12]. JavaScript plugins are a "Developer Preview" [12]. GritQL moved to the Biome org in Dec 2025 [13] |

Sources:
1. https://typescript-eslint.io/rules/no-deprecated/
2. npm registry metadata (versions, times, licences, peer dependencies), read 2026-12-08: https://registry.npmjs.org/@typescript-eslint/eslint-plugin and the other package names
3. typescript-eslint changelog, 8.3.0 entry "[no-deprecation] add rule": https://github.com/typescript-eslint/typescript-eslint/blob/main/packages/eslint-plugin/CHANGELOG.md
4. https://devblogs.microsoft.com/typescript/announcing-typescript-7-0/
5. jscodeshift README and commits: https://github.com/meta/jscodeshift
6. https://github.com/dsherret/ts-morph/releases/tag/28.0.0
7. https://docs.codemod.com/cli
8. https://docs.codemod.com/community/cli/reference.md
9. https://docs.codemod.com/community/cli/install.md
10. https://github.com/codemod/codemod/releases
11. https://docs.codemod.com/community/cli/telemetry.md
12. https://biomejs.dev/linter/plugins/
13. https://biomejs.dev/blog/gritql-under-biome-umbrella/

### 2.3 Python

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| Ruff `UP` (pyupgrade) rules | Rewrite old syntax and deprecated imports for the minimum supported Python [1] | MIT | 0.17.6, 2026-11-19 | See 1.3 | `[tool.ruff]` | See 1.3. `--exit-non-zero-on-fix` [2] | Vendor speed claim, see 1.3 | Only safe fixes by default. "an unsafe fix could lead to a change in runtime behavior, the removal of comments, or both" [2]. UP035's fix is unsafe when the import has comments [1]. Per-rule `extend-safe-fixes` and `extend-unsafe-fixes` [2] |
| Ruff `TID251` banned-api | Bans modules or members with a message, for example `"cgi".msg = "The cgi module is deprecated…"` [3][4] | MIT | Same | Same | `lint.flake8-tidy-imports.banned-api` [4] | Same | — | "only meant to flag accidental uses, and can be circumvented via `eval` or `importlib`" [4]. Fix: not documented [3] |
| pyupgrade | Upgrades syntax for newer Python versions [5] | MIT | 3.22.0, 2026-10-09 [6] | PyPI; pre-commit hook [5] | `--py3X-plus` flags [5] | Rewrites in place. Exit 1 when a file changed, unless `--exit-zero-even-if-changed` (source-read) [7] | None published | No dry-run mode (source-read) [7]. Ruff's `UP` rules cover the same ground |
| PEP 702 `@deprecated` and type checkers | `warnings.deprecated` (Python 3.13) or `typing_extensions.deprecated`. "Type checkers should produce a diagnostic" on use [8] | PEP is a spec | PEP 702 is Final [8] | Checkers: mypy 2.4.1 (2026-10-28), pyright 1.1.414 (2026-09-10), ty 1.3.0 (2026-12-07) [6] | mypy: `enable_error_code = deprecated`, off by default, since 1.14 [9][10]. pyright: `reportDeprecated` is `"none"` except `"error"` in strict [11]. ty: rule `deprecated`, `warn` by default [12] | Checker output | — | Runtime `DeprecationWarning` unless `category=None` [8]. mypy `--deprecated-calls-exclude` hides chosen APIs [9] |
| LibCST codemods | Lossless concrete syntax tree, codemod framework and CLI [13][14] | MIT; some files derived from the standard library are also PSF [15] | 1.9.0, 2026-07-29 [6] | PyPI dev dependency | `.libcst.codemod.yaml` (`generated_code_marker`, `formatter`, `blacklist_patterns`, `modules`, `repo_root`), created by `python -m libcst.tool initialize .` [14][16] | `python -m libcst.tool codemod …` with `-u`/`--unified-diff`, `--no-format`, `--include-generated`, `--jobs` (source-read) [16] | None published | Keeps "all formatting details (comments, whitespaces, parentheses, etc)" [13]. Generated files are skipped unless `--include-generated` (inference from the flag) [16]. `CodemodTest` for before/after tests [14] |
| Bowler | lib2to3-based refactoring [17] | MIT [2] | Archived; last PyPI 0.9.0, 2020-09-17 [6] | — | — | — | — | README: reached "the limit of being able to add new language features"; recommends LibCST [17] |

Sources:
1. https://docs.astral.sh/ruff/rules/deprecated-import/
2. https://docs.astral.sh/ruff/linter/
3. https://docs.astral.sh/ruff/rules/banned-api/
4. Option text in source: https://github.com/astral-sh/ruff/blob/HEAD/crates/ruff_workspace/src/options.rs
5. pyupgrade README: https://github.com/asottile/pyupgrade
6. PyPI JSON API and GitHub API, read 2026-12-08
7. https://github.com/asottile/pyupgrade/blob/HEAD/pyupgrade/_main.py
8. https://peps.python.org/pep-0702/
9. https://mypy.readthedocs.io/en/stable/error_code_list2.html
10. mypy changelog, "Mypy 1.14": https://github.com/python/mypy/blob/HEAD/CHANGELOG.md
11. https://github.com/microsoft/pyright/blob/HEAD/docs/configuration.md
12. https://docs.astral.sh/ty/reference/rules/
13. LibCST README: https://github.com/Instagram/LibCST
14. https://libcst.readthedocs.io/en/latest/codemods_tutorial.html
15. https://github.com/Instagram/LibCST/blob/HEAD/LICENSE
16. https://github.com/Instagram/LibCST/blob/HEAD/libcst/tool.py
17. Bowler README (archived): https://github.com/facebookincubator/Bowler

### 2.4 Rust

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| `#[deprecated]` and the `deprecated` lint | `rustc` warns on every use; fields `since` and `note` [1][2] | Apache-2.0 (GitHub detection) | Rust 1.100.1 | Toolchain | Attribute. Set `deprecated = "deny"` under `[lints.rust]` to fail builds (inference from the `[lints]` table) [3] | `--message-format=json` | — | Put the replacement in `note` [1] |
| Clippy `disallowed_methods`, `disallowed_types` | Bans paths, with `reason` and `replacement` [4] | Apache-2.0 (GitHub detection) [5] | Ships with the toolchain | Toolchain | `clippy.toml` `disallowed-methods = [{ path, reason, replacement }]`; levels in `[lints.clippy]` [4][3] | JSON through Cargo | — | `replacement` is a "suggested alternative"; whether `--fix` applies it was not checked [4] |
| `cargo fix`, `cargo clippy --fix` | Apply compiler and Clippy suggestions [6][7] | Apache-2.0 (GitHub detection) | Toolchain | Toolchain | — | Edits files; prints the warnings left [6] | — | Applies only `MachineApplicable` suggestions unless the env var `__CARGO_FIX_YOLO` is set (source-read) [8]. `MachineApplicable` means "Can be applied mechanically" [9]. Won't touch a dirty tree without `--allow-dirty` [6]. Fixes only code compiled for the chosen features and `--target` [6]. `clippy --fix` implies `--all-targets` [7] |
| cargo-semver-checks | Finds semver violations in a crate's public API against a baseline (registry version, git revision, directory or rustdoc JSON) [10] | Apache-2.0 OR MIT [11] | v0.52.0, 2026-12-02 [11] | `cargo install cargo-semver-checks --locked`, `cargo binstall`, or its GitHub Action [10] | `[package.metadata.cargo-semver-checks.lints]` and a workspace table: level and required bump per lint [10] | Exit 0 none, 100 deny-level violations, 101 could not complete [10] | None published | "A design goal … is to not have false positives" [10]. Reads rustdoc JSON; nightly support is best effort [10]. Lint `function_missing` catches a removed public function [10] |

Sources:
1. https://doc.rust-lang.org/reference/attributes/diagnostics.html
2. https://doc.rust-lang.org/rustc/lints/listing/warn-by-default.html
3. https://doc.rust-lang.org/cargo/reference/manifest.html#the-lints-section
4. https://github.com/rust-lang/rust-clippy/blob/HEAD/book/src/lint_configuration.md
5. GitHub API licence field: https://github.com/rust-lang/rust-clippy
6. https://doc.rust-lang.org/cargo/commands/cargo-fix.html
7. https://doc.rust-lang.org/clippy/usage.html
8. `cargo fix` source: https://github.com/rust-lang/cargo/blob/HEAD/src/ops/cargo_fix/mod.rs
9. https://rustc-dev-guide.rust-lang.org/diagnostics.html
10. cargo-semver-checks README: https://github.com/obi1kenobi/cargo-semver-checks
11. crates.io API and GitHub API, read 2026-12-08

### 2.5 Swift

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| `@available(*, deprecated, renamed:, message:)` | Compiler warnings on use; with `renamed`, "The compiler displays the new name" in its diagnostic [1] | Apache-2.0 (Swift) | Swift toolchain | Toolchain | Attribute | Compiler diagnostics | — | Swift 6.1+ `-Werror DeprecatedDeclaration` turns deprecation warnings into errors (SE-0443) [2][3] |
| swift-syntax (`SyntaxRewriter`) | Libraries to parse, inspect, generate and transform a "source-accurate tree" of Swift [4][5] | Apache-2.0 [6] | 604.0.0, 2026-09-15. Major versions track Swift (509 = Swift 5.9) [4][6] | SwiftPM `.package(url:…, from:)` [4] | Code | — | — | No codemod runner ships with it; you write one (inference) |
| SwiftPM `diagnose-api-breaking-changes` | Compares a package's API with a git treeish [7] | Apache-2.0 [6] | Ships with Swift | Toolchain | `--breakage-allowlist-path` text file; `--baseline-dir` [7] | Diagnostics (format not checked) | — | Each allowlist line holds "the exact message to be ignored" [7] |

Sources:
1. The Swift Programming Language, "Attributes", source: https://github.com/swiftlang/swift-book/blob/HEAD/TSPL.docc/ReferenceManual/Attributes.md
2. SE-0443: https://github.com/swiftlang/swift-evolution/blob/main/proposals/0443-warning-control-flags.md
3. https://github.com/swiftlang/swift/blob/HEAD/include/swift/AST/DiagnosticGroups.def
4. swift-syntax README: https://github.com/swiftlang/swift-syntax
5. https://github.com/swiftlang/swift-syntax/blob/HEAD/Sources/SwiftSyntax/generated/SyntaxRewriter.swift
6. GitHub API releases and licences, read 2026-12-08 (swiftlang/swift-syntax, swiftlang/swift-package-manager)
7. https://github.com/swiftlang/swift-package-manager/blob/HEAD/Sources/PackageManagerDocs/Documentation.docc/Package/PackageDiagnoseAPIBreakingChange.md

### 2.6 Kotlin and the JVM

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| Kotlin `@Deprecated(message, replaceWith = ReplaceWith(...), level)` | Levels WARNING, then ERROR, then HIDDEN. `ReplaceWith` names the replacement expression [1][2][3] | Not checked | Kotlin stdlib | — | Annotation | Compiler diagnostics | — | "Tools such as IDEs can automatically apply the replacements" [2]. Imports the replacement needs must be listed in `imports` [2]. No open-source bulk applier found outside the IDE (see Gaps) |
| OpenRewrite | Recipes that edit a lossless semantic tree; Maven and Gradle plugins [4] | Core, Java and Kotlin parsers, and the plugins: Apache-2.0. Newer language modules (JS/TS, Python, Go …) and recipe modules such as `rewrite-static-analysis`, `rewrite-migrate-java`, `rewrite-spring`: Moderne Source Available (MSAL). Some recipes, e.g. `rewrite-migrate-kotlin`: Moderne Proprietary [5][6] | GitHub: rewrite v8.129.2 (2026-12-08), Maven plugin v6.87.0 (2026-12-08), Gradle plugin v7.44.1 (2026-10-15) [7]. Maven Central stops at rewrite 8.90.4 (2026-08-24) and Maven plugin 6.46.1 (2026-08-12); Gradle Plugin Portal at 7.41.0 (2026-08-26) [8]. `rewrite-kotlin` repo archived; module now in the main repo [7] | New releases come only from the Code Genome Project repository, which "requires authentication" [9][10]. Its MSAL and proprietary recipes are "available to customers only" [11] | `rewrite.yml` declarative recipes, default in the project root [9][10] | Maven `rewrite:dryRun` writes `target/rewrite/rewrite.patch`; Gradle `rewriteDryRun` writes `build/reports/rewrite/rewrite.patch`. `failOnDryRunResults` (default false) fails CI when changes are pending [9][10] | None published | The test harness runs an extra cycle to check the recipe "settled" (source-read) [12]. MSAL code may not be "commercialized or provided to others as a managed service" [5] |
| Error Prone `@InlineMe` | Java deprecation that "allows automated tools to cleanup existing callers" [13] | Apache-2.0 [14] | v2.53.0, 2026-11-18 [14] | Maven or Gradle (not checked) | Annotation with `replacement` and `imports` [13] | — | — | Java's counterpart to `//go:fix inline`. Needs the `-parameters` compiler flag [13] |
| detekt `ForbiddenMethodCall`, `ForbiddenImport` | Ban listed methods or imports [15] | Apache-2.0 | See 1.6 | See 1.6 | detekt YAML | See 1.6 | — | Not active by default; `ForbiddenMethodCall` needs type resolution [15] |
| Kotlin Gradle plugin ABI validation | Dumps the public ABI and compares it with the committed dump [16] | Not checked | Kotlin Gradle plugin (first version not stated); opt-in `ExperimentalAbiValidation` [16] | Kotlin Gradle plugin | `abiValidation {}` block in `build.gradle.kts` [16] | Tasks `checkKotlinAbi` and `updateKotlinAbi`; `check` runs `checkKotlinAbi` [16] | — | Catches deletion of public API before merge (inference) |

Sources:
1. https://kotlinlang.org/api/core/kotlin-stdlib/kotlin/-deprecated/
2. https://kotlinlang.org/api/core/kotlin-stdlib/kotlin/-replace-with/
3. https://kotlinlang.org/api/core/kotlin-stdlib/kotlin/-deprecation-level/
4. OpenRewrite README: https://github.com/openrewrite/rewrite
5. https://docs.openrewrite.org/licensing/openrewrite-licensing
6. Licence elements of Maven Central POMs: rewrite-java and rewrite-kotlin 8.90.4 (Apache 2.0); rewrite-static-analysis 2.41.1, rewrite-migrate-java 3.42.1, rewrite-spring 6.37.1, rewrite-javascript, rewrite-go and rewrite-python 8.90.4 (MSAL); rewrite-migrate-kotlin 0.7.0 (Moderne Proprietary): https://repo1.maven.org/maven2/org/openrewrite/
7. GitHub API releases: https://github.com/openrewrite/rewrite/releases, https://github.com/openrewrite/rewrite-maven-plugin/releases, https://github.com/openrewrite/rewrite-gradle-plugin/releases, https://github.com/openrewrite/rewrite-kotlin (archived)
8. https://repo1.maven.org/maven2/org/openrewrite/rewrite-core/maven-metadata.xml, https://repo1.maven.org/maven2/org/openrewrite/maven/rewrite-maven-plugin/maven-metadata.xml, https://plugins.gradle.org/m2/org/openrewrite/rewrite/org.openrewrite.rewrite.gradle.plugin/maven-metadata.xml
9. https://docs.openrewrite.org/reference/rewrite-maven-plugin and https://docs.openrewrite.org/running-recipes/running-rewrite-on-a-maven-project-without-modifying-the-build
10. https://docs.openrewrite.org/reference/gradle-plugin-configuration
11. https://docs.moderne.io/user-documentation/recipes/accessing-the-code-genome-project
12. https://github.com/openrewrite/rewrite/blob/main/rewrite-test/src/main/java/org/openrewrite/test/RewriteTest.java and RecipeSpec.java in the same folder
13. https://errorprone.info/docs/inlineme
14. https://github.com/google/error-prone/releases/tag/v2.53.0
15. https://detekt.dev/docs/rules/style
16. https://kotlinlang.org/docs/gradle-binary-compatibility-validation.html

### 2.7 Cross-language

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| ast-grep | Structural search, lint and rewrite on tree-sitter trees; YAML rules with `fix` [1][2] | MIT [1] | 0.51.3, 2026-11-16 [1] | npm `@ast-grep/cli`, `pip install ast-grep-cli`, `cargo install ast-grep --locked`, brew [3]. Release has no checksum files (inference from the asset list) [1] | `sgconfig.yml` (`ruleDirs`, `testConfigs`, `utilDirs`, `languageGlobs`, `customLanguages`, `languageInjections`). Rule keys: `id`, `language`, `rule`, `constraints`, `utils`, `transform`, `fix`, `severity`, `message`, `note`, `files`, `ignores`, `url`, `metadata` [4][2] | `scan --json=pretty`, `stream` or `compact`; `--format github` or `sarif`. Exit 1 if an error-severity rule matches, else 0. `-U` applies every fix [5] | None published | No type information or scope analysis [6]. A fix string is "not parsed by tree-sitter"; `expandStart` and `expandEnd` widen the range, e.g. to remove a comma [7]. `ast-grep test` with valid and invalid cases plus snapshots; a snapshot stores the fixed source (source-read) [8][9]. `unused-suppression` reports stale `ast-grep-ignore` comments; `--error=unused-suppression` for CI [10] |
| Semgrep Community Edition | Pattern rules for many languages; `fix:` and `fix-regex` autofix [11] | Engine LGPL-2.1. Semgrep-maintained rules: Semgrep Rules License v1.0, "available only for internal business use" and not for competing products or SaaS [12] | 1.188.0, 2026-12-02 [1] | `pip install semgrep==1.188.0` (PyPI: LGPL-2.1-or-later) [1] | Rule YAML | `--json`, `--sarif`. `--error` exits 1 on findings; otherwise 0 [13] | None published | `--autofix` warns "data loss can occur"; `--dryrun` previews [13]. `--baseline-commit` reports only new findings [13]. `--metrics` defaults to `auto` [13]. Since 2024-12-13 some JSON and SARIF fields and the former experimental features belong to the logged-in commercial engine [14] |
| Opengrep | Fork of Semgrep v1.100.0, backed by a group of AppSec firms [15] | LGPL-2.1 [1] | v2.1.0, 2026-11-25 [1] | Install script with a version; "Cosign-signed binaries" (`.sig` assets) [15][1] | Semgrep rule YAML: "Compatible with Semgrep rules" [15] | "SARIF, JSON, and more" [15] | None published | Launched early 2025 over Semgrep's licence change [16]. Autofix parity with Semgrep: not checked |
| Comby | Structural search and replace for "~every language" [1] | Apache-2.0 [1] | Last release 1.8.1, 2022-06-28. 2026 commits prepare a v2 on OCaml 5 [1] | brew, Docker `comby/comby` [17] | Match templates | Not checked | None | No release for four years; avoid for new templates (inference) |
| GritQL | Query language to search and modify code [18] | MIT [1] | Repos donated to Biome after Honeycomb bought Grit (post dated 2025-12-18) [19]. Standalone `@getgrit/cli` on npm: last 0.1.0-alpha, 2025-03-26 [20] | — | `.grit` patterns | — | Vendor: "scale up to 10M+ line repositories" [18] | Use it through Biome plugins rather than the standalone CLI (inference) |
| Polyglot Piranha (Uber) | Rule-graph transforms "for automating large scale changes"; at Uber "mostly used to clean up stale feature flags" [21] | Apache-2.0 [1] | v0.4.9, 2026-10-20 [1] | `pip install polyglot-piranha`, or build the CLI with cargo [21] | Rules and edges (Python API shown) [21] | Not checked | — | "We only support languages that are used at Uber" [21] |

Sources:
1. GitHub API, PyPI and npm, read 2026-12-08: https://github.com/ast-grep/ast-grep/releases, https://pypi.org/pypi/semgrep/json, https://github.com/opengrep/opengrep/releases, https://github.com/comby-tools/comby (releases and commits), https://github.com/biomejs/gritql, https://github.com/uber/piranha/releases
2. https://ast-grep.github.io/reference/yaml.html
3. https://ast-grep.github.io/guide/quick-start.html
4. https://ast-grep.github.io/reference/sgconfig.html
5. https://ast-grep.github.io/reference/cli/scan.html
6. https://ast-grep.github.io/advanced/faq.html
7. https://ast-grep.github.io/reference/yaml/fix.html
8. https://ast-grep.github.io/guide/test-rule.html
9. Snapshot type with a `fixed` field: https://github.com/ast-grep/ast-grep/blob/main/crates/cli/src/verify/snapshot.rs
10. https://ast-grep.github.io/guide/project/severity.html
11. https://docs.semgrep.dev/writing-rules/autofix
12. https://docs.semgrep.dev/licensing
13. https://docs.semgrep.dev/cli-reference
14. "Important updates to Semgrep OSS", 2024-12-13: https://semgrep.dev/blog/2024/important-updates-to-semgrep-oss/
15. Opengrep README: https://github.com/opengrep/opengrep
16. InfoQ, 2025-02-26: https://www.infoq.com/news/2025/02/semgrep-forked-opengrep/
17. Comby README: https://github.com/comby-tools/comby
18. GritQL README: https://github.com/biomejs/gritql
19. https://biomejs.dev/blog/gritql-under-biome-umbrella/
20. https://registry.npmjs.org/@getgrit/cli
21. Polyglot Piranha README: https://github.com/uber/piranha

---

## 3. Done criteria

These are checks a program can run without judgment. Each names the tool feature that makes it checkable.

**D1. No findings outside a committed baseline, and the baseline only shrinks.**
- Gate on exit codes, not on text: knip exits 1 on findings (`--max-issues` defaults to 0) [1]; vulture exits 3 [2]; deptry 1 [3]; cargo-machete and cargo-shear 1 [4][5]; Periphery `--strict` non-zero [6]; staticcheck 1 [7].
- Two tools stay green on findings. Go `deadcode` always exits 0 (source-read), so gate on its `-json` output being empty or equal to the baseline [8]. staticcheck exits 0 with `-f sarif` [7].
- Native shrink-only enforcement:
  - ESLint bulk suppressions exit non-zero when a recorded suppression no longer occurs [9].
  - knip's config hints such as "Remove from knip.json → ignore (no issues)" fail the run with `--treat-config-hints-as-errors` [10].
  - Rust `#[expect]` raises `unfulfilled_lint_expectations` once the lint stops firing; set that lint to deny [11].
  - cargo-shear reports a redundant ignore [5]. cargo-machete prints "was marked as ignored, but is actually used!" [12].
  - Periphery Pro prunes stale baseline entries [13].
- Where the tool does not enforce shrinking, the program compares the baseline on the branch with main and fails if it grew (inference). This covers vulture whitelists, detekt `baseline.xml`, the SwiftLint baseline, the Periphery open-source baseline (which unions old entries [6]) and golangci-lint `--new-from-merge-base` [14].

**D2. A codemod is idempotent: a second run changes nothing.**
- Go: after `go fix ./...`, `go fix -diff ./...` must exit 0 [15]. The Go team says to run until a fixed point; "twice is usually enough" [16].
- OpenRewrite: after `rewriteRun`, a `rewriteDryRun` with `failOnDryRunResults=true` must pass [17]. Its test harness already runs an extra cycle to check the recipe "settled" [18].
- ast-grep: after `scan -U`, a plain `scan` must exit 0 for error-severity rules [19]. Rule snapshots store the fixed output [20].
- Ruff: `ruff check --fix`, then `ruff check` must exit 0 [21]. pyupgrade exits 1 whenever it changed a file, so the second run must exit 0 [22]. Python `deadcode --fix` exits 1 on the run that removed code and 0 on the next run [23].
- knip is not idempotent in one pass: a fix can expose more unused code ("Rinse and repeat") [24]. Loop with a fixed cap (inference).

**D3. A codemod keeps behaviour: types and tests pass, formatting is unchanged outside the edit.**
- Apply only fixes the tool calls safe: Ruff applies safe fixes unless `--unsafe-fixes` is given [21]; cargo fix applies `MachineApplicable` only (source-read) [25]; a Biome plugin fix is unsafe unless it sets `fix_kind` [26]. Go's fixers "should not change the behavior" [27].
- Type-check and run the tests that could be affected. Google runs each LSC shard "over the transitive closure of every test it might affect" [28]. Go's semantic conflicts surface "as compilation errors" [16].
- Test the codemod itself: jscodeshift `defineInlineTest` [29], LibCST `CodemodTest` [30], `ast-grep test` [20], OpenRewrite `RewriteTest` [18].
- Run the formatter check after the codemod (knip `--format` [24], the LibCST `formatter` setting [31]) (inference: reuse template 1's formatter gate).

**D4. A deletion PR compiles, passes tests and leaves no references.**
- Rerun the detector: the deleted items are gone and nothing new appears. `deadcode -whylive=F` explains why F is still live [8].
- Search for text references too. Meta's SCARF errs "on the side of caution, by searching for textual references to code and data" [32].
- Run once per build configuration: deadcode is valid for one GOOS/GOARCH/tags set [8], and cargo fix only sees the enabled features and target [33].
- If public API changed, an API checker must pass or the change must carry an approved version bump: cargo-semver-checks exit 0 [34], `gorelease` [35], an API Extractor report diff [36], `griffe check` [37], `checkKotlinAbi` [38], `swift package diagnose-api-breaking-changes` [39].

**D5. The run is reproducible and offline-safe.**
- Tool versions are pinned: Go `tool` lines plus go.sum [40]; npm or PyPI lockfiles; `cargo install --version X` (Cargo uses the package's lockfile by default) [41]; Ruff `required-version` [42]; aqua `aqua-checksums.json` or `mise.lock` checksums [43][44].
- No telemetry or login: set `DO_NOT_TRACK=1` for the Codemod CLI [45] and `--metrics off` for Semgrep [46]. Plan for OpenRewrite releases needing authenticated repository access [47].

**D6. The output is complete.** Remove default caps before an agent reads the results: golangci-lint stops at 50 findings per linter and 3 with the same text unless both are set to 0 [14]. knip's `--max-show-issues` limits display only [1].

Sources:
1. https://knip.dev/reference/cli
2. https://github.com/jendrikseipp/vulture
3. https://github.com/osprey-oss/deptry/blob/HEAD/python/deptry/core.py
4. https://github.com/bnjbvr/cargo-machete
5. https://github.com/Boshen/cargo-shear
6. https://github.com/peripheryapp/periphery/blob/master/Sources/Frontend/Commands/ScanCommand.swift
7. https://github.com/dominikh/go-tools/blob/master/lintcmd/cmd.go
8. https://github.com/golang/tools/blob/master/cmd/deadcode/doc.go and deadcode.go
9. https://eslint.org/docs/latest/use/suppressions
10. https://knip.dev/reference/configuration-hints
11. https://doc.rust-lang.org/reference/attributes/diagnostics.html
12. https://github.com/bnjbvr/cargo-machete/blob/HEAD/src/printers/stdout.rs
13. https://periphery.pro/release-notes
14. https://golangci-lint.run/docs/configuration/cli/
15. https://github.com/golang/go/blob/release-branch.go1.27/src/cmd/go/alldocs.go
16. https://go.dev/blog/gofix
17. https://docs.openrewrite.org/reference/gradle-plugin-configuration and https://docs.openrewrite.org/reference/rewrite-maven-plugin
18. https://github.com/openrewrite/rewrite/blob/main/rewrite-test/src/main/java/org/openrewrite/test/RewriteTest.java
19. https://ast-grep.github.io/reference/cli/scan.html
20. https://ast-grep.github.io/guide/test-rule.html and https://github.com/ast-grep/ast-grep/blob/main/crates/cli/src/verify/snapshot.rs
21. https://docs.astral.sh/ruff/linter/
22. https://github.com/asottile/pyupgrade/blob/HEAD/pyupgrade/_main.py
23. https://github.com/albertas/deadcode
24. https://knip.dev/features/auto-fix
25. https://github.com/rust-lang/cargo/blob/HEAD/src/ops/cargo_fix/mod.rs
26. https://biomejs.dev/linter/plugins/
27. https://go.dev/doc/go1.26
28. Software Engineering at Google, ch. 22 "Large-Scale Changes": https://abseil.io/resources/swe-book/html/ch22.html
29. https://github.com/meta/jscodeshift
30. https://libcst.readthedocs.io/en/latest/codemods_tutorial.html
31. https://github.com/Instagram/LibCST/blob/HEAD/libcst/tool.py
32. "Automating dead code cleanup", Meta, 2023-10-24: https://engineering.fb.com/2023/10/24/data-infrastructure/automating-dead-code-cleanup/
33. https://doc.rust-lang.org/cargo/commands/cargo-fix.html
34. https://github.com/obi1kenobi/cargo-semver-checks
35. https://pkg.go.dev/golang.org/x/exp/cmd/gorelease
36. https://api-extractor.com/pages/overview/demo_api_report/
37. https://mkdocstrings.github.io/griffe/guide/users/checking/
38. https://kotlinlang.org/docs/gradle-binary-compatibility-validation.html
39. https://github.com/swiftlang/swift-package-manager/blob/HEAD/Sources/PackageManagerDocs/Documentation.docc/Package/PackageDiagnoseAPIBreakingChange.md
40. https://go.dev/doc/modules/managing-dependencies#tools
41. https://doc.rust-lang.org/cargo/commands/cargo-install.html
42. https://github.com/astral-sh/ruff/blob/HEAD/crates/ruff_workspace/src/options.rs
43. https://aquaproj.github.io/docs/reference/security/checksum/
44. https://mise.jdx.dev/dev-tools/mise-lock.html
45. https://docs.codemod.com/community/cli/telemetry.md
46. https://docs.semgrep.dev/cli-reference
47. https://docs.moderne.io/user-documentation/recipes/accessing-the-code-genome-project

---

## 4. Failure modes and detection

**F1. False positives from dynamic use** (reflection, plugins, entry points, framework conventions, generated or synthesized code, macros).
- Go: deadcode handles reflection soundly but misses `//go:linkname` aliasing and other build configurations; it skips generated files by default [1]. gopls `unusedfunc` also misses assembly callers [2].
- TS/JS: knip needs framework plugins and `entry` patterns, and it cannot resolve dynamic import specifiers [3]. Its stance: "a surprising result is usually a real finding or a configuration gap" [3].
- Python: vulture misses some dead code, and code "only called implicitly may be reported as unused". Use `--ignore-decorators` for routes, or a whitelist [4]. deptry misses `importlib` calls whose argument is not a literal [5].
- Rust: cargo-machete searches text (renamed crates need a `renamed` table) [6]. cargo-shear misses macro-generated uses without `--expand` [7]. Cargo's own lint misreports dependencies that only enable a feature of a transitive one [8].
- Swift: Periphery needs switches for Codable, Equatable and Hashable synthesis, Objective-C exposure, Interface Builder and external test base classes [9].
- Detection: the deletion PR must build and pass tests (D3, D4). Meta's SCARF also feeds runtime usage logs into its graph and searches for text references [10]. No tool in this list uses runtime data (see Gaps).

**F2. Deleting public API that others depend on.**
- Tools that treat exports as used by default: staticcheck U1000 [11], unparam (skips exported functions) [12], knip for entry-file exports (`includeEntryExports` off) and anything tagged `@public` [13], Periphery with `--retain-public` [9], and rustc `dead_code`, which covers only unexported items [14].
- Tools that do report public items: deadcode reports exported functions unreachable from `main` [1]; knip reports non-entry exports [13]; Periphery without `--retain-public` [9].
- Detection: cargo-semver-checks exits 100 on a deny-level break such as `function_missing` [15]. `gorelease` exits non-zero on incompatible changes for v1+, but is "experimental" [16]. API Extractor's committed report makes "PR validation … fail" until updated and approved [17]. `griffe check` reports "Public object was removed" [18]. `checkKotlinAbi` runs in `check` [19]. `swift package diagnose-api-breaking-changes` compares against a treeish [20].
- Process: Google's Rosie shards an LSC by project boundaries and ownership and sends each shard to owners or a global approver [21].

**F3. Codemods that change behaviour.**
- Ruff's unsafe fixes "could lead to a change in runtime behavior" [22]. cargo fix applies non-`MachineApplicable` suggestions only if `__CARGO_FIX_YOLO` is set; never set it (source-read) [23]. Semgrep `--autofix`: "data loss can occur" [24]. cargo-machete `--fix` deletes its false positives too (source-read) [25]. autoflake keeps non-stdlib imports because they "may have side effects" [26]. eg duplicates a repeated parameter, "possibly changing the side-effects" [27]. `gofmt -r` and ast-grep match syntax only, with no types [28][29].
- Guards that exist: Go's inliner adds binding declarations rather than change evaluation order, and drops "literalized" calls [30]. Ruff applies only safe fixes by default [22]. Biome treats plugin fixes as unsafe unless declared [31].
- Detection: type-check plus affected tests (D3); tests for the codemod itself; reviewers see a diff limited to the codemod's own rule (inference).

**F4. Codemods that change formatting or drop comments.**
- Ruff marks a fix unsafe when it could remove comments (for example UP035 with comments in the import) [22][32]. ast-grep fix strings are "not parsed by tree-sitter", and its docs do not cover indentation [33]. recast "tries to preserve the style … as much as possible", which is not a guarantee [34].
- Lossless trees: LibCST keeps "all formatting details" [35]; OpenRewrite edits a lossless semantic tree [36].
- Detection: run the formatter check after every codemod, and run knip with `--format` [37] (inference: reuse template 1's formatter gate).

**F5. Agents adding ignore entries to silence findings.**
- One-command mass silencers exist: Ruff `--add-noqa` [22], ESLint `--suppress-all` [38], `periphery scan --write-baseline` [9], detekt `--create-baseline` [39], SwiftLint `write_baseline` [40], vulture `--make-whitelist` [4], knip `ignore*` options [3].
- Detectors for suppressions that suppress nothing: staticcheck flags an unneeded `//lint:ignore` but not file-level ignores [41]; golangci-lint `nolintlint` with `allow-unused: false` [42]; Ruff `RUF100` [22]; ESLint `reportUnusedDisableDirectives` and unpruned bulk suppressions [38][43]; knip "Remove from knip.json → ignoreDependencies" hints [44]; ast-grep `unused-suppression` [45]; SwiftLint `superfluous_disable_command` [46]; cargo-shear redundant ignores [7]; cargo-machete's ignored-but-used warning [25]; Rust `#[expect]` [47].
- Reasons can be required: staticcheck makes the reason mandatory [41]; golangci-lint `require-explanation` and `require-specific` [42]; Rust lint attributes take `reason = "..."` [47]; Periphery comment commands accept "- explanation" [9].
- Policy (inference): the program treats any change that adds to a suppression file or comment (`eslint-suppressions.json`, `knip.json` `ignore*`, `whitelist.py`, `baseline.xml`, Periphery baseline JSON, `[package.metadata.cargo-*] ignored`, `//nolint`, `# noqa`, `ast-grep-ignore`, `periphery:ignore`) as a finding that needs human approval. Totals may only go down.

**F6. Silent gates: exit code 0 with findings.** deadcode always exits 0 [1]; staticcheck with `-f sarif` exits 0 [11]; Semgrep exits 0 unless `--error` is given [24]; knip has `--no-exit-code` [48]; cargo-semver-checks `warn`-level lints do not fail [15]; Cargo `unused_dependencies` is only a warning by default [8]; mypy's `deprecated` code is off by default [49]; pyright `reportDeprecated` is `"none"` outside strict [50].

**F7. Supply-chain, licence and availability shifts.** Periphery moved to a commercial product [9]. OpenRewrite releases moved to an authenticated repository [51]. Semgrep restricts its rules' licence [52]. The Codemod CLI sends telemetry by default [53]. TypeScript 7.0 has no API for type-aware tools [54]. golangci-lint is GPL-3.0 and Python `deadcode` is AGPL-3.0 [55]. Detection: pin versions and record licences in the template; re-check on upgrade (inference).

Sources:
1. https://github.com/golang/tools/blob/master/cmd/deadcode/doc.go and https://github.com/golang/tools/blob/master/cmd/deadcode/deadcode.go
2. https://github.com/golang/tools/blob/master/gopls/doc/analyzers.md
3. https://knip.dev/guides/handling-issues
4. https://github.com/jendrikseipp/vulture
5. https://deptry.com/usage/
6. https://github.com/bnjbvr/cargo-machete
7. https://github.com/Boshen/cargo-shear
8. https://doc.rust-lang.org/cargo/reference/lints.html
9. https://github.com/peripheryapp/periphery
10. https://engineering.fb.com/2023/10/24/data-infrastructure/automating-dead-code-cleanup/
11. https://github.com/dominikh/go-tools/blob/master/unused/unused.go and https://github.com/dominikh/go-tools/blob/master/lintcmd/cmd.go
12. https://github.com/mvdan/unparam
13. https://knip.dev/reference/configuration and https://knip.dev/reference/jsdoc-tsdoc-tags
14. https://doc.rust-lang.org/rustc/lints/listing/warn-by-default.html
15. https://github.com/obi1kenobi/cargo-semver-checks
16. https://pkg.go.dev/golang.org/x/exp/cmd/gorelease
17. https://api-extractor.com/pages/overview/demo_api_report/
18. https://mkdocstrings.github.io/griffe/guide/users/checking/
19. https://kotlinlang.org/docs/gradle-binary-compatibility-validation.html
20. https://github.com/swiftlang/swift-package-manager/blob/HEAD/Sources/PackageManagerDocs/Documentation.docc/Package/PackageDiagnoseAPIBreakingChange.md
21. https://abseil.io/resources/swe-book/html/ch22.html
22. https://docs.astral.sh/ruff/linter/
23. https://github.com/rust-lang/cargo/blob/HEAD/src/ops/cargo_fix/mod.rs
24. https://docs.semgrep.dev/cli-reference
25. https://github.com/bnjbvr/cargo-machete/blob/HEAD/src/main.rs and https://github.com/bnjbvr/cargo-machete/blob/HEAD/src/printers/stdout.rs
26. https://github.com/PyCQA/autoflake
27. https://github.com/golang/tools/blob/master/refactor/eg/eg.go
28. https://github.com/golang/go/blob/release-branch.go1.27/src/cmd/gofmt/doc.go
29. https://ast-grep.github.io/advanced/faq.html
30. https://github.com/golang/tools/blob/master/gopls/doc/analyzers.md (`inline`) and https://go.dev/blog/inliner
31. https://biomejs.dev/linter/plugins/
32. https://docs.astral.sh/ruff/rules/deprecated-import/
33. https://ast-grep.github.io/reference/yaml/fix.html
34. https://github.com/meta/jscodeshift
35. https://github.com/Instagram/LibCST
36. https://github.com/openrewrite/rewrite
37. https://knip.dev/features/auto-fix
38. https://eslint.org/docs/latest/use/suppressions
39. https://detekt.dev/docs/gettingstarted/cli
40. https://github.com/realm/SwiftLint
41. https://staticcheck.dev/docs/configuration/
42. https://github.com/golangci/golangci-lint/blob/HEAD/.golangci.reference.yml
43. https://eslint.org/docs/latest/use/configure/rules#report-unused-eslint-disable-comments
44. https://knip.dev/reference/configuration-hints
45. https://ast-grep.github.io/guide/project/severity.html
46. https://github.com/realm/SwiftLint/blob/main/Source/SwiftLintFramework/Rules/SuperfluousDisableCommandRule.swift
47. https://doc.rust-lang.org/reference/attributes/diagnostics.html
48. https://knip.dev/reference/cli
49. https://mypy.readthedocs.io/en/stable/error_code_list2.html
50. https://github.com/microsoft/pyright/blob/HEAD/docs/configuration.md
51. https://docs.openrewrite.org/running-recipes/running-rewrite-on-a-maven-project-without-modifying-the-build
52. https://docs.semgrep.dev/licensing
53. https://docs.codemod.com/community/cli/telemetry.md
54. https://devblogs.microsoft.com/typescript/announcing-typescript-7-0/
55. GitHub API licence fields: https://github.com/golangci/golangci-lint and https://github.com/albertas/deadcode

---

## 5. Gaps

- **Run times.** Published numbers exist only for knip (maintainer benchmark), Ruff (vendor) and Periphery Pro (vendor). The deadcode post, staticcheck, vulture, deptry, cargo-machete, cargo-shear, cargo-semver-checks, ast-grep, OpenRewrite and Semgrep publish none. The program's own bench must measure them.
- **Kotlin.** I found no open-source tool that reports unused public or internal declarations across modules; detekt covers private declarations, parameters and locals. Applying `ReplaceWith` in bulk outside the IDE: the only candidate seen is OpenRewrite's `ReplaceKotlinMethod` in `rewrite-migrate-kotlin`, whose 0.7.0 POM says Moderne Proprietary. I saw it only in a search result and did not open its page. A Kotlin compiler flag to turn deprecation warnings alone into errors (like Swift's `-Werror DeprecatedDeclaration`) was not verified.
- **Swift.** No maintained open-source codemod CLI found; swift-syntax is a library. Periphery Pro's pricing, configuration file, exit codes and baseline format were not checked.
- **OpenRewrite access.** The pages read don't say how a non-customer gets a Code Genome Project download token or what it costs. They say open-source recipes are "available to any authenticated user", but don't describe sign-up. I did not check whether older MSAL recipe versions left on Maven Central may still be used under their original terms.
- **TypeScript 7.1.** npm shows `7.1.0-beta` and `7.1.1-rc` on 2026-12-08. Whether typescript-eslint, ts-morph or ts-unused-exports support the new 7.1 API was not checked.
- **Baseline staleness** in detekt and SwiftLint is not documented. Whether cargo-shear's redundant-ignore report changes the exit code was not checked.
- **ast-grep** does not document how fixes handle indentation. Its releases publish no checksums or signatures (inference from the asset list).
- **Codemod CLI** package format and the licences of registry codemods were not checked. Neither were **Opengrep** autofix parity and telemetry.
- **Comby** v2 timing is unknown.
- **Runtime evidence.** No open-source tool here combines static reachability with production usage data the way Meta's SCARF does. That remains judgment the program has to supply, for example by requiring human review of deletions of anything reachable by reflection, routes or plugins (inference).
- **Python dead functions with a safe automatic fix.** vulture finds them but does not fix them. Python `deadcode` fixes them but is AGPL-3.0. I did not verify whether Ruff has any cross-module dead-code rule.
