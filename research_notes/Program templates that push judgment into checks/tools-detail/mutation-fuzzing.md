# Tools for templates 3 and 4: mutation testing, property-based testing and fuzzing

Group: mutation-fuzzing. Sources fetched on 2026-12-08.

How to read this file:

- Maintenance data comes from the GitHub REST API (`archived`, `pushed_at`, licence, `releases/latest`, commit counts for the last 12 months) and from the package registries (npm, PyPI, crates.io, Maven Central, Gradle Plugin Portal, Go module proxy). All were read on 2026-12-08. No repository named here is archived.
- "Vendor" marks a number a project published about itself. "Inference" marks my own reading, not a published fact.
- Links to files on GitHub are pinned to the commit that was current when I read them.
- The quotes behind the facts are in `notes-folder/Program templates that push judgment into checks/evidence-tools-mutation-fuzzing.md`.
- Each table has its own numbered source list. Numbers restart in each list.

---

## 1. Mutation testing

### Go

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| Gremlins | Mutation testing for Go. Runs `go test` per mutant, through `go test -overlay` since v0.8.0 [1] | Apache-2.0 [10] | v0.8.0, 2026-12-06 (v0.7.0 2026-12-01, v0.6.0 2025-12-06). Active [1][10] | `go install github.com/go-gremlins/gremlins/cmd/gremlins@v0.8.0` [4], or pin in go.mod with `go get -tool` (Go 1.24+) [9]. Homebrew cask, Docker `X.Y.Z` tags. Release archives come with `checksums.txt`; no signatures found [1][10] | `.gremlins.yaml`, looked up in the current dir, module root, `/etc/gremlins`, XDG config and HOME; `GREMLINS_` env vars [3]. Since v0.8.0 an unknown key fails the run [1] | `-o file.json` (fields such as `test_efficacy`, `mutations_coverage`, `mutants_total`; `end_line`/`end_column` per mutation since v0.8.0) [1][2]; `--ci-output` writes `key=value` lines [2]. Exit codes documented as stable: 0, 1, 10, 11, 12, 13-18, 19, 20, 130 [2] | None published. v0.8.0 says runs are faster with `-overlay` and `--test-selection`, without numbers [1] | `--diff <git ref>` tests only mutants in changed code [2]. `--threshold-efficacy` (exit 10) and `--threshold-mcover` (exit 11) default to 0, "not enforced" [2][3]. Efficacy = killed / (killed + lived) [2]. `--fail-on timed-out,errored` (exit 12). Timeout = coverage run time x 5, plus `--timeout-max` [2]. Stable mutant IDs and `--mutant` reruns; exit 19 "when no mutant reached a verdict" [1]. Open issue #365 plans an agent loop: diff, machine output, single-mutant reruns, an agent skill [5] |
| go-mutesting, avito-tech fork | Fork of zimmski/go-mutesting with a config file and JSON/HTML reports [6] | MIT [10] | Tag v2.3.1, 2025-12-26; last commit 2026-10-02 (15 commits in 12 months) [10] | README: `go install -v github.com/avito-tech/go-mutesting/...` [6]. The v2 tags fail through the Go proxy ("go.mod has non-.../v2 module path"), so pin a commit pseudo-version such as `v0.0.0-20261002081621-9ce5f731e321` [11] | YAML file passed with `--config`; no default file. Keys: `skip_without_test`, `skip_with_build_tags`, `json_output`, `html_output`, `silent_mode`, `exclude_dirs` [6] | `report.json` (when `json_output`), `go-mutesting-report.html`; console line "The mutation score is ..." [6] | None published | `--blacklist` takes a file of MD5 checksums of false-positive mutants; the README says this "is currently badly implemented" because any source change changes all checksums [6]. I found no threshold flag in the README (source not read) |
| go-mutesting, zimmski original | The original Go mutation tester [7] | MIT [10] | v1.2, 2021-06-10; no commits in the last 12 months [10] | Not recommended | - | - | - | Inactive. Use Gremlins or the avito fork (inference) |
| ooze | Go mutation testing that runs as a Go test (`ooze.Release(t)` behind a build tag) [8] | MIT [10] | Tags v0.3.0 and v0.3.1 are retracted in go.mod; latest usable tag v0.2.0, 2023-02-13. 20 untagged commits in 12 months, last 2026-08-19 [10][11] | `go get github.com/gtramontina/ooze` [8]; `@latest` resolves to v0.2.0, so pin v0.2.0 or a pseudo-version of main [11] | Options in Go code: `WithMinimumThreshold` (default 1.0), `WithTestCommand` (default `go test -count=1 ./...`), `Parallel`, `IgnoreSourceFiles`, `WithViruses` [8] | Printed report. "It will also exit with a non-zero exit code if the mutation score is below the minimum threshold" [8] | None published | Default threshold 1.0 means every mutant must die [8]. Run the suite first: with a failing suite, "Ooze will report as if all mutants have been killed" [8] |

Sources

1. Gremlins v0.8.0 release notes. https://github.com/go-gremlins/gremlins/releases/tag/v0.8.0
2. Gremlins `unleash` command docs. https://gremlins.dev/latest/usage/commands/unleash/
3. Gremlins configuration docs. https://gremlins.dev/latest/usage/configuration/
4. Gremlins install docs. https://gremlins.dev/latest/install/
5. Gremlins issue #365, "Make Gremlins work well with coding agents", opened 2026-12-01. https://github.com/go-gremlins/gremlins/issues/365
6. avito-tech/go-mutesting README and `config.yml.dist`. https://github.com/avito-tech/go-mutesting/blob/9ce5f731e321/README.md
7. zimmski/go-mutesting. https://github.com/zimmski/go-mutesting
8. ooze readme. https://github.com/gtramontina/ooze/blob/87c15dcb1804/readme.md
9. Go 1.24 release notes, tool directives. https://go.dev/doc/go1.24
10. GitHub REST API: `repos/<owner>/<repo>`, `releases/latest`, `commits?since=2025-12-08`, read 2026-12-08.
11. Go module proxy: https://proxy.golang.org/github.com/avito-tech/go-mutesting/v2/@latest (error), https://proxy.golang.org/github.com/gtramontina/ooze/@v/list and https://proxy.golang.org/github.com/gtramontina/ooze/@v/v0.3.1.mod (retract block)

### TypeScript and JavaScript

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| StrykerJS (`@stryker-mutator/core`) | Mutation testing for JS and TS, with test-runner plugins [1] | Apache-2.0 [14] | 10.1.1, 2026-10-23; 10.0.0 was 2026-08-14. Active [11][13] | `npm i -D @stryker-mutator/core@10.1.1` plus a runner plugin. The lockfile holds the sha512 integrity. npm provenance attestation (SLSA v1) is published; check with `npm audit signatures` [11][12] | `stryker.config.{json,js,mjs,cjs}`, also `stryker.conf.*` and dot-prefixed names; JSON schema in `node_modules/@stryker-mutator/core/schema/` [2]. `thresholds` has no command-line flag; config file only [1] | `json` reporter writes `reports/mutation/mutation.json` in the report schema; `html`; `dashboard` [1]. Exit code 1 when the score is below `break` [1] | Vendor: mutation switching gave "20% to 70%" more speed ("In our experience", 2020) [5]; `perTest` coverage "usually between 40% and 60%" faster [5]. Incremental mode: no measured savings published [3][4] | Thresholds default `high` 80, `low` 60, `break` null, which never fails a build [1]. `--incremental` reuses `reports/stryker-incremental.json`; keep it as a CI artifact, not in source control [3][4]. No git-diff option exists (none in the changelog) [13]; `--mutate "src/a.ts:10-42"` line ranges can target changed hunks (inference from [1]). `coverageAnalysis: perTest` is the default [1]. Timeout from `timeoutMS` 5000 and `timeoutFactor` 1.5 [1]. Timeouts count as detected [8]. `// Stryker disable next-line <mutator>: reason` makes the mutant Ignored, outside the score [7] |
| TypeScript checker (`@stryker-mutator/typescript-checker`) | Type-checks each mutant; invalid ones become `CompileError` [6] | Apache-2.0 [11] | 10.1.1, 2026-10-23 [11] | `npm i -D @stryker-mutator/typescript-checker@10.1.1` [6][11] | `"checkers": ["typescript"]`, `"tsconfigFile": "tsconfig.json"` [6] | Status in the JSON report [6] | `prioritizePerformanceOverAccuracy` defaults to true; false "may take (way) longer" [6] | Always overrides `allowUnreachableCode`, `noUnusedLocals`, `noUnusedParameters` to avoid false positives [6] |
| mutation-testing-report-schema | JSON schema for mutation reports, shared across tools [9] | Apache-2.0 [11] | 3.9.0, 2026-07-27 [11] | `npm i mutation-testing-report-schema@3.9.0`, or the unpkg URL for other languages [9] | - | Schema id `http://stryker-mutator.io/report.schema.json`. Required: `schemaVersion`, `thresholds`, `files`; also `testFiles`, `performance`, `framework`, `system`, `config`, `projectRoot`. Statuses: Killed, Survived, NoCoverage, CompileError, RuntimeError, Timeout, Ignored, Pending [9] | - | Score = detected / valid x 100, with detected = killed + timeout; a covered-code score = detected / covered x 100 [8]. Producers: StrykerJS, Muter (`--format stryker`), PIT through a plugin (see the Swift and JVM tables) |
| Stryker Dashboard | Hosted report store with a score badge [10] | "free to use and open source" [10] | Not checked | `dashboard` reporter plus `STRYKER_DASHBOARD_API_KEY` [10] | `dashboard` options (`project`, `version`, `module`, `baseUrl`, `reportType`) [1] | Full report, or score only [10] | - | "Supports all mutation testing frameworks" that emit the schema [10]. Uploading reports sends source code to a third party (inference) |

Sources

1. StrykerJS configuration docs (source). https://github.com/stryker-mutator/stryker-js/blob/43a059b3b8535d2bca9f411b472334e6183cbaea/docs/configuration.md (rendered: https://stryker-mutator.io/docs/stryker-js/configuration/)
2. StrykerJS config file docs. https://stryker-mutator.io/docs/stryker-js/config-file/
3. StrykerJS incremental docs. https://stryker-mutator.io/docs/stryker-js/incremental/
4. "Announcing incremental mode", 2022-09-06. https://stryker-mutator.io/blog/announcing-incremental-mode/
5. "Announcing Stryker 4.0 - Mutation Switching", 2020-10-07. https://stryker-mutator.io/blog/announcing-stryker-4-mutation-switching/
6. TypeScript checker docs. https://stryker-mutator.io/docs/stryker-js/typescript-checker/
7. Disable mutants docs. https://stryker-mutator.io/docs/stryker-js/disable-mutants/
8. Mutant states and metrics. https://stryker-mutator.io/docs/mutation-testing-elements/mutant-states-and-metrics/
9. Report schema package and schema file. https://github.com/stryker-mutator/mutation-testing-elements/tree/master/packages/report-schema and https://github.com/stryker-mutator/mutation-testing-elements/blob/c5e66095dec8/packages/report-schema/src/mutation-testing-report-schema.json
10. Stryker Dashboard docs. https://stryker-mutator.io/docs/General/dashboard/
11. npm registry: https://registry.npmjs.org/@stryker-mutator/core, `@stryker-mutator/typescript-checker`, `mutation-testing-report-schema` (versions, dates, `dist.attestations`), read 2026-12-08.
12. npm provenance docs. https://docs.npmjs.com/generating-provenance-statements
13. StrykerJS CHANGELOG. https://github.com/stryker-mutator/stryker-js/blob/43a059b3b8535d2bca9f411b472334e6183cbaea/CHANGELOG.md
14. GitHub REST API reads, 2026-12-08.

### Python

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| mutmut | Mutation testing for Python with pytest. Version 3 mutates functions that tests call and forks one child per mutant [1][3] | BSD-3-Clause [4] | PyPI 3.10.0, 2026-12-02. The GitHub "latest release" lags at 3.8.0 (2026-09-12), so read PyPI [4][10] | `pip install mutmut==3.10.0`; hash-check with `--require-hashes` [9]. No PyPI attestation on the 3.10.0 wheel [4] | `[tool.mutmut]` in pyproject.toml or `[mutmut]` in setup.cfg: `source_paths`, `also_copy`, `do_not_mutate_patterns`, `disable_mutation_types`, `type_check_command`, `process_isolation`, `mutants_dir`, `cache_invalidation_files`, `on_dependency_change` [1][3] | `mutants/` holds per-file `.meta` data and `mutmut-stats.json`; `mutmut results` prints non-killed mutants; `mutmut export-cicd-stats` writes `mutants/mutmut-cicd-stats.json` (killed, survived, total, no_tests, skipped, suspicious, timeout, segfault); `mutmut badge` [1][2] | None published; "Parallel and fast execution" (vendor, no numbers) [1] | No threshold flag. Gate on the cicd-stats JSON; a source comment says it exists "to block pull requests from merging if mutation score is too low" [2]. Reruns only mutants in functions whose source changed; warns about changed non-Python files found by git, and `on_dependency_change = "rerun"` forces a rerun [1]. Python 3.12+ picks tests per line with `sys.monitoring` [1]. Windows uses `spawn`, "which is slower" [1]. Timeout `(baseline + 1.0) x 15` sits under "Unstable configs" [1]. No diff mode |
| Cosmic Ray | Mutation testing for Python 3 with a SQLite session and pluggable distributors [5][6][8] | MIT [10] | 8.9.0, 2026-11-10. Active [4][10] | `pip install cosmic-ray==8.9.0`; a PyPI provenance attestation is published [4] | TOML: `[cosmic-ray]` with `module-path`, `timeout`, `excluded-modules`, `test-command`, `[cosmic-ray.distributor]`; `cosmic-ray new-config` writes it [6] | Session `.sqlite`; `cr-report`, `cr-html`, `cr-xml` (a `testsuite` XML report), `cr-badge`; `cr-rate --fail-over N` exits 1 when survival exceeds N%, and `--estimate` uses a confidence interval [7] | None published. The default `local` distributor "only runs one mutation at a time" [6] | `cr-filter-git` skips mutations outside "edited or new lines" against a branch, default `master` [5]. `cr-filter-pragma` (`# pragma: no mutate`) and `cr-filter-operators` (regex) exist mainly for equivalent mutants [5]. The `timeout` must be long enough for all real tests [6] |

Sources

1. mutmut README. https://github.com/boxed/mutmut/blob/7b16732c005e/README.rst
2. mutmut CLI source (`export_cicd_stats`, `results`). https://github.com/boxed/mutmut/blob/7b16732c005e/src/mutmut/__main__.py
3. mutmut docs. https://mutmut.readthedocs.io/en/latest/
4. PyPI JSON API (https://pypi.org/pypi/mutmut/json, https://pypi.org/pypi/cosmic-ray/json) and the PyPI integrity API (`/integrity/<project>/<version>/<file>/provenance`), read 2026-12-08.
5. Cosmic Ray filters how-to. https://github.com/sixty-north/cosmic-ray/blob/be11371def3d/docs/source/how-tos/filters.rst
6. Cosmic Ray tutorial and its sample config. https://github.com/sixty-north/cosmic-ray/blob/be11371def3d/docs/source/tutorials/intro/index.rst and `tutorial.toml.1` in the same folder
7. Cosmic Ray tools: `survival_rate.py`, `xml.py`, console scripts in `pyproject.toml`. https://github.com/sixty-north/cosmic-ray/blob/be11371def3d/src/cosmic_ray/tools/survival_rate.py
8. Cosmic Ray docs index. https://cosmic-ray.readthedocs.io/en/latest/
9. pip secure installs (hash-checking mode). https://pip.pypa.io/en/stable/topics/secure-installs/
10. GitHub REST API reads, 2026-12-08.

### Rust

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| cargo-mutants | Injects bugs into Rust code and checks that tests catch them [10] | MIT [10] | 27.1.0, 2026-06-02 (crates.io and GitHub); last push 2026-10-19 [10][11] | `cargo install --locked cargo-mutants` (add `--version 27.1.0`), `cargo binstall`, or `taiki-e/install-action`, which fetches a release binary [1][9]. Release binaries have no checksum files [10] | `.cargo/mutants.toml`; "recommended that the config file be checked in" [2]. JSON schema at json.schemastore.org; `--config FILE`, `--no-config` [2] | `mutants.out/` with `outcomes.json`, `mutants.json`, `caught.txt`, `missed.txt`, `timeout.txt`, `unviable.txt`, `diff/`, `logs/`; format "subject to change" [3]. `--list --json` [4]. Exit codes: 0 all caught, 1 usage, 2 missed mutants, 3 timeouts, 4 baseline failing, 5 and 6 bad `--in-diff` input, 70 internal [5] | Run time is "roughly, the product of the number of viable mutations multiplied by the time to run the test suite" [6]. Vendor: mold "can give a 20% performance improvement"; Wild "cut the time ... by more than half" on one tree; a ramdisk helps "significantly" [7] | `--in-diff git.diff` tests only mutants that overlap the diff; a tests-only diff runs no mutants; "not a substitute for a full test run" [8]. `--shard k/n`, "8 to 32 shards might be a good place to start" [8]. `--iterate` skips mutants already caught [4]. Test timeout 5x baseline, minimum 20 s [8]. `--test-tool=nextest` does not run doctests [9]. `#[mutants::skip]` and `#[mutants::exclude_re("...")]` [4]. Order is shuffled unless `--no-shuffle`; results are deterministic if the tests are [4]. Any missed mutant fails the run; there is no score threshold [5] |

Sources

1. cargo-mutants book, installation and CI chapters. https://github.com/sourcefrog/cargo-mutants/blob/6c720ae82a17/book/src/installation.md and https://mutants.rs/ci.html
2. Config file chapter. https://github.com/sourcefrog/cargo-mutants/blob/6c720ae82a17/book/src/config-file.md
3. The `mutants.out` directory. https://mutants.rs/mutants-out.html
4. Listing, skip attributes, iterating, stability chapters. https://github.com/sourcefrog/cargo-mutants/blob/6c720ae82a17/book/src/list.md, `attrs.md`, `iterate.md`, `stability.md` in the same folder
5. Exit codes. https://mutants.rs/exit-codes.html
6. Goals chapter. https://github.com/sourcefrog/cargo-mutants/blob/6c720ae82a17/book/src/goals.md
7. Improving performance. https://mutants.rs/performance.html
8. Testing code changed in a diff, sharding, timeouts; PR workflow example. https://mutants.rs/in-diff.html, https://mutants.rs/shards.html, https://mutants.rs/timeouts.html, https://github.com/sourcefrog/cargo-mutants/blob/6c720ae82a17/examples/workflows/in-diff.yml
9. Using nextest. https://mutants.rs/nextest.html
10. GitHub REST API reads (repo, release assets), 2026-12-08.
11. crates.io API. https://crates.io/api/v1/crates/cargo-mutants

### Swift

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| Muter | Mutation testing for Swift, for Xcode projects and SwiftPM [1] | MIT [3] | Release 17, 2026-11-25, the first since 16. Now needs macOS 13 or later [2][3] | `mise use github:muter-mutation-testing/muter@17`; the README says "Use an exact version" [1]. Homebrew tap builds from source. The release tarball ships a `.sha256` file [1][3] | `muter.conf.yml`, created by `muter init`; "You should version control your configuration file" [1]. Keys: `executable`, `arguments`, `exclude`, `excludeCalls`, `coverageThreshold`, `mutationTestTimeout`, `mutationTestWorkers` [1] | `--format` plain (default), json, html, xcode, stryker; `-o` writes a file. The `stryker` format follows the report schema [1] | None published | CI recipe passes `git diff --name-only HEAD HEAD~1` to `--files-to-mutate`, so scope is per file, not per line [1]. No score gate documented. Timeout defaults to 3x the baseline run, never under 10 s [1]. `// muter:disable` makes mutants Ignored [1]. Parallel workers only for SwiftPM [1]. Release 17 says earlier scores were wrong: "many projects saw 0%, or false survivors" [2] |

Sources

1. Muter README. https://github.com/muter-mutation-testing/muter/blob/4b81d78a0d10/README.md
2. Muter release 17 notes. https://github.com/muter-mutation-testing/muter/releases/tag/17
3. GitHub REST API reads (repo, release assets), 2026-12-08.

### Kotlin and JVM

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| PIT (pitest, `pitest-maven`) | Bytecode mutation testing for Java and the JVM [1][2] | Apache-2.0 [11] | 1.30.2, 2026-11-05. The 1.25.x line jumped to 1.30.0 after a release was mislabelled 1.29.10 [2][11] | `org.pitest:pitest-maven:1.30.2` from Maven Central; `.asc` signatures are published [11]. JUnit 5 needs `pitest-junit5-plugin` [2] | Plugin `<configuration>` in pom.xml (or the Gradle block below): `targetClasses`, `targetTests`, `mutators` (DEFAULTS, STRONGER, ALL), `mutationThreshold`, `coverageThreshold`, `testStrengthThreshold`, `maxSurviving`, `timeoutFactor`, `timeoutConstant`, history files, `features` [3][4] | `outputFormats` HTML (default), XML, CSV [3]. Schema JSON and HTML via a plugin (row below). The build fails under a threshold [3] | Vendor: "can analyse in minutes what would take earlier systems days" [1]. History mode: no numbers [5] | `mutationThreshold` and `testStrengthThreshold` default 0; `maxSurviving` defaults to -1, off [4]. Incremental analysis through history files is "an experimental feature", built on an assumption that "is currently **unproven**" [5]. The SCM goal for changed files was removed in 1.18.0 [2]. One thread by default [3]. Timeout = normal time x 1.25 + 4000 ms [3]. Default operators are chosen to "minimise the number of equivalent mutations" [6] |
| gradle-pitest-plugin (`info.solidsoft.pitest`) | Gradle plugin for PIT [7] | Apache-2.0 (`LICENSE-2.0.txt`; the GitHub API reports no licence) [7][11] | 1.19.0, 2026-03-29 on the Gradle Plugin Portal; Maven Central stops at 1.15.0 (2023) [11] | `id("info.solidsoft.pitest") version "1.19.0"`; `pitestVersion` picks PIT [7] | `pitest { ... }` block, including `mutationThreshold`, `maxSurviving`, `historyInputLocation`, `enableDefaultIncrementalAnalysis`, `outputFormats` [7] | As PIT | - | - |
| Arcmutate (commercial) | Plugins for PIT: Kotlin, git and pull-request integration, extended operators, Spring, Android, accelerator [8][9] | Proprietary. POMs say "Usage requires the purchase (or grant) of a licence key" [11]. Vendor site: free licences for open-source projects; Base $8 and Pro $12 per user per month [9] | `base` 1.7.3 (2026-11-05), Kotlin plugin 1.5.2 (2026-10-26), git plugin 2.4.1 (2026-11-09) on Maven Central [11] | Add as dependencies of `pitest-maven` or the Gradle `pitest` configuration; licence file `arcmutate-licence.txt` at the project root [10] | As PIT | `gitci` JSON feeds the GitHub, GitLab, Bitbucket and Azure DevOps integrations [8] | Vendor: incremental analysis is "10x faster than full analysis" [9] | Git mode analyses "only code modified between the specified git refs", by default only changed lines; `scope` is `line` or `class` [8]. The Kotlin plugin filters mutants from compiler-generated code and needs pitest 1.22.0 or later [10] |
| pitest-mutation-testing-elements-plugin | Maps PIT results to the Stryker report schema [12] | Apache-2.0 [11] | 0.7.1, 2026-03-16 [11] | `io.github.wmaarts:pitest-mutation-testing-elements-plugin` as a PIT plugin dependency [12] | `outputFormats`: `JSON`, `HTML2` [12] | Schema JSON [12] | - | One parser could read JVM, JS and Swift results this way (inference) |

Sources

1. pitest.org home page. https://pitest.org/
2. PIT README with release notes. https://github.com/hcoles/pitest/blob/1c6bfcdfdc60/README.md
3. PIT Maven quickstart. https://pitest.org/quickstart/maven/
4. `PitMojo.java` parameter defaults. https://github.com/hcoles/pitest/blob/1c6bfcdfdc6078313f5377b31630331e3fb56a33/pitest-maven/src/main/java/org/pitest/maven/PitMojo.java
5. PIT incremental analysis. https://pitest.org/quickstart/incremental_analysis/
6. PIT mutation operators. https://pitest.org/quickstart/mutators/
7. gradle-pitest-plugin README and extension source. https://github.com/szpak/gradle-pitest-plugin/blob/5052c431746d/README.md
8. Arcmutate docs index and git integration. https://docs.arcmutate.com/ and https://docs.arcmutate.com/docs/git-integration.html
9. Arcmutate site summary (vendor). https://www.arcmutate.com/llms.txt
10. Arcmutate Kotlin plugin and licence terms. https://docs.arcmutate.com/docs/kotlin.html and https://docs.arcmutate.com/licence
11. Maven Central `maven-metadata.xml`, POM licence blocks and `.asc` files (https://repo1.maven.org/maven2/org/pitest/, `com/arcmutate/`, `io/github/wmaarts/`), the Gradle Plugin Portal metadata, and GitHub API reads, 2026-12-08.
12. pitest-mutation-testing-elements-plugin README. https://github.com/Wmaarts/pitest-mutation-testing-elements-plugin/blob/78db47905fb0/README.md

### Diff-based mutation testing at Google and Meta

- Google mutates only changed code during code review, not the whole code base [1]. It produces "only a single mutant in a line" and skips "arid nodes" through more than a hundred hand-written rules [2]. In the evaluation, 776,740 changelists produced 16,935,148 mutants, of which 2,110,489 were surfaced [2]. "82% of all surfaced mutants with feedback were labeled as productive by developers", up from 80% to 89% after suppression rules [2]. Findings are advisory: they "do not need to be resolved by the author before submission" unless a reviewer marks them mandatory [2]. Per-change analysis time is not published; resolving one mutant "takes several minutes" of developer time [2].
- A second Google study of almost 15 million mutants found that developers who saw mutants "write more tests, and actively improve their test suites" [3].
- Facebook (2021): of more than 15,000 mutants, "more than half of the generated mutants survive"; of 26 developers, "almost half" would act on the mutant shown to them [4].
- Meta ACH (2025) uses an LLM to write a few targeted mutants, filter equivalent ones, and write tests that kill them. On 10,795 Android Kotlin classes it made 9,095 mutants and 571 tests; engineers accepted 73% of the tests. Its LLM equivalent-mutant detector had precision 0.79 and recall 0.47, "rising to 0.95 and 0.96 with simple pre-processing" [5].
- Meta "Catching JiTTests" (post dated 2026-10-29) generates tests at diff time that are "designed to fail" on the change. It reports "a 60% rate of true positives" and 74 serious privacy bugs caught "at the diff stage" in the first half of 2026 [6].

Sources

1. Petrovic, Ivankovic, Fraser, Just, "Practical Mutation Testing at Scale" (abstract), 2021. https://arxiv.org/abs/2102.11378
2. Same paper, full text (ar5iv HTML), sections 2.2, 2.4, 4.1, 5.1. https://ar5iv.labs.arxiv.org/html/2102.11378
3. Petrovic et al., "Does mutation testing improve testing practices?", ICSE 2021. https://arxiv.org/abs/2103.07189
4. Beller et al., "What It Would Take to Use Mutation Testing in Industry: A Study at Facebook". https://arxiv.org/abs/2010.13464
5. Foster et al., "Mutation-Guided LLM-based Test Generation at Meta", 2025. https://arxiv.org/abs/2501.12862
6. Meta Engineering, "Catching bugs before they land: JiTTesting's human-on-the-loop approach at full scale", 2026-10-29. https://engineering.fb.com/ai-research/catching-bugs-before-they-land-jittestings-human-on-the-loop-approach-at-full-scale/

---

## 2. Property-based testing

### Go

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| rapid (`pgregory.net/rapid`) | Property-based testing for Go with shrinking and state-machine tests [1] | MPL-2.0 [5] | v1.3.0: tag 2026-03-30, GitHub release 2026-04-30; last push 2026-09-04. README: "Rapid is stable" [1][5][6] | `require pgregory.net/rapid v1.3.0` in go.mod, checked by go.sum [6] | Flags, each with a `RAPID_*` env var: `-rapid.checks` (default 100), `-rapid.steps` (30), `-rapid.seed`, `-rapid.failfile`, `-rapid.nofailfile`, `-rapid.shrinktime` (30 s) [1][2] | `go test` output (`-json` available [7]). On failure it prints `-rapid.failfile="..." (or -rapid.seed=N)` [2] | None published | Failing cases are saved under `testdata/rapid/<TestName>/` and re-run first: "Persistence and automatic re-running of minimized failing test cases" [1][2]. Commit those files (inference). `rapid.MakeFuzz` turns a property into a native Go fuzz target [1] |
| gopter | ScalaCheck-style property testing for Go [3] | MIT [5] | Latest tag v0.2.11, 2024-04-03 (GitHub "latest release" is v0.2.8 from 2020); 6 commits in 12 months, last 2026-04-20 [5][6] | go.mod pin [6] | Go code: `gopter.DefaultTestParameters()` [3] | `go test` output | - | `MinSuccessfulTests` 100, `MaxDiscardRatio` 5; the seed is random unless `DefaultTestParametersWithSeed` is used [3]. Low activity |
| testing/quick (stdlib) | Black-box random checks in the standard library [4] | BSD-3-Clause (Go) | Ships with Go. "The testing/quick package is frozen and is not accepting new features" [4] | Go toolchain | `-quickchecks` flag, default 100 [4] | `go test` output | - | No shrinkers; gopter lists "Shrinkers" as a main difference [3]. Prefer rapid (inference) |

Sources

1. rapid README and package docs. https://github.com/flyingmutant/rapid/blob/6706a6fd8373/README.md and https://pkg.go.dev/pgregory.net/rapid
2. rapid source: `engine.go` (flags, defaults, failure message), `persist.go` (fail-file path). https://github.com/flyingmutant/rapid/blob/6706a6fd8373/engine.go
3. gopter README and `test_parameters.go`. https://github.com/leanovate/gopter/blob/967a5004fb70/README.md
4. `testing/quick` package source. https://github.com/golang/go/blob/594a7effb57b/src/testing/quick/quick.go
5. GitHub REST API reads, 2026-12-08.
6. Go module proxy `@latest` for `pgregory.net/rapid` and `github.com/leanovate/gopter`, read 2026-12-08.
7. `go help testflag` text in `cmd/go/alldocs.go`. https://github.com/golang/go/blob/594a7effb57b/src/cmd/go/alldocs.go

### TypeScript and JavaScript

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| fast-check | Property-based testing for JS and TS, with shrinking and replay [1] | MIT [4] | 4.11.0, 2026-11-21 on npm. The GitHub "latest release" is a codemod tag, so read npm. Very active [4][5] | `npm i -D fast-check@4.11.0`; bindings `@fast-check/vitest` 0.6.2 and `@fast-check/jest` 3.0.1; npm provenance attestation published [4] | `fc.configureGlobal({ numRuns })` in the test framework's setup file; it "fully resets" global settings [2]. Per-call parameters [1] | Error text with `Counterexample`, `Shrunk N time(s)` and `{ seed, path, endOnFailure: true }` [3] | None published | `numRuns` defaults to 100; `seed` defaults to `Date.now()`, so each run tries new inputs [1]. Replay with `seed` plus `path` [1][3]. `examples` adds fixed inputs tested "at every run" [1]. I found no CI profile in the docs read |

Sources

1. fast-check `Parameters.ts` (seed, numRuns, path, examples, endOnFailure). https://github.com/dubzzz/fast-check/blob/28d70c0e0680/packages/fast-check/src/check/runner/configuration/Parameters.ts
2. fast-check global settings. https://fast-check.dev/docs/configuration/global-settings/
3. fast-check custom reports and reading reports. https://fast-check.dev/docs/configuration/custom-reports/ and https://github.com/dubzzz/fast-check/blob/28d70c0e0680/website/docs/tutorials/quick-start/read-test-reports.md
4. npm registry reads (`fast-check`, `@fast-check/vitest`, `@fast-check/jest`), 2026-12-08.
5. GitHub REST API reads, 2026-12-08.

### Python

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| Hypothesis | Property-based testing for Python with shrinking, an example database and stateful tests [1] | MPL-2.0 (PyPI and pyproject; the GitHub API says NOASSERTION) [4][5] | 6.170.35, 2026-12-08. Releases ship continuously [4] | `pip install hypothesis==6.170.35`. Requires Python >= 3.11; now built with maturin, so compiled abi3 wheels plus an sdist [4][5]. No PyPI attestation on the files checked [4] | Settings profiles in code: `settings.register_profile`, `settings.load_profile`, `@settings(...)`. Built-in `default` and `ci` profiles; `ci` is active when `CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `TF_BUILD` or other CI variables are set [1][2] | pytest output. In CI it prints an `@reproduce_failure(...)` line because `print_blob` is true there [2][3] | Deadline of 200 ms per test case by default; none in CI [2] | `max_examples` defaults to 100 [2]. The `ci` profile sets `derandomize=True`, `deadline=None`, `database=None`, `print_blob=True` and suppresses `too_slow` [2]. The database lives in `.hypothesis/examples`; commit it only with an exact Hypothesis pin [3]. `GitHubArtifactDatabase` shares CI finds with developers [3]. `@reproduce_failure` is "not intended to be a permanent addition"; `@example(...)` is the permanent fix [3]. `Flaky`, `FlakyFailure`, `FlakyStrategyDefinition` report non-determinism [3] |
| CrossHair | Symbolic execution with an SMT solver that searches for counterexamples to contracts; can also generate tests and compare behavior [6] | MIT; some files Apache-2.0 or PSF (the GitHub API says NOASSERTION) [6] | 0.0.117, 2026-12-08; still 0.0.x [4] | `pip install crosshair-tool==0.0.117`; "supported only on Python 3.9+ and only on CPython" [6] | Contracts in code; `crosshair check`, `watch`, `cover`, `diffbehavior` [6]. Hypothesis backend through `hypothesis-crosshair` 0.0.33 [4][6] | Not documented in the pages read | None published | Hypothesis marks alternative backends "EXPERIMENTAL AND UNSTABLE" [2]. "The absence of a counterexample does not guarantee that the property holds"; only deterministic behavior can be analyzed; "CrossHair will actually run your code" [6] |

Sources

1. Hypothesis API reference (settings, profiles, health checks). https://hypothesis.readthedocs.io/en/latest/reference/api.html
2. Hypothesis `_settings.py` (profiles, CI detection, defaults, docstrings). https://github.com/HypothesisWorks/hypothesis/blob/e7d91f161bb993feb4eb520c7759703aa607615f/hypothesis/src/hypothesis/_settings.py
3. Hypothesis `database.py`, `core.py` (`example`, `reproduce_failure`) and `errors.py`. https://github.com/HypothesisWorks/hypothesis/blob/e7d91f161bb993feb4eb520c7759703aa607615f/hypothesis/src/hypothesis/database.py
4. PyPI JSON API and integrity API for `hypothesis`, `crosshair-tool`, `hypothesis-crosshair`, read 2026-12-08.
5. Hypothesis `pyproject.toml` (maturin, `requires-python`, licence). https://github.com/HypothesisWorks/hypothesis/blob/e7d91f161bb993feb4eb520c7759703aa607615f/hypothesis/pyproject.toml
6. CrossHair README, LICENSE, get-started and limitations docs. https://github.com/pschanely/CrossHair/blob/09d21223459b/README.md and https://github.com/pschanely/CrossHair/blob/09d21223459b/doc/source/limitations.rst

### Rust

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| proptest | Hypothesis-style property testing for Rust [3] | MIT OR Apache-2.0 [4] | 1.12.0, 2026-10-10 on crates.io; GitHub releases stop at 0.9.6 (2020). 82 commits in 12 months [4][5] | Dev-dependency in Cargo.toml; `Cargo.lock` "contains exact information about your dependencies" [6] | `ProptestConfig` in code; env vars `PROPTEST_CASES`, `PROPTEST_RNG_SEED`, `PROPTEST_TIMEOUT`, `PROPTEST_MAX_SHRINK_TIME`, `PROPTEST_FORK`, `PROPTEST_DISABLE_FAILURE_PERSISTENCE` [1] | `cargo test` output; seeds of failing cases are written under `proptest-regressions/` [2] | None published | `cases` defaults to 256; the seed is random unless `PROPTEST_RNG_SEED` is set [1]. Regression files: "It is recommended to check these files in to your source control"; they replay "before generating novel cases" [2]. Per-case timeout is off by default [1] |
| quickcheck | QuickCheck for Rust, with shrinking [3] | Unlicense OR MIT [4] | 1.1.0, 2026-02-10 on crates.io; no GitHub releases; 17 commits in 12 months [4][5] | Dev-dependency, `Cargo.lock` [6] | Env vars `QUICKCHECK_TESTS` (default 100), `QUICKCHECK_MAX_TESTS` (10,000), `QUICKCHECK_GENERATOR_SIZE`, `QUICKCHECK_MIN_TESTS_PASSED` [3] | `cargo test` output | - | `src/tester.rs` reads no seed variable and writes no failure file, so a CI failure cannot be replayed by seed (inference from the source) [3]. The README points to proptest for better shrinking [3] |
| bolero | "fuzz and property testing front-end for Rust": one harness runs under `cargo test`, libFuzzer, AFL, honggfuzz or Kani [7] | MIT [4] | 0.13.7, 2026-10-03 [4] | `cargo add --dev bolero`, `cargo install -f cargo-bolero` (pin with `--version`) [7] | Harness in test code (`bolero::check!()`) [7] | `cargo test` and `cargo bolero test` output [7] | - | Runs on stable with `--sanitizer NONE`; sanitizers need nightly [7]. The corpus replays under plain `cargo test` and "should either be commited to the project repository or be stored/restored from storage, like S3" [7] |

Sources

1. proptest `Config` docs. https://docs.rs/proptest/latest/proptest/test_runner/struct.Config.html
2. proptest book, failure persistence. https://proptest-rs.github.io/proptest/proptest/failure-persistence.html
3. quickcheck README and `src/tester.rs`. https://github.com/BurntSushi/quickcheck/blob/eb00091c62db/README.md
4. crates.io API (`proptest`, `quickcheck`, `bolero`), read 2026-12-08.
5. GitHub REST API reads, 2026-12-08.
6. Cargo book, Cargo.toml vs Cargo.lock. https://doc.rust-lang.org/cargo/guide/cargo-toml-vs-cargo-lock.html
7. bolero README and book (unified interface, corpus replay, rust stable). https://github.com/camshaft/bolero/blob/968b6b3510ac/README.md and https://github.com/camshaft/bolero/tree/968b6b3510ac/book/src/features

### Kotlin and JVM

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| Kotest property testing (`io.kotest:kotest-property`) | Property testing in the Kotest framework: generators, shrinking, seeds [1] | Apache-2.0 [4] | 6.2.7, 2026-11-11. Active [4][5] | `io.kotest:kotest-property:6.2.7` from Maven Central; signatures published [5] | `PropTestConfig(...)`; `PropertyTesting.defaultIterationCount` or the system property `kotest.proptest.default.iteration.count`; a project config class [1] | JUnit Platform reports; the seed is printed on failure [1] | None published | 1000 iterations by default [1]. A failed seed is written to `~/.kotest/seeds/<spec>/<testname>`, outside the repository, and reused until the test passes [1]. The docs suggest copying the seed into `PropTestConfig(seed = ...)` as a permanent regression test [1]. `PropertyTesting.failOnSeed` rejects hard-coded seeds; the docs say set it to `false`, but the project's own test sets `true` and expects the error "A seed is specified on this property-test and failOnSeed is true" [1][2] |
| jqwik | Property-based test engine for the JUnit 5 Platform (Java and Kotlin) [3] | EPL-2.0 in `LICENSE.md`. Since 1.10 the user guide adds an "Anti-AI Usage Clause" [3] | 1.10.2, 2026-10-10. README: "Currently, jqwik is in pure maintenance mode" [3][4] | `net.jqwik:jqwik:1.10.2` from Maven Central; `.asc` published [5] | `junit-platform.properties`: `jqwik.tries.default` (1000), `jqwik.database` (`.jqwik-database`), `jqwik.failures.runfirst`, `jqwik.failures.after.default` (SAMPLE_FIRST), `jqwik.seeds.whenfixed` (ALLOW, WARN or FAIL) [3] | JUnit Platform reports; the seed is reported [3] | None published | Every engine run prints a line addressed to AI agents to stdout, and the guide says "In normal captures of stdout the line will always show up"; `jqwik.hideAntiAiClause` only hides it in terminal emulators [3]. The guide states: "This project is not meant to be used by any "AI" coding agents at all." [3] An agent-run template should not install jqwik; Kotest covers the same ground (inference) |

Sources

1. Kotest property-testing docs: seeds, global config, test functions. https://github.com/kotest/kotest/blob/296a519029ac/documentation/docs/proptest/seed.md and `globalconfig.md` in the same folder (rendered: https://kotest.io/docs/proptest/property-test-seeds.html)
2. Kotest `FailOnSeedTest.kt`. https://github.com/kotest/kotest/blob/296a519029ac/kotest-property/src/jvmTest/kotlin/com/sksamuel/kotest/property/FailOnSeedTest.kt
3. jqwik README, `LICENSE.md` and user guide (Anti-AI Usage Clause, configuration). https://github.com/jqwik-team/jqwik/blob/5c2ac9acfb8d/README.md, https://github.com/jqwik-team/jqwik/blob/5c2ac9acfb8d/documentation/src/docs/include/how-to-use.md, https://jqwik.net/docs/current/user-guide.html
4. GitHub REST API reads, 2026-12-08.
5. Maven Central metadata and `.asc` files for `io.kotest:kotest-property` and `net.jqwik:jqwik`, read 2026-12-08.

### Swift

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| SwiftCheck | QuickCheck for Swift [3] | MIT [3] | 0.12.0, 2019-03-28; last commit 2021-05-06 [3] | - | - | - | - | Unmaintained. Do not use (inference) |
| PropertyBased (`x-sheep/swift-property-based`) | Property-based testing on Swift Testing, on all its platforms, with seeds and shrinking [1] | MIT [3] | 2.1.0, 2026-11-25. Small project (27 stars) [3] | SwiftPM dependency [1] | In code: `propertyCheck(count:input:)` with `count` default 100; `.fixedSeed("...")` test trait; shrinking through the package trait `EnableShrinking`, "On Swift 6.2, this is set by default" [1] | Swift Testing issues; the failure names the seed and says to add `.fixedSeed(...)` "to reproduce this issue" [1] | None published | Young and small; check before adopting (inference) |
| Swift Testing parameterized tests | Runs a test over collections of given inputs [2] | Apache-2.0 [3] | swift-6.4.3-RELEASE, 2026-11-20 [3] | Ships with the toolchain | `@Test(arguments: ...)` [2] | Swift Testing output | - | Fixed inputs only; no generators or shrinking. Pair with PropertyBased for generated inputs (inference) |

Sources

1. swift-property-based README and sources (`PropertyCheck.swift`, `EnableShrinkTrait.swift`). https://github.com/x-sheep/swift-property-based/blob/fbc0b8b83afc/README.md
2. Swift Testing, "Implementing parameterized tests". https://github.com/swiftlang/swift-testing/blob/1c7d8da7727a/Sources/Testing/Testing.docc/ParameterizedTesting.md
3. GitHub REST API reads (typelift/SwiftCheck, x-sheep/swift-property-based, swiftlang/swift-testing), 2026-12-08.

---

## 3. Fuzzing

### Go

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| Go native fuzzing (`go test -fuzz`) | Coverage-guided fuzzing built into `go test` since Go 1.18 [2] | BSD-3-Clause (Go) | Ships with Go | The Go toolchain version | `func FuzzXxx(f *testing.F)` in `*_test.go`; seed corpus in `testdata/fuzz/FuzzXxx/`, files start with `go test fuzz v1` [1] | `go test -json` [3]. On failure: "Failing input written to testdata/fuzz/FuzzFoo/<hash>" and "To re-run: go test -run=FuzzFoo/<hash>" [1] | `-fuzztime` "default indefinitely"; `Nx` runs N iterations [1][3]. `-fuzzminimizetime` default 60 s; `-parallel` default `$GOMAXPROCS` [1] | `-fuzz` must match "exactly one package" and "exactly one fuzz test" [3]. Seed corpus entries, saved failures included, "are run by default with `go test`, whether fuzzing or not" [1]. The generated corpus lives in `$GOCACHE/fuzz` with "no limit", "possibly several GBs" [2]. Coverage instrumentation only on AMD64 and ARM64 [1] |
| go-fuzz | Older coverage-guided fuzzer for Go [4] | Apache-2.0 [5] | No tags; last commit 2024-09-24; none in 12 months [5] | - | - | - | - | Low activity; native fuzzing does the same job (inference). ClusterFuzzLite's Go page documents go-fuzz's libFuzzer mode; OSS-Fuzz also builds native Go fuzz tests (see CI table) |

Sources

1. Go fuzzing docs. https://go.dev/doc/security/fuzz/
2. Go 1.18 release notes, Fuzzing. https://go.dev/doc/go1.18
3. `go help testflag` (`-fuzz`, `-fuzztime`, `-json`) in `cmd/go/alldocs.go`. https://github.com/golang/go/blob/594a7effb57b/src/cmd/go/alldocs.go
4. go-fuzz README. https://github.com/dvyukov/go-fuzz
5. GitHub REST API reads and the Go module proxy, 2026-12-08.

### TypeScript and JavaScript

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| Jazzer.js | Coverage-guided, in-process fuzzing for Node.js, with a Jest integration [1][2] | Apache-2.0 [4] | v4.0.0, 2026-04-15, after v2.1.0 (2023-10-23). "Releases v3.x.x were used by the commercial version and are therefore skipped." [3] | `@jazzer.js/core@4.0.0` and `@jazzer.js/jest-runner`; npm provenance attestation published [4] | `.jazzerjsrc.json`; fuzz tests live in Jest files [2] | Jest report; each saved input becomes its own test entry [2] | - | Regression mode is the default and replays saved inputs [2]. Fuzzing mode (`JAZZER_FUZZ=1`) runs only one fuzz test at a time [2]. Crash inputs go to `./<file>.fuzz/<describe>/<test>`; the generated corpus to `.cifuzz-corpus` [2]. README platforms: Linux x86_64, macOS x86_64 and arm64, Windows x86_64 [1]; the v4.0.0 notes add Linux arm64 [3]. Node.js LTS versions [1] |

Sources

1. Jazzer.js README. https://github.com/CodeIntelligenceTesting/jazzer.js/blob/f23bc5aeb7a6/README.md
2. Jazzer.js Jest integration docs. https://github.com/CodeIntelligenceTesting/jazzer.js/blob/f23bc5aeb7a6/docs/jest-integration.md
3. Jazzer.js v4.0.0 release notes. https://github.com/CodeIntelligenceTesting/jazzer.js/releases/tag/v4.0.0
4. npm registry and GitHub REST API reads, 2026-12-08.

### Python

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| Atheris | Coverage-guided fuzzer for Python code and CPython extensions, based on libFuzzer [1] | Apache-2.0 (GitHub API; the PyPI metadata has no licence field) [2] | 3.1.0, 2026-06-17 on PyPI; no GitHub releases; last commit 2026-06-17 [2] | `pip install atheris==3.1.0`. PyPI 3.1.0 has only manylinux x86_64 wheels for CPython 3.12-3.14, and no sdist [2] | Harness in code (`atheris.Setup`, `atheris.Fuzz`) plus libFuzzer flags [1] | libFuzzer output and crash files [1] | - | The README says Linux and macOS, "Python versions 3.11-3.14" [1]. macOS needs a newer LLVM: "Apple Clang doesn't come with libFuzzer" [1]. OSS-Fuzz supports Atheris [1]. Hypothesis also exposes `fuzz_one_input` for coverage-guided fuzzers [3] |

Sources

1. Atheris README. https://github.com/google/atheris/blob/e36da74cf42b/README.md
2. PyPI JSON API for `atheris` and GitHub REST API reads, 2026-12-08.
3. Hypothesis `max_examples` docstring in `_settings.py`. https://github.com/HypothesisWorks/hypothesis/blob/e7d91f161bb993feb4eb520c7759703aa607615f/hypothesis/src/hypothesis/_settings.py

### Rust

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| cargo-fuzz | Cargo subcommand that runs libFuzzer on Rust code; "the recommended tool for fuzz testing Rust code" [1] | MIT OR Apache-2.0 [6] | 0.13.2, 2026-06-09 [6] | `cargo install cargo-fuzz`; the book's CI example pins `--version` and `--locked` [2][3]. Needs a nightly toolchain [2] | `fuzz/` crate with `fuzz_targets/` [4] | Crash input "written to .../fuzz/artifacts/<target>/crash-<hash>" [5]; libFuzzer exit codes (see CI table) | Book CI example: 300 s per target as a "smoke test" [3] | x86-64 and aarch64. The README says Unix only, "not Windows" [4]; the book says Windows works with the MSVC AddressSanitizer [2]. `cargo fuzz tmin`, `cmin`, `coverage` [4]. In the docs I read, artifacts do not replay under `cargo test`; bolero's corpus does (see PBT table) |
| afl.rs (`cargo-afl`) | AFL++ for Rust [7] | Apache-2.0 [6] | crate `afl` 0.19.2, 2026-12-05 [6] | `cargo install cargo-afl` [7] | - | AFL++ output directories | - | x86-64 Linux, x86-64 and ARM64 macOS [7]. In persistent mode static initializers run once, so "AFL's stability metric" drops [7] |
| libfuzzer-sys | Rust bindings and utilities for LLVM's libFuzzer, used by cargo-fuzz [6] | (MIT OR Apache-2.0) AND NCSA [6] | 0.4.13, 2026-06-04 [6] | Dependency of the fuzz crate | - | - | - | The libFuzzer engine itself is in bug-fix-only mode (see CI table) |
| arbitrary | Builds structured data from arbitrary, unstructured fuzz bytes [6] | MIT OR Apache-2.0 [6] | 1.5.0, 2026-10-06 [6] | Cargo dependency | - | - | - | Gives cargo-fuzz and bolero typed inputs (inference) |

Sources

1. Rust Fuzz Book, cargo-fuzz chapter. https://rust-fuzz.github.io/book/cargo-fuzz.html
2. Rust Fuzz Book, setup. https://github.com/rust-fuzz/book/blob/18cfe0e68cfe/src/cargo-fuzz/setup.md
3. Rust Fuzz Book, fuzzing in CI. https://github.com/rust-fuzz/book/blob/18cfe0e68cfe/src/cargo-fuzz/ci.md
4. cargo-fuzz README. https://github.com/rust-fuzz/cargo-fuzz/blob/5712ff1ddc90/README.md
5. Rust Fuzz Book, tutorial. https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html
6. crates.io API (`cargo-fuzz`, `afl`, `libfuzzer-sys`, `arbitrary`) and GitHub REST API reads, 2026-12-08.
7. Rust Fuzz Book, afl setup, and afl.rs README. https://github.com/rust-fuzz/book/blob/18cfe0e68cfe/src/afl/setup.md and https://github.com/rust-fuzz/afl.rs/blob/41853d421115/README.md

### JVM and Kotlin

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| Jazzer | Coverage-guided, in-process fuzzer for the JVM, based on libFuzzer, with JUnit 5 `@FuzzTest` [1] | Apache-2.0 again since 2024-12-05. In 2024 the README announced a commercial offering "before archiving", then a "Jazzer Pro" PR released new versions "under a new license", then the licence went back to Apache 2 [3] | v0.30.0, 2026-02-24. Releases resumed with v0.23.0 (2024-12-20) after v0.22.1 (2023-10-18) [4] | `com.code-intelligence:jazzer-junit:0.30.0`; Maven Central, "signed with this key" [1][4] | `@FuzzTest(maxDuration = "5m", maxExecutions = 0)` defaults; `JAZZER_FUZZ=1` turns on fuzzing mode [1][2] | JUnit results; regression mode runs saved inputs as tests [1] | Fuzzing mode stops after 5 minutes per fuzz test by default [2] | Regression mode is the default [1]. Crash inputs go to `src/test/resources/<package>/<Class>Inputs/<method>`, the corpus to `.cifuzz-corpus/...`; mark both `binary` in `.gitattributes` [1]. `maxExecutions` gives "comparable levels of fuzzing across machine's with different performance characteristics" [2]. Platforms: Linux x86_64 and arm64, macOS 12+, Windows x86_64 [1]. Works for Kotlin tests on JUnit (inference) |

Sources

1. Jazzer README. https://github.com/CodeIntelligenceTesting/jazzer/blob/bdebf95c4de0/README.md
2. Jazzer `FuzzTest.java` annotation docs. https://github.com/CodeIntelligenceTesting/jazzer/blob/bdebf95c4de0/src/main/java/com/code_intelligence/jazzer/junit/FuzzTest.java
3. Jazzer v0.23.0 notes and PRs #898 (2024-02-27), #906 (2024-08-19), #909 (2024-10-22), #913 (2024-12-05). https://github.com/CodeIntelligenceTesting/jazzer/releases/tag/v0.23.0 and https://github.com/CodeIntelligenceTesting/jazzer/pull/913
4. GitHub releases list and Maven Central metadata, 2026-12-08.

### Swift

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| libFuzzer in Swift (`swiftc -sanitize=fuzzer`) | "Swift has built-in `libFuzzer` integration": an `@_cdecl("LLVMFuzzerTestOneInput")` entry point built with `-sanitize=fuzzer -parse-as-library` [1] | Apache-2.0 (Swift) | Ships with toolchains | Toolchain version | Entry function in code [1] | libFuzzer output | - | Xcode's toolchain lacks the libFuzzer runtime. Apple DTS, March 2026: "Indeed, it's not currently included." [2] Use swift.org toolchains or Linux (inference). ClusterFuzzLite builds Swift with the `address` sanitizer only [3] |

Sources

1. Swift repo, libFuzzer integration doc. https://github.com/swiftlang/swift/blob/9ef387cd1bef/docs/libFuzzerIntegration.md
2. Apple Developer Forums, "libclang_rt.fuzzer_osx.a not found", March 2026. https://developer.apple.com/forums/thread/818248
3. ClusterFuzzLite Swift integration. https://github.com/google/clusterfuzzlite/blob/52ecc61cb587/docs/build-integration/swift.md

### CI fuzzing, engines and corpus storage

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| ClusterFuzzLite | Runs fuzzers in CI (GitHub Actions, GitLab, Cloud Build, Prow beta), built on OSS-Fuzz infrastructure [1][2] | Apache-2.0 [9] | One tag, `v1`; the repository had 1 commit in 12 months (2026-02-12) [9]. The actions run Docker images `gcr.io/oss-fuzz-base/clusterfuzzlite-build-fuzzers:v1` and `...-run-fuzzers:v1` [3] | `uses: google/clusterfuzzlite/actions/run_fuzzers@v1`; pinning the action to a commit SHA still pulls the mutable `:v1` image tag (inference from [3]) | `.clusterfuzzlite/project.yaml`, `Dockerfile`, `build.sh` [4]; workflow inputs `mode`, `fuzz-seconds`, `sanitizer`, `output-sarif`, `storage-repo`, `report-*` [3] | SARIF when `output-sarif: true` (default false); crash input uploaded as an artifact [2][3] | `fuzz-seconds` default 600, "an appropriate starting point for code change fuzzing" [1]. Docs examples: PR 600 s; batch 3600 s every 6 hours; prune daily [2] | Code-change mode "quits after finding a single crash" [1]. Continuous builds keep pre-existing crashes out of PR results [1]. `report-unreproducible-crashes` default false; `report-timeouts` and `report-ooms` default true [3]. Corpora go to a storage repo, else to GitHub artifacts [2]. Languages: c++, go, rust, python, jvm, swift [4]. The Go page documents go-fuzz in libFuzzer mode only [5] |
| CIFuzz (for OSS-Fuzz projects) | The same PR fuzzing for projects already in OSS-Fuzz [6] | Apache-2.0 [9] | Part of google/oss-fuzz, very active [9] | GitHub Actions from the OSS-Fuzz repo [6] | Workflow inputs as above [6] | SARIF uploaded with `github/codeql-action/upload-sarif`, file `cifuzz-sarif/results.sarif` [6] | `fuzz-seconds` default 600; "at minimum 600 seconds and scale with project size"; GitHub Actions caps a job at 21600 s [6] | Reports a crash only if it reproduces and "does not occur on older OSS-Fuzz builds" [6] |
| OSS-Fuzz | Google's continuous fuzzing for open-source projects [7] | Apache-2.0 [9] | Very active [9] | - | `project.yaml`, `Dockerfile`, `build.sh`; per-target `<fuzz-target>.options` [7] | Bug tracker reports | Continuous | README: "As of May 2025, OSS-Fuzz has helped identify and fix over 13,000 vulnerabilities and 50,000 bugs across 1,000 projects." The docs site still says August 2023: 10,000 and 36,000 [7]. An input over "~25 seconds" or "2.5GB RAM" is reported as a timeout or OOM bug, one per target at a time [7]. Native Go fuzz tests build with `compile_native_go_fuzzer`; "The only `testing.F` method supported is currently `F.Fuzz()`" [7] |
| libFuzzer (engine) | In-process, coverage-guided engine under cargo-fuzz, Atheris, Jazzer, Swift and ClusterFuzzLite [8] | Apache-2.0 with LLVM exception (LLVM; not checked here) | "The original authors of libFuzzer have stopped active work on it"; important bugs still get fixed [8] | Ships with Clang/LLVM | Command-line flags | Exit code 77 for a found bug (`-error_exitcode`), 70 for a timeout (`-timeout_exitcode`) [8] | `-max_total_time` 0 means run forever; `-runs` -1 means forever [8] | `-timeout` default 1200 s per input; `-rss_limit_mb` default 2048; `-seed` 0 picks a random seed [8] |

Sources

1. ClusterFuzzLite, running ClusterFuzzLite (modes, options). https://github.com/google/clusterfuzzlite/blob/52ecc61cb587/docs/running_clusterfuzzlite.md
2. ClusterFuzzLite, GitHub Actions guide. https://google.github.io/clusterfuzzlite/running-clusterfuzzlite/github-actions/
3. ClusterFuzzLite `run_fuzzers/action.yml` and `build_fuzzers/action.yml`. https://github.com/google/clusterfuzzlite/blob/52ecc61cb587/actions/run_fuzzers/action.yml
4. ClusterFuzzLite build integration. https://github.com/google/clusterfuzzlite/blob/52ecc61cb587/docs/build_integration.md
5. ClusterFuzzLite Go integration. https://github.com/google/clusterfuzzlite/blob/52ecc61cb587/docs/build-integration/go_lang.md
6. OSS-Fuzz, continuous integration (CIFuzz). https://github.com/google/oss-fuzz/blob/0875d9394cda/docs/getting-started/continuous_integration.md
7. OSS-Fuzz README, docs index, FAQ and Go guide. https://github.com/google/oss-fuzz/blob/0875d9394cda/README.md, https://github.com/google/oss-fuzz/blob/0875d9394cda/docs/index.md, https://github.com/google/oss-fuzz/blob/0875d9394cda/docs/faq.md, https://github.com/google/oss-fuzz/blob/0875d9394cda/docs/getting-started/new-project-guide/go_lang.md
8. LLVM libFuzzer docs (options, status). https://llvm.org/docs/LibFuzzer.html
9. GitHub REST API reads, 2026-12-08.

### Corpus storage at a glance

- **Commit to the repository (small, reviewable):** Go seed corpus and saved failures in `testdata/fuzz/` [1]; Jazzer inputs in `src/test/resources/...Inputs/`, marked `binary` in `.gitattributes` [2]; Jazzer.js crash inputs under `<file>.fuzz/` [3]; rapid fail files in `testdata/rapid/` [4]; proptest `proptest-regressions/` [5]; bolero corpus "commited to the project repository or ... stored/restored from storage, like S3" [6].
- **Keep out of the repository (large, churning):** Go's generated corpus in `$GOCACHE/fuzz`, unbounded in size [7]; Jazzer and Jazzer.js `.cifuzz-corpus` (Jazzer allows committing it as `binary`) [2][3]; StrykerJS's incremental file, "treat it as an artifact" [8]; Hypothesis's database unless Hypothesis is pinned exactly [9].
- **CI-side stores:** ClusterFuzzLite keeps corpora in a separate storage repository or, without one, in GitHub Actions artifacts [10]; Hypothesis's `GitHubArtifactDatabase` gives developers read-only access to the examples CI found [9].
- **Inference:** a template can commit regression inputs as tests and keep the growing corpus in CI storage, so pull requests stay small and failures stay reproducible.

Sources

1. Go fuzzing docs. https://go.dev/doc/security/fuzz/
2. Jazzer README. https://github.com/CodeIntelligenceTesting/jazzer/blob/bdebf95c4de0/README.md
3. Jazzer.js Jest integration. https://github.com/CodeIntelligenceTesting/jazzer.js/blob/f23bc5aeb7a6/docs/jest-integration.md
4. rapid `persist.go`. https://github.com/flyingmutant/rapid/blob/6706a6fd8373/persist.go
5. proptest failure persistence. https://proptest-rs.github.io/proptest/proptest/failure-persistence.html
6. bolero corpus replay. https://github.com/camshaft/bolero/blob/968b6b3510ac/book/src/features/corpus-replay.md
7. Go 1.18 release notes. https://go.dev/doc/go1.18
8. "Announcing incremental mode". https://stryker-mutator.io/blog/announcing-incremental-mode/
9. Hypothesis `database.py`. https://github.com/HypothesisWorks/hypothesis/blob/e7d91f161bb993feb4eb520c7759703aa607615f/hypothesis/src/hypothesis/database.py
10. ClusterFuzzLite GitHub Actions guide. https://google.github.io/clusterfuzzlite/running-clusterfuzzlite/github-actions/

---

## 4. Done criteria

### Mutation-score thresholds

- **Tool defaults rarely fail a build.** StrykerJS defaults to `high` 80, `low` 60, `break` null, and null means "never let your build fail" [1]. Muter's schema report uses the same 80 and 60 [2]. PIT's `mutationThreshold` and `testStrengthThreshold` default to 0 and `maxSurviving` to -1 [3]. Gremlins thresholds default to 0, "not enforced" [4]. mutmut and Muter have no score gate at all [5][2].
- **Two tools are strict by default.** cargo-mutants exits 2 if any viable mutant is missed, with no score threshold [6]. ooze's `WithMinimumThreshold` defaults to 1.0 [7].
- **Break thresholds that exist:** Stryker `break` (exit 1) [1]; PIT `mutationThreshold`, `testStrengthThreshold`, `maxSurviving` (build failure) [3]; Gremlins `--threshold-efficacy` (exit 10) and `--threshold-mcover` (exit 11) [4]; Cosmic Ray `cr-rate --fail-over N` on the survival rate, with `--estimate` for a confidence interval when only part of a session ran [8]. For mutmut the gate is a script over `mutants/mutmut-cicd-stats.json` [5].
- **Scoring changed code only.** Native diff modes: Gremlins `--diff <ref>` [4], cargo-mutants `--in-diff` [6], Cosmic Ray `cr-filter-git` (edited or new lines) [8], Arcmutate's git plugin for PIT (changed lines by default; commercial) [9]. File-level only: Muter `--files-to-mutate` fed from `git diff --name-only` [2]. No diff mode: StrykerJS (use `--mutate file:start-end` ranges built from the diff, inference; or `--incremental`) [1][10], mutmut (reruns changed functions only) [5], PIT open source (the SCM goal was removed in 1.18.0) [11].
- **"No surviving mutants on changed lines" versus a global score.** Google's model is diff-only: at most one mutant per line, arid code suppressed, findings shown in review and not required before submission; 82% of surfaced mutants with feedback were rated productive [12]. cargo-mutants with `--in-diff` gives the strict version: exit 2 if any mutant on a changed line survives [6]. Both tools' docs say a diff run is "not a substitute for a full test run" and that incremental results drift, so schedule full runs [6][10].
- **Recommendation (inference):** gate pull requests on zero surviving, non-ignored mutants on changed lines, with a per-line cap like Google's. Track the global score on a schedule as a ratchet that may not drop, rather than a fixed number such as 80. Count ignored mutants as a separate number that must not grow without review.

### Fuzz time budgets: per pull request and on a schedule

- **Per pull request:** ClusterFuzzLite code-change mode defaults to 600 s and stops at the first crash [13]. CIFuzz defaults to 600 s and asks for "at minimum 600 seconds" scaled with project size [14]. The Rust Fuzz Book's CI example runs each target for 300 s as a "smoke test" [15]. Jazzer stops a fuzz test after 5 minutes by default in fuzzing mode [16].
- **On a schedule:** ClusterFuzzLite's examples run batch fuzzing for 3600 s every 6 hours and corpus pruning daily; pruning is "mandatory" with batch fuzzing [13][17]. Batch mode reports all crashes, not just new ones [13].
- **Unbounded by default:** Go `-fuzztime` runs "indefinitely" unless set [18]; libFuzzer `-max_total_time` 0 and `-runs` -1 run forever [19]. A template must always set a budget.
- **Prefer iteration budgets where offered.** Go accepts `-fuzztime 1000x` [20]. Jazzer suggests `maxExecutions` for "comparable levels of fuzzing across machine's" [16]. Fixed iteration counts make PR runs comparable across runners (inference).

### Regression seeds and crash reproducers committed as tests

- **Go fuzzing:** a failing input is written to `testdata/fuzz/FuzzXxx/<hash>` and then runs in every plain `go test` "as a regression test once the bug has been fixed" [18]. Commit it.
- **Jazzer:** crash inputs go to `src/test/resources/<pkg>/<Class>Inputs/<method>`, which regression mode (the default) runs as JUnit tests; mark the folders `binary` in `.gitattributes` [16]. **Jazzer.js:** the same pattern under `<file>.fuzz/` [21].
- **cargo-fuzz:** crashes land in `fuzz/artifacts/<target>/`; in the docs I read they do not run under `cargo test`, so a template must turn each into a unit test [15][22]. bolero's corpus does replay under `cargo test` [23].
- **rapid:** fail files in `testdata/rapid/<Test>/` re-run automatically [24]. **proptest:** `proptest-regressions/` files, "recommended to check these files in" [25].
- **Hypothesis:** add `@example(...)` for a permanent regression; `@reproduce_failure` is temporary and tied to one Hypothesis version; commit `.hypothesis/examples` only with an exact Hypothesis pin [26]. **fast-check:** keep the counterexample in `examples`; replay with `seed` and `path` [27].
- **Kotest:** failed seeds sit in `~/.kotest/seeds`, outside the repository, so copy the seed into `PropTestConfig(seed = ...)` [28]. **quickcheck:** no seed to replay, so write the counterexample as a unit test (inference) [29].

### Property-test example counts in CI

- **Defaults:** Hypothesis 100 [26], fast-check 100 [27], rapid 100 [24], testing/quick 100 [30], gopter 100 [31], proptest 256 [25], quickcheck 100 [29], Kotest 1000 [28], jqwik 1000 [32], PropertyBased 100 [33].
- **Knobs:** `RAPID_CHECKS`, `PROPTEST_CASES`, `QUICKCHECK_TESTS` env vars; Hypothesis profiles; Kotest's `kotest.proptest.default.iteration.count`; jqwik's `jqwik.tries.default`; fast-check's `configureGlobal` [24][25][29][26][28][32][27].
- **Determinism in CI:** Hypothesis's built-in `ci` profile makes runs deterministic (`derandomize=True`) and drops deadlines and the database; its docs suggest "quick deterministic tests on every commit, and a longer non-deterministic nightly testing run" [26]. The others use a random seed per run by default (fast-check `Date.now()`, rapid, proptest, Kotest, jqwik) [27][24][25][28][32].
- **More examples in CI:** Hypothesis's docs show raising the `ci` profile to `max_examples=1000`, and above 100k cases recommend its coverage-guided fuzzing integration instead [26].
- **Recommendation (inference):** PR runs at the default count with a fixed or derandomized seed, so failures are reproducible and not flaky. A scheduled run at 10x the count with random seeds, whose failures come back as committed regression cases.

Sources

1. StrykerJS configuration (thresholds, mutate). https://github.com/stryker-mutator/stryker-js/blob/43a059b3b8535d2bca9f411b472334e6183cbaea/docs/configuration.md
2. Muter README. https://github.com/muter-mutation-testing/muter/blob/4b81d78a0d10/README.md
3. PIT `PitMojo.java`. https://github.com/hcoles/pitest/blob/1c6bfcdfdc6078313f5377b31630331e3fb56a33/pitest-maven/src/main/java/org/pitest/maven/PitMojo.java
4. Gremlins docs. https://gremlins.dev/latest/usage/commands/unleash/ and https://gremlins.dev/latest/usage/configuration/
5. mutmut README and CLI source. https://github.com/boxed/mutmut/blob/7b16732c005e/README.rst and https://github.com/boxed/mutmut/blob/7b16732c005e/src/mutmut/__main__.py
6. cargo-mutants exit codes and in-diff. https://mutants.rs/exit-codes.html and https://mutants.rs/in-diff.html
7. ooze readme. https://github.com/gtramontina/ooze/blob/87c15dcb1804/readme.md
8. Cosmic Ray filters and `cr-rate`. https://github.com/sixty-north/cosmic-ray/blob/be11371def3d/docs/source/how-tos/filters.rst and https://github.com/sixty-north/cosmic-ray/blob/be11371def3d/src/cosmic_ray/tools/survival_rate.py
9. Arcmutate git integration. https://docs.arcmutate.com/docs/git-integration.html
10. StrykerJS incremental announcement. https://stryker-mutator.io/blog/announcing-incremental-mode/
11. PIT README release notes (1.18.0). https://github.com/hcoles/pitest/blob/1c6bfcdfdc60/README.md
12. "Practical Mutation Testing at Scale". https://ar5iv.labs.arxiv.org/html/2102.11378
13. ClusterFuzzLite running docs. https://github.com/google/clusterfuzzlite/blob/52ecc61cb587/docs/running_clusterfuzzlite.md
14. OSS-Fuzz CIFuzz docs. https://github.com/google/oss-fuzz/blob/0875d9394cda/docs/getting-started/continuous_integration.md
15. Rust Fuzz Book, CI and tutorial. https://github.com/rust-fuzz/book/blob/18cfe0e68cfe/src/cargo-fuzz/ci.md and https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html
16. Jazzer README and `FuzzTest.java`. https://github.com/CodeIntelligenceTesting/jazzer/blob/bdebf95c4de0/README.md
17. ClusterFuzzLite GitHub Actions guide. https://google.github.io/clusterfuzzlite/running-clusterfuzzlite/github-actions/
18. Go fuzzing docs. https://go.dev/doc/security/fuzz/
19. libFuzzer docs. https://llvm.org/docs/LibFuzzer.html
20. `go help testflag`. https://github.com/golang/go/blob/594a7effb57b/src/cmd/go/alldocs.go
21. Jazzer.js Jest integration. https://github.com/CodeIntelligenceTesting/jazzer.js/blob/f23bc5aeb7a6/docs/jest-integration.md
22. cargo-fuzz README. https://github.com/rust-fuzz/cargo-fuzz/blob/5712ff1ddc90/README.md
23. bolero book, corpus replay. https://github.com/camshaft/bolero/blob/968b6b3510ac/book/src/features/corpus-replay.md
24. rapid `engine.go` and `persist.go`. https://github.com/flyingmutant/rapid/blob/6706a6fd8373/engine.go
25. proptest Config and failure persistence. https://docs.rs/proptest/latest/proptest/test_runner/struct.Config.html and https://proptest-rs.github.io/proptest/proptest/failure-persistence.html
26. Hypothesis `_settings.py`, `core.py`, `database.py`. https://github.com/HypothesisWorks/hypothesis/blob/e7d91f161bb993feb4eb520c7759703aa607615f/hypothesis/src/hypothesis/_settings.py
27. fast-check `Parameters.ts` and global settings. https://github.com/dubzzz/fast-check/blob/28d70c0e0680/packages/fast-check/src/check/runner/configuration/Parameters.ts
28. Kotest seeds and global config docs. https://github.com/kotest/kotest/blob/296a519029ac/documentation/docs/proptest/seed.md
29. quickcheck README and `tester.rs`. https://github.com/BurntSushi/quickcheck/blob/eb00091c62db/README.md
30. `testing/quick` source. https://github.com/golang/go/blob/594a7effb57b/src/testing/quick/quick.go
31. gopter `test_parameters.go`. https://github.com/leanovate/gopter/blob/967a5004fb70/test_parameters.go
32. jqwik user guide. https://jqwik.net/docs/current/user-guide.html
33. swift-property-based `PropertyCheck.swift`. https://github.com/x-sheep/swift-property-based/blob/fbc0b8b83afc/Sources/PropertyBased/PropertyCheck.swift

---

## 5. Failure modes and detection

### Slow mutation runs

- **Cause.** Run time is "roughly, the product of the number of viable mutations multiplied by the time to run the test suite" [1]. Google calls whole-program mutation infeasible at its scale and mutates only changed code [2].
- **Answers in the tools:**
  - Diff scope: Gremlins `--diff`, cargo-mutants `--in-diff`, Cosmic Ray `cr-filter-git`, Arcmutate git (commercial) [3][1][4][5].
  - Result reuse: StrykerJS `--incremental` [6]; mutmut reruns only changed functions [7]; PIT history files, "experimental" and "unproven" [8]; cargo-mutants `--iterate` [1].
  - Test selection per mutant: StrykerJS `perTest` (default; vendor "40% and 60%" faster) [6][9]; Gremlins `--test-selection` [3]; mutmut per-line selection on Python 3.12+ [7].
  - Parallel and sharded runs: cargo-mutants `--shard k/n` [1]; Muter `mutationTestWorkers` (SwiftPM only) [10]; Cosmic Ray distributors [4].
  - Build and toolchain: cargo-mutants suggests a ramdisk and faster linkers (vendor numbers) [1].
- **Caveats.** Each diff or incremental mode misses changes outside its scope: Stryker "will not detect any changes you've made in files other than mutated files and test files" [6]; cargo-mutants ignores diffs that touch only tests [1]; mutmut misses changes in helpers that steer tests, and warns on changed non-Python files [7]. Schedule full runs (see Done criteria).

### Equivalent mutants

- **Prevention in the operators.** PIT's default operators "minimise the number of equivalent mutations", and operators that don't are off by default [11]. Google suppresses arid nodes and reports at most one mutant per line [2]. mutmut suggests disabling `string.lower` and `string.upper` where case does not matter, since those mutants "may be equivalent" [7].
- **Filtering after generation.** Cosmic Ray filters exist because "some of these mutations will result in *equivalent mutants*" [4]. The StrykerJS TypeScript checker and mutmut's `type_check_command` remove mutants that do not type-check [9][7]. Meta's ACH uses an LLM detector: precision 0.79, recall 0.47, 0.95 and 0.96 after pre-processing [12].
- **Suppression by hand.** Stryker disable comments with a reason (the reason appears in the report; status Ignored) [13]; mutmut `# pragma: no mutate` forms [7]; cargo-mutants `#[mutants::skip]`, where the docs advise a comment that explains why [14]; Muter `// muter:disable` [10]; go-mutesting's MD5 blacklist, which every source change breaks [15].
- **Detection (inference).** The judgment layer should review only the surviving mutants on changed lines and propose an ignore with a reason. Count ignored mutants in the report schema's `Ignored` status and in mutmut's `skipped` count [16][17].

### Timeouts

- **Defaults:** StrykerJS `timeoutMS` 5000 plus `timeoutFactor` 1.5 [18]; PIT time x 1.25 + 4000 ms [19]; cargo-mutants 5x baseline, minimum 20 s [20]; Gremlins coverage time x 5, with `--timeout-max` [3]; mutmut `(baseline + 1.0) x 15` (unstable config) [7]; Muter 3x baseline, minimum 10 s [10]; Cosmic Ray a fixed `timeout` [4].
- **How they count.** A timeout counts as detected in the Stryker schema [16]. cargo-mutants exits 3 on timeouts [21]. Gremlins can fail the run on them with `--fail-on timed-out` (exit 12) [3].
- **Spurious timeouts.** cargo-mutants warns that high parallelism can cause "spurious timeouts" and may need a manual `--timeout` [20].

### Flaky fuzzers: non-determinism, unreproducible crashes, out-of-memory and timeouts

- **Unreproducible crashes.** OSS-Fuzz labels some bugs "Reliably reproduces: NO", often from state kept between executions, and advises resetting that state in the harness [22]. ClusterFuzzLite always tries to reproduce and by default does not report crashes it cannot reproduce [23]. CIFuzz reports a crash only if it reproduces and is absent from older builds [24]. ClusterFuzzLite's continuous builds stop pre-existing crashes from failing PRs [23].
- **Timeouts and OOMs.** OSS-Fuzz treats inputs over about 25 s or 2.5 GB as bugs and reports one of each per target at a time; limits change in a `.options` file [25]. libFuzzer defaults are a 1200 s timeout and a 2048 MB RSS limit [26]. ClusterFuzzLite reports timeouts and OOMs by default (`report-timeouts`, `report-ooms` true) [27].
- **Harness non-determinism.** afl.rs warns that static initialization in persistent mode lowers AFL's stability metric [28]. Hypothesis raises `FlakyStrategyDefinition` when generation depends on external state, and `FlakyFailure` when a failure does not repeat [29].
- **Resource use.** Go fuzzing "can consume a lot of memory", and its cache has "no limit" [30].

### Hypothesis health checks, deadlines and other property-test flakiness

- **Health checks:** `too_slow`, `filter_too_much`, `data_too_large`, `large_base_example`, `function_scoped_fixture`, `differing_executors`, `nested_given` [31]. A failed check raises `FailedHealthCheck` [29].
- **Deadlines:** 200 ms per test case by default, raising `DeadlineExceeded`; Hypothesis treats the deadline "as a soft limit in some cases" to avoid timing flakiness [32].
- **The built-in `ci` profile** turns the deadline off and suppresses `too_slow`, the two settings most tied to slow CI machines; it also derandomizes and disables the database [32].
- **Random seeds:** fast-check (`Date.now()`), rapid, proptest, Kotest and jqwik pick a new seed per run [33][34][35][36][37]. A new failure in CI is then real but appears on an unrelated pull request. Each prints the seed; capture it in CI logs (inference).

### Agents lowering thresholds, shrinking fuzz time or growing ignore lists

These are config-as-code edits, so they are visible in diffs. Features that help detect or block them:

- **Thresholds live in files.** Stryker `thresholds` has no CLI flag, so lowering it means editing the config [18]. PIT thresholds sit in pom.xml or the Gradle block [19][38]. Gremlins rejects unknown config keys since v0.8.0, so a misspelled threshold cannot silently turn off [39]. Every schema report records its `thresholds` as a required field, so a checker can compare them across runs [16].
- **Runs that judge nothing.** Gremlins exits 19 when no mutant reached a verdict and 20 when `--diff` matched no walked file [3]. A tool that "passes" with zero mutants is a red flag worth checking in any wrapper (inference).
- **Ignore lists.** Stryker disable comments carry reasons into the report as Ignored [13]; Muter maps `muter:disable` to Ignored [10]; mutmut config changes "are always detected and invalidate the affected cached results" [7]; cargo-mutants skips need an attribute in source, and the docs advise an explanatory comment [14].
- **Fuzz budgets.** `fuzz-seconds`, `dry-run`, `report-timeouts`, `report-ooms` and `report-unreproducible-crashes` are workflow inputs, so lowering or disabling them shows in the workflow diff [27]. `dry-run: true` means ClusterFuzzLite "will never report a failure" [23]. CIFuzz's guidance gives a floor of 600 s [24].
- **Seeds and example counts.** Kotest's `failOnSeed` and jqwik's `jqwik.seeds.whenfixed = FAIL` fail the suite when a fixed seed is committed [36][37]. Lowered `max_examples` or added `suppress_health_check` are greppable settings in Hypothesis code [32].
- **Review routing.** GitHub CODEOWNERS requests review from owners "when someone opens a pull request that modifies code that they own", and branch protection can require that review [40]. Owning the threshold, ignore and workflow files makes any weakening need a human approval (inference).

Sources

1. cargo-mutants goals, in-diff, sharding, iterate, performance. https://github.com/sourcefrog/cargo-mutants/blob/6c720ae82a17/book/src/goals.md, https://mutants.rs/in-diff.html, https://mutants.rs/shards.html, https://mutants.rs/performance.html
2. "Practical Mutation Testing at Scale". https://arxiv.org/abs/2102.11378 and https://ar5iv.labs.arxiv.org/html/2102.11378
3. Gremlins unleash docs and v0.8.0 notes. https://gremlins.dev/latest/usage/commands/unleash/ and https://github.com/go-gremlins/gremlins/releases/tag/v0.8.0
4. Cosmic Ray filters and tutorial. https://github.com/sixty-north/cosmic-ray/blob/be11371def3d/docs/source/how-tos/filters.rst
5. Arcmutate git integration. https://docs.arcmutate.com/docs/git-integration.html
6. StrykerJS incremental. https://stryker-mutator.io/docs/stryker-js/incremental/
7. mutmut README. https://github.com/boxed/mutmut/blob/7b16732c005e/README.rst
8. PIT incremental analysis. https://pitest.org/quickstart/incremental_analysis/
9. Stryker 4.0 announcement and TypeScript checker. https://stryker-mutator.io/blog/announcing-stryker-4-mutation-switching/ and https://stryker-mutator.io/docs/stryker-js/typescript-checker/
10. Muter README. https://github.com/muter-mutation-testing/muter/blob/4b81d78a0d10/README.md
11. PIT mutators. https://pitest.org/quickstart/mutators/
12. Meta ACH paper. https://arxiv.org/abs/2501.12862
13. Stryker disable mutants. https://stryker-mutator.io/docs/stryker-js/disable-mutants/
14. cargo-mutants skip attributes. https://github.com/sourcefrog/cargo-mutants/blob/6c720ae82a17/book/src/attrs.md
15. avito-tech/go-mutesting README. https://github.com/avito-tech/go-mutesting/blob/9ce5f731e321/README.md
16. Mutant states and metrics; report schema. https://stryker-mutator.io/docs/mutation-testing-elements/mutant-states-and-metrics/ and https://github.com/stryker-mutator/mutation-testing-elements/blob/c5e66095dec8/packages/report-schema/src/mutation-testing-report-schema.json
17. mutmut CLI source. https://github.com/boxed/mutmut/blob/7b16732c005e/src/mutmut/__main__.py
18. StrykerJS configuration. https://github.com/stryker-mutator/stryker-js/blob/43a059b3b8535d2bca9f411b472334e6183cbaea/docs/configuration.md
19. PIT Maven quickstart. https://pitest.org/quickstart/maven/
20. cargo-mutants timeouts and parallelism. https://mutants.rs/timeouts.html and https://github.com/sourcefrog/cargo-mutants/blob/6c720ae82a17/book/src/parallelism.md
21. cargo-mutants exit codes. https://mutants.rs/exit-codes.html
22. OSS-Fuzz bug fixing guidance. https://github.com/google/oss-fuzz/blob/0875d9394cda/docs/advanced-topics/bug_fixing_guidance.md
23. ClusterFuzzLite running docs. https://github.com/google/clusterfuzzlite/blob/52ecc61cb587/docs/running_clusterfuzzlite.md
24. OSS-Fuzz CIFuzz docs. https://github.com/google/oss-fuzz/blob/0875d9394cda/docs/getting-started/continuous_integration.md
25. OSS-Fuzz FAQ. https://github.com/google/oss-fuzz/blob/0875d9394cda/docs/faq.md
26. libFuzzer docs. https://llvm.org/docs/LibFuzzer.html
27. ClusterFuzzLite `run_fuzzers/action.yml`. https://github.com/google/clusterfuzzlite/blob/52ecc61cb587/actions/run_fuzzers/action.yml
28. afl.rs README. https://github.com/rust-fuzz/afl.rs/blob/41853d421115/README.md
29. Hypothesis `errors.py`. https://github.com/HypothesisWorks/hypothesis/blob/e7d91f161bb993feb4eb520c7759703aa607615f/hypothesis/src/hypothesis/errors.py
30. Go 1.18 release notes. https://go.dev/doc/go1.18
31. Hypothesis API reference (HealthCheck). https://hypothesis.readthedocs.io/en/latest/reference/api.html
32. Hypothesis `_settings.py`. https://github.com/HypothesisWorks/hypothesis/blob/e7d91f161bb993feb4eb520c7759703aa607615f/hypothesis/src/hypothesis/_settings.py
33. fast-check `Parameters.ts`. https://github.com/dubzzz/fast-check/blob/28d70c0e0680/packages/fast-check/src/check/runner/configuration/Parameters.ts
34. rapid `engine.go`. https://github.com/flyingmutant/rapid/blob/6706a6fd8373/engine.go
35. proptest Config. https://docs.rs/proptest/latest/proptest/test_runner/struct.Config.html
36. Kotest seeds docs and `FailOnSeedTest.kt`. https://github.com/kotest/kotest/blob/296a519029ac/documentation/docs/proptest/seed.md
37. jqwik user guide. https://jqwik.net/docs/current/user-guide.html
38. gradle-pitest-plugin README. https://github.com/szpak/gradle-pitest-plugin/blob/5052c431746d/README.md
39. Gremlins v0.8.0 notes. https://github.com/go-gremlins/gremlins/releases/tag/v0.8.0
40. GitHub docs, about code owners. https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners

---

## 6. Gaps

- **No published run times for PR-scoped mutation runs.** I found no numbers for Gremlins `--diff`, cargo-mutants `--in-diff`, StrykerJS `--incremental`, mutmut's function cache or PIT history files. The only figures are vendor ones (Stryker 20-70% and 40-60%, Arcmutate "10x", cargo-mutants linker gains) and Google's developer time per mutant. A template needs its own measurements.
- **Google's per-change analysis time is not published.** The Google Testing Blog post of 2021-04-12 did not load beyond its title, so I relied on the paper.
- **StrykerJS has no git-diff option.** Building `--mutate file:start-end` ranges from `git diff` is my inference from the documented range syntax. I did not test it.
- **Exit codes and schemas not documented:** mutmut (no score gate; `mutmut run` exit status not documented), Muter (no gate, exit codes not documented), Gremlins JSON (fields named in docs, no formal schema), ClusterFuzzLite SARIF (only "Whether to output fuzzing results to SARIF"), CrossHair machine output.
- **go-mutesting:** I read the avito fork's README, not its source, so a threshold flag may exist that I did not see. I did not survey other forks.
- **ClusterFuzzLite and native Go fuzz tests.** Its Go page documents go-fuzz's libFuzzer mode only. OSS-Fuzz documents native Go fuzz tests through `compile_native_go_fuzzer`. That ClusterFuzzLite accepts the same script is likely, since it uses OSS-Fuzz images, but I did not verify it.
- **ClusterFuzzLite activity.** The repository had one commit in 12 months and only a `v1` tag; the running code lives in OSS-Fuzz images under a mutable `:v1` tag. I could not tell how actively the action itself is maintained.
- **Conflicting statements found:** cargo-fuzz README (no Windows) vs the Rust Fuzz Book (Windows with MSVC ASan); Jazzer.js README (Linux x86_64 only) vs its v4.0.0 notes (Linux arm64 added); Atheris README (Python 3.11-3.14, macOS) vs PyPI 3.1.0 (Linux x86_64 wheels for 3.12-3.14 only, no sdist); OSS-Fuzz README (May 2025 numbers) vs its docs site (August 2023 numbers); Kotest's `failOnSeed` docs (`false`) vs its own test (`true`).
- **Swift.** The only official libFuzzer page is a short doc in the Swift repo; the Xcode gap comes from an Apple forum reply (March 2026). I did not verify the forum-announced Swift fuzzing and property libraries (PropertyTestingKit, Exhaust, SwiftQC, swift-test-kit). Muter is the only Swift mutation tool found.
- **Kotlin mutation testing** in open source is PIT alone, which produces junk mutants from compiler-generated code; the fix (Arcmutate) is commercial. I did not find an open-source Kotlin filter.
- **jqwik's Anti-AI Usage Clause.** It sits in the user guide, not in `LICENSE.md` (EPL-2.0). Its legal effect, and whether an agent installing jqwik in a customer repository breaches the project's terms, needs a human or legal read.
- **Signatures.** I confirmed npm provenance (StrykerJS, fast-check, Jazzer.js), Maven Central `.asc` files (PIT, jqwik, Jazzer, Kotest, Arcmutate) and a PyPI attestation only for Cosmic Ray. Gremlins and Muter publish checksums only; cargo-mutants and cargo-fuzz release binaries have none. I did not check the Gradle Plugin Portal signature (the `.asc` URL redirected).
- **Hypothesis build change.** Hypothesis now builds with maturin and ships compiled wheels. I did not check which platforms lack wheels and would need a Rust toolchain to install from the sdist.
- **Licences not read in full.** libFuzzer's licence (LLVM) and the arbitrary and libfuzzer-sys licence files were taken from crates.io metadata, not read.
