# Evidence: mutation testing, property-based testing and fuzzing tools

Sources were fetched on 2026-12-08. Quotes are exact. Files on GitHub were read through the GitHub API at the commit shown in each link. Web pages were read through a page-reading tool that returns short quoted fragments; where a sentence was cut, the quote shows the fragment only. "Observed" marks a value read from an API or registry rather than a sentence on a page. "Vendor claim" marks a number a project published about itself. One passage in the jqwik guide is addressed to AI agents; it is described here but its text is left out and marked "[passage omitted]".

This file backs `tools-detail/mutation-fuzzing.md` in the research folder.

---

## Registry and API observations (2026-12-08)

- GitHub REST API (`repos/<owner>/<repo>`, `releases/latest`): no repository in scope is archived. Latest releases observed: gremlins v0.8.0 (2026-12-06), stryker-js v10.1.1 (2026-10-23), mutation-testing-elements v3.9.0 (2026-07-27), mutmut 3.8.0 (2026-09-12), cosmic-ray release/v8.9.0 (2026-11-10), cargo-mutants v27.1.0 (2026-06-02), muter 17 (2026-11-25), pitest 1.30.2 (2026-11-05), gradle-pitest-plugin release/1.19.0 (2026-03-29), rapid v1.3.0 (2026-04-30), gopter v0.2.8 (2020-06-15), hypothesis v6.170.35 (2026-12-08), CrossHair v0.0.117 (2026-12-08), proptest 0.9.6 (2020-04-11), bolero-v0.13.7 (2026-10-03), kotest v6.2.7 (2026-11-11), jqwik 1.10.2 (2026-10-10), SwiftCheck 0.12.0 (2019-03-28), swift-testing swift-6.4.3-RELEASE (2026-11-20), jazzer.js v4.0.0 (2026-04-15), cargo-fuzz 0.13.2 (2026-06-09), jazzer v0.30.0 (2026-02-24), x-sheep/swift-property-based 2.1.0 (2026-11-25). No GitHub releases: ooze, quickcheck, go-fuzz, atheris, afl.rs, libfuzzer, arbitrary, clusterfuzzlite, oss-fuzz.
- GitHub licence field: hypothesis and CrossHair report `NOASSERTION`; gradle-pitest-plugin reports none (its repository holds `LICENSE-2.0.txt`).
- Commits in the 12 months before 2026-12-08 (observed): zimmski/go-mutesting 0 (last 2021-06-10), avito-tech/go-mutesting 15, ooze 20, gopter 6, go-fuzz 0 (last 2024-09-24), SwiftCheck 0 (last 2021-05-06), quickcheck 17, clusterfuzzlite 1 (2026-02-12), proptest 82.
- npm (`registry.npmjs.org`): `@stryker-mutator/core` 10.1.1, `@stryker-mutator/typescript-checker` 10.1.1, `mutation-testing-report-schema` 3.9.0, `fast-check` 4.11.0 (2026-11-21), `@fast-check/vitest` 0.6.2, `@fast-check/jest` 3.0.1, `@jazzer.js/core` 4.0.0. `dist.attestations.provenance.predicateType` is `https://slsa.dev/provenance/v1` for `@stryker-mutator/core`, `fast-check` and `@jazzer.js/core`.
- PyPI JSON API: hypothesis 6.170.35 (`license_expression` MPL-2.0, `requires_python` >=3.11, 83 files including compiled `cp311-abi3` wheels and an sdist); mutmut 3.10.0 (2026-12-02, BSD-3-Clause, >=3.10); cosmic-ray 8.9.0 (2026-11-10, >=3.9); crosshair-tool 0.0.117 (MIT, >=3.9); hypothesis-crosshair 0.0.33; atheris 3.1.0 (2026-06-17; no licence or requires_python in metadata; files: only `cp312`, `cp313`, `cp314` manylinux x86_64 wheels). PyPI integrity API returned a provenance attestation for the cosmic-ray wheel (HTTP 200) and none (HTTP 404) for the files checked of mutmut, hypothesis, crosshair-tool and atheris.
- crates.io API: cargo-mutants 27.1.0 (MIT), proptest 1.12.0 (2026-10-10, MIT OR Apache-2.0), quickcheck 1.1.0 (2026-02-10, Unlicense OR MIT), bolero 0.13.7 (MIT), cargo-fuzz 0.13.2 (MIT OR Apache-2.0), afl 0.19.2 (2026-12-05, Apache-2.0), libfuzzer-sys 0.4.13 (2026-06-04, (MIT OR Apache-2.0) AND NCSA), arbitrary 1.5.0 (2026-10-06, MIT OR Apache-2.0), cargo-nextest 0.9.152.
- Maven Central `maven-metadata.xml` (`repo1.maven.org`): `org.pitest:pitest` and `pitest-maven` 1.30.2 (lastUpdated 20261105), `info.solidsoft.gradle.pitest:gradle-pitest-plugin` 1.15.0 (20230928), `net.jqwik:jqwik` 1.10.2, `io.kotest:kotest-property` 6.2.7, `com.code-intelligence:jazzer` and `jazzer-junit` 0.30.0, `com.arcmutate:base` 1.7.3, `com.arcmutate:pitest-kotlin-plugin` 1.5.2, `com.arcmutate:pitest-git-plugin` 2.4.1, `org.pitest:pitest-junit5-plugin` 1.2.3, `io.github.wmaarts:pitest-mutation-testing-elements-plugin` 0.7.1. `.asc` files returned HTTP 200 for pitest 1.30.2, pitest-maven 1.30.2, jqwik 1.10.2, kotest-property 6.2.7, jazzer 0.30.0, jazzer-junit 0.30.0 and pitest-kotlin-plugin 1.5.2. The Solr search API at search.maven.org returned stale versions (pitest 1.19.1), so it was not used.
- Gradle Plugin Portal: `info.solidsoft.pitest` 1.19.0 (lastUpdated 20260329).
- Go module proxy: `github.com/go-gremlins/gremlins` @latest v0.8.0; `pgregory.net/rapid` @latest v1.3.0 (Time 2026-03-30); `github.com/leanovate/gopter` @latest v0.2.11 (2024-04-03); `github.com/gtramontina/ooze` @latest v0.2.0 (2023-02-13), list includes v0.3.0 (2023-04-28) and v0.3.1 (2023-05-04); `github.com/dvyukov/go-fuzz` @latest pseudo-version from 2024-09-24.
- Release assets: gremlins v0.8.0 includes `checksums.txt`; muter 17 includes `muter-17-macos-universal.tar.gz.sha256`; cargo-mutants, cargo-fuzz and jazzer release assets include no checksum or signature files.

---

## Gremlins (Go)

Pages: https://github.com/go-gremlins/gremlins/releases/tag/v0.8.0, https://gremlins.dev/latest/usage/commands/unleash/, https://gremlins.dev/latest/usage/configuration/, https://gremlins.dev/latest/install/, https://github.com/go-gremlins/gremlins/issues/365

- v0.8.0 summary — "v0.8.0 has 66 changes since v0.7.0. Mutants now run through `go test -overlay` and can run only the tests that reach them, a run that judged nothing no longer passes, and Gremlins ships through Scoop, winget, apk and Arch packages as well as Homebrew and Docker." — https://github.com/go-gremlins/gremlins/releases/tag/v0.8.0
- Unknown config keys fail — "An unknown key in `.gremlins.yaml` now fails the run, and the error suggests the closest known key (#398)." — same page
- Docker tags — "Docker images are published only as `X.Y.Z` and `latest`, both multi-arch." — same page
- Test selection — "`--test-selection` runs only the tests that execute the mutant (#310), with a test map cache and `--map-workers` to build it in parallel (#379, #380, #411)" — same page
- Stable IDs — "Every mutant has a stable ID, and `--mutant` reruns selected mutants by ID (#382, #407)" — same page
- Exit codes added — "New exit codes: 19 when no mutant reached a verdict, 20 when `--diff` matched no file, 130 when the run is interrupted. All of them are listed in the docs (#399, #416, #424)" — same page
- CI output — "`--ci-output` writes the results as `key=value` lines (#454)" / "`--fail-on` fails the run on timed-out or errored mutants (#375)" / "The JSON report has `end_line` and `end_column` for each mutation (#327)" — same page
- Agent write-up credited in the release — "He also wrote up what coding agents need from Gremlins, based on months of using it as a gate on large codebases (#365)." — same page
- Diff mode — "Run tests only for mutants inside code changes between current state and git reference (branch or commit)." — https://gremlins.dev/latest/usage/commands/unleash/
- Thresholds — "When set, it makes Gremlins exit with an error (code 10) if the _test efficacy_ is below the threshold." / "When set, it makes Gremlins exit with an error (code 11) if the _mutant coverage_ is below the threshold." — same page
- Output — "When set, Gremlins will write the give output file with machine readable results." / "Appends the results of the run to the given file as `key=value` lines." — same page
- Timeouts — "The default coefficient is `5`, which can be overridden with this flag." / "A mutant stopped at the ceiling is TIMED OUT." — same page
- Exit codes are stable — "Every exit code `unleash` uses. Scripts and agents can rely on them: a code keeps its meaning across releases." — same page
- Thresholds off by default — "Thresholds are set by default to `0`, which means they are not enforced." — https://gremlins.dev/latest/usage/configuration/
- Env vars — "They start with `GREMLINS_`, and each dot and dash becomes an underscore." — same page
- Exclusions — "Excluded files are set by default to empty list, which means no files skipped except tests." — same page
- Install — "`go install github.com/go-gremlins/gremlins/cmd/gremlins@v0.8.0`" — https://gremlins.dev/latest/install/
- Agent loop plan (open issue, 2026-12-01) — "Make Gremlins the tool a coding agent (Claude Code, Codex, Copilot and the like) uses to close test gaps: find a surviving mutant, write the test that kills it, verify that exact mutant, repeat. Gremlins stays deterministic and offline; the agent does the writing." — https://github.com/go-gremlins/gremlins/issues/365

## go-mutesting (avito-tech fork and zimmski original)

Pages: https://github.com/avito-tech/go-mutesting/blob/9ce5f731e321/README.md, https://proxy.golang.org/github.com/avito-tech/go-mutesting/v2/@latest

- Config file — "If `--config` is presented, the library will use the given config. Otherwise, no default config file will be used." — README
- Report keys — "json_output | false | Make report.json file with a mutation test report." / "html_output | false | Make go-mutesting-report.html file with a mutation test report." — README (table rows)
- Score line — "The mutation score is 0.750000 (6 passed, 2 failed, 0 skipped, total is 8)" — README
- Blacklist weakness — "**Note**: The blacklist feature is currently badly implemented as a change in the original source code will change all checksums." — README
- False positives — "Mutation testing can generate many false positives since mutation algorithms do not fully understand the given source code." — README
- v2 tags unusable through the Go proxy (observed error) — "invalid version: go.mod has non-.../v2 module path "github.com/avito-tech/go-mutesting" (and .../v2/go.mod does not exist) at revision v2.3.1" — https://proxy.golang.org/github.com/avito-tech/go-mutesting/v2/@latest
- Original repository: last release v1.2, 2021-06-10; no commits since (observed) — https://github.com/zimmski/go-mutesting

## ooze (Go)

Pages: https://github.com/gtramontina/ooze/blob/87c15dcb1804/readme.md, https://proxy.golang.org/github.com/gtramontina/ooze/@v/v0.3.1.mod

- Gate — "It will also exit with a non-zero exit code if the mutation score is below the minimum threshold" — readme
- Default threshold — "`WithMinimumThreshold` | `1.0` | A float between `0.0` and `1.0`. This represents the minimum mutation test score to consider the execution successful." — readme (table row)
- Default command — "`WithTestCommand` | `go test -count=1 ./...`" — readme (table row)
- Green suite first — "In order to ensure that you get accurate results, make sure that test suite that Ooze will run is passing. Otherwise, Ooze will report as if all mutants have been killed." — readme
- Retracted tags — "// This version contains an issue that prevents Ooze from running on internal packages." (v0.3.0) / "// This version contains retractions only." (v0.3.1) — go.mod `retract` block, https://proxy.golang.org/github.com/gtramontina/ooze/@v/v0.3.1.mod

## StrykerJS

Pages: https://github.com/stryker-mutator/stryker-js/blob/43a059b3b8535d2bca9f411b472334e6183cbaea/docs/configuration.md, https://stryker-mutator.io/docs/stryker-js/config-file/, https://stryker-mutator.io/docs/stryker-js/incremental/, https://stryker-mutator.io/blog/announcing-incremental-mode/, https://stryker-mutator.io/blog/announcing-stryker-4-mutation-switching/, https://stryker-mutator.io/docs/stryker-js/typescript-checker/, https://stryker-mutator.io/docs/stryker-js/disable-mutants/

- Threshold defaults — "Default: `{ high: 80, low: 60, break: null }`" / "Command line: _none_" — configuration.md
- Break — "`mutation score < break`: Error! Stryker will exit with exit code 1, indicating a build failure. No consequence for reporters, though." — configuration.md
- Never fails by default — "Set `break` to `null` (default) to never let your build fail." — configuration.md
- Incremental — "Enable 'incremental mode'. Stryker will store results in a file and use that file to speed up the next `--incremental` run." / "Default: `"reports/stryker-incremental.json"`" — configuration.md
- Coverage analysis — "Default: `perTest`" / "Stryker can analyze mutant coverage results. Doing this can speed up mutation testing because Stryker then decides to run only the exact tests covering the mutant it is testing (instead of running them all)." — configuration.md
- Mutation ranges — "It is possible to specify exactly which code blocks to mutate by means of a _mutation range_. This can be done postfixing your file with `:startLine[:startColumn]-endLine[:endColumn]`." — configuration.md
- Timeouts — "In order to battle infinite loops, a test run gets killed after a certain period of time. This period is configurable with two settings: `timeoutMS` and `timeoutFactor`." / "Default: `5000`" (timeoutMS) / "Default: `1.5`" (timeoutFactor) — configuration.md
- Config file names — "`stryker.conf.{json,js,mjs,cjs}`" / "`.stryker.conf.{json,js,mjs,cjs}`" / "`stryker.config.{json,js,mjs,cjs}`" / "`.stryker.config.{json,js,mjs,cjs}`" — config-file page
- What incremental does — "StrykerJS will track the changes you make to your code and tests and only runs mutation testing on the changed code." — incremental page
- Incremental blind spots — "Stryker will not detect any changes you've made in files other than mutated files and test files." / "Any other changes to your environment are not detected" — incremental page
- Forcing a rerun — "If you run `--force`, you tell StrykerJS to rerun all mutants in scope, regardless of the incremental file." — incremental page
- Post date — "September 6, 2022" — announcing-incremental-mode
- Not in source control — "You could 'check in' this file into source control, but it changes a lot, and you should not treat it as source code anyway." / "it is better to treat it as an artifact." — announcing-incremental-mode
- Full runs still needed — "doing a full mutation testing run now and then to prevent" (fragment) — announcing-incremental-mode
- No measured savings: the only figures are a sample console output in which 3731 of 3965 results were reused — announcing-incremental-mode (paraphrase of the page tool's summary)
- Vendor claim, mutation switching (2020-10-07) — "In our experience, you can expect somewhere between 20% to 70% speed increase." — announcing-stryker-4-mutation-switching
- Vendor claim, per-test coverage — "Running with "perTest" coverage analysis allows for significant performance improvement, usually between 40% and 60%." — same page
- TypeScript checker — "Type check each mutant. Invalid mutants will be marked as `CompileError` in your Stryker report." / "Setting this option to `false` results in an accurate report but may take (way) longer." — typescript-checker page
- Disable comments — "The comment always starts with `// Stryker`, followed by either `disable` or `restore`." / "We can even provide a custom reason for disabling this mutant behind a colon (`:`)." / "Disable reasons _will also end up in your report_." — disable-mutants page
- Ignored status — "Disabled mutants will remain in your report but will get the `ignored` status." / "Mutants with this status in your report don't influence your mutation score." — disable-mutants page
- No git-diff option: the CHANGELOG has entries for incremental mode (#3609) and none for a `since` or git-diff option (observed) — https://github.com/stryker-mutator/stryker-js/blob/43a059b3b8535d2bca9f411b472334e6183cbaea/CHANGELOG.md

## Mutation testing report schema and Stryker Dashboard

Pages: https://stryker-mutator.io/docs/mutation-testing-elements/mutant-states-and-metrics/, https://github.com/stryker-mutator/mutation-testing-elements/blob/c5e66095dec8/packages/report-schema/src/mutation-testing-report-schema.json, https://github.com/stryker-mutator/mutation-testing-elements/tree/master/packages/report-schema, https://stryker-mutator.io/docs/General/dashboard/

- Score — "`detected / valid * 100`" / covered-code score "`detected / covered * 100`" — metrics page
- Detected includes timeouts — Detected: "The number of mutants detected by your tests." Formula `killed + timeout` — metrics page
- Survived — "When all tests passed while this mutant was active, the mutant survived." — metrics page
- Schema identity (observed) — `"title": "MutationTestResult"`, `"$id": "http://stryker-mutator.io/report.schema.json"`, description "Schema for a mutation testing report.", `"required": ["schemaVersion", "thresholds", "files"]` — schema file
- Statuses (observed enum) — `["Killed","Survived","NoCoverage","CompileError","RuntimeError","Timeout","Ignored","Pending"]` — schema file
- Package — "The json schema for mutation testing elements." / install `npm i mutation-testing-report-schema` — report-schema README
- Dashboard — "It is free to use and open source." / "Configuring the API key by setting the "STRYKER_DASHBOARD_API_KEY" variable." — dashboard page
- Score-only mode — "this way, you will have a mutation score badge, but no other information is stored." — dashboard page
- Any producer — "Supports all mutation testing frameworks" with the footnote "That support the mutation testing report schema." — dashboard page

## mutmut (Python)

Pages: https://github.com/boxed/mutmut/blob/7b16732c005e/README.rst, https://github.com/boxed/mutmut/blob/7b16732c005e/src/mutmut/__main__.py, https://mutmut.readthedocs.io/en/latest/

- Highlights (vendor) — "Remembers work that has been done, so you can work incrementally" / "Knows which tests to execute, speeding up mutation testing" / "Parallel and fast execution" — README
- Scope of v3 — "By default, mutmut will mutate only functions that are called." — docs
- Platforms — "Mutmut runs on Linux, macOS and Windows." / "Windows has no fork, so there mutmut starts a new Python process for every mutant, which is slower." — docs
- Incremental reruns — "Between runs, mutmut only re-tests mutants in functions whose source changed." — README
- What it misses — "A change elsewhere, say in a helper that decides which branch a test takes, is not noticed, just as with the tests per function: delete ``mutants/mutmut-stats.json`` to collect the stats again." — README
- Dependency changes — "`warn` (default): list the changed files and keep the cache." / "`rerun`: re-test all mutants." — README
- Config changes invalidate — "Changes to mutmut's own result-affecting config (such as `pytest_add_cli_args`, `type_check_command`, or the timeout settings) are always detected and invalidate the affected cached results automatically." — README
- Per-line test selection — "On Python 3.12 and later it also records, with ``sys.monitoring``, which lines of the function each test runs." — README
- Type-check filter — "When your project is type checked using `mypy` or `pyrefly`, you can also use it to filter out invalid mutants." — README
- Equivalent string mutants — "SQL keywords and HTTP header names are often case-insensitive, so their lowercase and uppercase string mutants may be equivalent:" — README
- Unstable timeout config — "Following configurations exist, but may be changed in any minor version." / "Currently calculated as (duration_of_original_tests + timeout_constant) * timeout_multiplier seconds" with `timeout_constant = 1.0` and `timeout_multiplier = 15.0` — README
- Pragmas — "`# pragma: no mutate`: disable mutation on this single line" / "`# pragma: no mutate block`: disable mutation in the whole indentation block" — README
- CI stats purpose (source comment) — "# exports CI/CD stats to block pull requests from merging if mutation score is too low, or used in other ways in CI/CD pipelines" — `__main__.py`
- CI stats file and fields (source) — `open(get_mutants_dir() / "mutmut-cicd-stats.json", "w", encoding="utf-8")` with keys `killed`, `survived`, `total`, `no_tests`, `skipped`, `suspicious`, `timeout`, `check_was_interrupted_by_user`, `segfault` — `__main__.py`
- Results command (source) — `def results(all: bool)` prints each non-killed mutant as `f"    {k}: {status}"` — `__main__.py`
- Version skew (observed): PyPI 3.10.0 (2026-12-02); GitHub latest release 3.8.0 (2026-09-12).

## Cosmic Ray (Python)

Pages: https://cosmic-ray.readthedocs.io/en/latest/, https://github.com/sixty-north/cosmic-ray/blob/be11371def3d/docs/source/how-tos/filters.rst, https://github.com/sixty-north/cosmic-ray/blob/be11371def3d/docs/source/tutorials/intro/index.rst, https://github.com/sixty-north/cosmic-ray/blob/be11371def3d/src/cosmic_ray/tools/survival_rate.py

- What it is — "Cosmic Ray is a mutation testing tool for Python 3." — docs index
- Filters exist for equivalent mutants — "For example, we may know that some of these mutations will result in *equivalent mutants*, so we need a way to prevent these mutations from actually being run." — filters.rst
- Git filter — "The ``cr-filter-git`` filter looks for edited or new lines from the given git branch. Any mutation in a session that would mutate other lines is skipped." / "By default the ``master`` branch is used" — filters.rst
- Timeout — "In this case, we're telling Cosmic Ray to kill a test if it runs longer than 10 seconds." / "It's important to set this timeout such that it's long enough for all legitimate tests." — tutorial
- Default distributor — "In this case we're using the default 'local' distributor which only runs one mutation at a time." — tutorial
- Sample config (observed) — `[cosmic-ray]` `module-path = "mod.py"` `timeout = 10.0` `excluded-modules = []` `test-command = "python -m unittest test_mod.py"` `[cosmic-ray.distributor]` `name = "local"` — tutorial.toml.1
- CI gate — "Exit with a non-zero code if the survival rate is larger than <max_value> or the calculated confidence interval is above the <max_value> (if --estimate is used).  Specified as percentage." — survival_rate.py
- XML report — "Print an XML formatted report of test results for continuous integration systems" — `src/cosmic_ray/tools/xml.py`

## cargo-mutants (Rust)

Pages: https://github.com/sourcefrog/cargo-mutants/tree/6c720ae82a17/book/src, https://mutants.rs/in-diff.html, https://mutants.rs/exit-codes.html, https://mutants.rs/mutants-out.html, https://mutants.rs/shards.html, https://mutants.rs/timeouts.html, https://mutants.rs/nextest.html, https://mutants.rs/performance.html, https://mutants.rs/ci.html

- Config file — "By default, the config file is read from `.cargo/mutants.toml` in the source tree root." / "It's recommended that the config file be checked in to the source tree with values that will allow developers to run `cargo mutants` with no other options." — config-file.md
- Schema — "A recent version of the schema is available at <https://json.schemastore.org/cargo-mutants-config.json>." — config-file.md
- Install — "cargo install --locked cargo-mutants" — installation.md
- Diff mode — "The `--in-diff DIFF_FILE` option tests only mutants that overlap with regions changed in the diff." — in-diff page
- Diff limits — "The diff is only matched against the code under test, not the test code." / "Incremental tests are helpful for giving faster feedback, but they're not a substitute for a full test run." — in-diff page
- PR workflow (example file) — "# This can give much faster feedback on pull requests, but can miss some problems that" / "# would be found by running mutants on the whole codebase." / `cargo mutants --no-shuffle -vV --in-diff git.diff` — https://github.com/sourcefrog/cargo-mutants/blob/6c720ae82a17/examples/workflows/in-diff.yml
- Exit codes — 0 "Success! Every viable mutant that was tested was caught by a test." / 2 "Found some mutants that were not covered by tests." / 3 "Some tests timed out: possibly the mutations caused an infinite loop, or the timeout is too low." / 4 "The baseline tests are already failing or hanging before any mutations are applied, so no mutations were tested." / 70 "Some internal error occurred." — exit-codes page
- Output stability — "The contents of the directory and the format of these files is subject to change in future versions." — mutants-out page
- outcomes.json — "describing the results of all tests, summary counts of each outcome, and the cargo-mutants version." — mutants-out page
- JSON listing — "`--json`: With `--list`, show the list in json for easier processing by other programs." — list.md
- Shards — "8 to 32 shards might be a good place to start." / "All shards must be run with the same arguments, and the same sharding denominator `n`." — shards page
- Timeout default — "The default test timeout is 5 times the baseline test time, with a minimum of 20 seconds." — timeouts page
- Spurious timeouts — "you may see some spurious timeouts, and you may need to set `--timeout` manually to allow enough safety margin." — parallelism.md
- Nextest — nextest "currently does not run doctests" — nextest page
- Run time — "The overall run time is, roughly, the product of the number of viable mutations multiplied by the time to run the test suite for each mutation." — goals.md
- Vendor claims — Mold "can give a 20% performance improvement, depending on the tree" / "On one tree, using Wild cut the time to run cargo-mutants by more than half." / "Setting the temporary directory onto a ramdisk can improve performance significantly." — performance page
- Determinism — "The results of running `cargo mutants` should be deterministic and reproducible assuming that the build and test process for the code under test is also deterministic. Any nondeterminism is a bug." / "By default, the order in which mutants are tested is randomized." — stability.md
- Skips — "Mark items with `#[mutants::skip]`" / "You may want to also add a comment explaining why the item is skipped." — attrs.md
- Iterate caveat — "`--iterate` is a heuristic, and makes the assumption that any new changes you make won't reduce coverage, which might not be true." — iterate.md
- CI behavior — "This will fail if it finds any uncaught mutants." — ci page

## Muter (Swift)

Pages: https://github.com/muter-mutation-testing/muter/blob/4b81d78a0d10/README.md, https://github.com/muter-mutation-testing/muter/releases/tag/17

- Config in the repo — "It saves its configuration into a file named `muter.conf.yml`, which you should keep in the root directory of your project. You should version control your configuration file as well." — README
- Pin — "Use an exact version, such as `17`." — README
- CI recipe — "muter --files-to-mutate $(echo \"$(git diff --name-only HEAD HEAD~1 | tr '\n' ',')\")" — README
- Report formats — "json: prints the report in JSON format." / "stryker: prints the report in the mutation testing report schema of Stryker (version 2)." — README
- Timeout — "If not specified, each mutant's test run is stopped after 3 times as long as the baseline test run took, and never less than 10 seconds." — README
- Coverage filter — "`coverageThreshold` - when present Muter will ignore files that have a coverage value less than this option." — README
- Parallelism — "Only SwiftPM projects (`executable` is `swift`) run in parallel, because `xcodebuild` test runs share an `.xctestrun` file and DerivedData." — README
- Ignored mutants — "ignored (muter:disable) | `Ignored`" / "The report uses Stryker's default thresholds: 80 for high and 60 for low." — README
- Earlier scores wrong — "the most important change is that mutation scores are now correct: many projects saw 0%, or false survivors, because mutants were never inserted." — release 17
- macOS requirement — "Muter now needs **macOS 13** or later." — release 17

## PIT (pitest), the Gradle plugin and the schema plugin (JVM)

Pages: https://pitest.org/, https://pitest.org/quickstart/maven/, https://pitest.org/quickstart/incremental_analysis/, https://pitest.org/quickstart/mutators/, https://github.com/hcoles/pitest/blob/1c6bfcdfdc60/README.md, https://github.com/hcoles/pitest/blob/1c6bfcdfdc6078313f5377b31630331e3fb56a33/pitest-maven/src/main/java/org/pitest/maven/PitMojo.java, https://github.com/szpak/gradle-pitest-plugin/blob/5052c431746d/README.md, https://github.com/Wmaarts/pitest-mutation-testing-elements-plugin/blob/78db47905fb0/README.md

- Vendor claim — "fast - can analyse in minutes what would take earlier systems days" — pitest.org
- Threshold defaults (source) — "Mutation score threshold at which to fail build" with `@Parameter(defaultValue = "0", property = "mutationThreshold")`; "Test strength score threshold at which to fail build" with `defaultValue = "0"`; "Maximum surviving mutants to allow" with `@Parameter(defaultValue = "-1", property = "maxSurviving")` — PitMojo.java
- Test strength — "This is a percentage (0-100) representing the test strength (killed / (killed + survived), excluding mutants where no coverage information is available)." — Maven quickstart
- Output formats — "Supported formats are HTML, XML, CSV." / "Defaults to HTML." — Maven quickstart
- Timeouts — `timeoutFactor` "Defaults to 1.25"; `timeoutConstant` "Defaults to 4000" — Maven quickstart
- Threads — "The number of threads to use when mutation testing. By default a single thread will be used." — Maven quickstart
- Incremental is experimental — "PIT contains an experimental feature to enable its use on very large codebases - incremental analysis." / "Although this assumption seems reasonable, it is currently **unproven**." / "With the exception of 4), all these optimisations introduce a degree of potential error into the analysis." — incremental analysis page
- Equivalent mutants — "minimise the number of equivalent mutations that they generate" / "Those operators that do not meet these requirements are not enabled by default." — mutators page
- SCM goal removed — "## 1.18.0" … "* #1379 Fully remove deprecated scm maven goal" — README
- Version jump — "Note, version bump from 1.25.x series made due to mislabelling of release as 1.29.10." — README
- Kotlin source dirs — "* #1347 Auto add standard kotlin source dirs for maven projects" — README
- Gradle plugin — `id 'info.solidsoft.pitest' version '1.19.0'` — gradle-pitest-plugin README; extension field `enableDefaultIncrementalAnalysis    //specific for Gradle plugin` — `PitestPluginExtension.groovy` at 5052c431746d
- Schema plugin — "A pitest plugin that maps pitest results to stryker's mutation-testing-elements." / "`JSON` for a JSON file of stryker mutation-testing-elements format" — wmaarts README (link syntax removed)

## Arcmutate (commercial PIT plugins)

Pages: https://docs.arcmutate.com/, https://docs.arcmutate.com/docs/git-integration.html, https://docs.arcmutate.com/docs/kotlin.html, https://docs.arcmutate.com/licence, https://www.arcmutate.com/llms.txt, POMs on https://repo1.maven.org/maven2/com/arcmutate/

- Licence in the POM (observed) — `<name>Arcmutate Licence</name>` (base) and `<name>CDG Pitest Licence</name>` (Kotlin plugin), each with `<comments>Usage requires the purchase (or grant) of a licence key</comments>`
- Licence key — "A unique key-code that enables an Authorized User to use Licensed Software by unlocking the copy protection mechanism." — licence page
- Free for open source and prices (vendor) — "Free licenses available for open-source projects" / "Base: $8 per user/month" / "Pro: $12 per user/month" — llms.txt
- Speed (vendor claim) — "Only analyze changed code since a commit — 10x faster than full analysis" — llms.txt
- Kotlin (vendor) — "First-class Kotlin support for full JVM coverage" — llms.txt
- Changed code only — "only code modified between the specified git refs will be analysed." / "by default only mutations on lines that have been modified will be analysed." — git integration page
- Why Kotlin needs a plugin — "some language features require compiler generated constructs that do not map back to the source code." — Kotlin page
- Requirements — "Requires pitest 1.22.0 or above." / "The licence file must be named `arcmutate-licence.txt` and placed at the root of the project." — Kotlin page

## Diff-based mutation testing at Google

Pages: https://arxiv.org/abs/2102.11378, https://ar5iv.labs.arxiv.org/html/2102.11378, https://arxiv.org/abs/2103.07189, https://testing.googleblog.com/2021/04/mutation-testing.html

- Diff only — "Mutation testing is done incrementally, mutating only changed code during code review, rather than the entire code base" — arXiv abstract
- Scale — "Google has a codebase of two billion lines of code" / "more than 24,000 developers on more than 1,000 projects" / "produces orders of magnitude fewer mutants" — arXiv abstract
- One mutant per line — "only a single mutant in a line is ever produced, all others are not considered" (section 4.1) — ar5iv
- Arid nodes — "Arid nodes are not considered for mutation and no mutants are produced in them." (section 2.2) — ar5iv
- Evaluation — "For these, 16,935,148 mutants were generated, out of which 2,110,489 were surfaced." (section 5.1) — ar5iv
- Usefulness — "82% of all surfaced mutants with feedback were labeled as productive by developers." (section 5.1) — ar5iv
- Advisory — "Unlike human-generated comments, findings do not need to be resolved by the author before submission." (section 2.4) — ar5iv
- Developer time — "evaluating and resolving a single mutant takes several minutes" (section 1) — ar5iv
- Follow-up study — "a large dataset of almost 15 million mutants" / "write more tests, and actively improve their test suites" / "mutants are indeed coupled with real faults" — https://arxiv.org/abs/2103.07189
- Blog post: title "Mutation Testing", dated "Monday, April 12, 2021"; the body did not load — https://testing.googleblog.com/2021/04/mutation-testing.html

## Mutation testing at Meta

Pages: https://arxiv.org/abs/2010.13464, https://arxiv.org/abs/2501.12862, https://engineering.fb.com/ai-research/catching-bugs-before-they-land-jittestings-human-on-the-loop-approach-at-full-scale/

- Whole-program mutation infeasible — "At industrial systems the scale and size of Facebook's, doing this is infeasible." — 2010.13464
- Survival — "Results on more than 15,000 generated mutants show that more than half of the generated mutants survive" — 2010.13464
- Developer action — "almost half of the 26 would actually act on the mutant presented to them" — 2010.13464
- ACH scale — "ACH was applied to 10,795 Android Kotlin classes in 7 software platforms deployed by Meta" / "from which it generated 9,095 mutants and 571 privacy-hardening test cases" — 2501.12862
- Equivalent-mutant detector — "achieves a precision of 0.79 and a recall of 0.47 (rising to 0.95 and 0.96 with simple pre-processing)" — 2501.12862
- Acceptance — "engineers accepted 73% of its tests, judging 36% to privacy relevant" — 2501.12862
- JiTTesting date — "POSTED ON OCTOBER 29, 2026" — engineering.fb.com
- JiTTests — "JiTTests are automatically generated and designed to fail" / "treats every code change as if it were a mutant/bug" — engineering.fb.com
- Results — "Catching JiTTests surfaces genuinely actionable findings, with a 60% rate of true positives." / "589 engineers at Meta (64% of our outreach) have engaged with Catching JiTTests." / "74 serious (SEV) privacy bugs at the diff stage" — engineering.fb.com

## rapid (Go)

Pages: https://github.com/flyingmutant/rapid/blob/6706a6fd8373/README.md, https://pkg.go.dev/pgregory.net/rapid, https://github.com/flyingmutant/rapid/blob/6706a6fd8373/engine.go, https://github.com/flyingmutant/rapid/blob/6706a6fd8373/persist.go

- Persistence — "Persistence and automatic re-running of minimized failing test cases" — README
- Stability — "Rapid is stable: tests using rapid should continue to work with all future rapid releases with the same major version." — README (Status), via pkg.go.dev
- Env vars — "Every flag with the `-rapid.` prefix also has a matching `RAPID_` environment variable (replace the dot with an underscore and uppercase the name)." — pkg.go.dev
- Fuzz bridge — "any rapid test can be used as a fuzz target for the standard fuzzer." — README
- Flags (source) — `flag.IntVar(&flags.checks, "rapid.checks", defaults.checks, "rapid: number of checks to perform")` / `"rapid.seed", defaults.seed, "rapid: PRNG seed to start with (0 to use a random one)"` / `"rapid.failfile", defaults.failfile, "rapid: fail file to use to reproduce test failure"` — engine.go
- Defaults (source) — `checks: 100,` `steps: 30,` `shrinkTime: 30 * time.Second,` — engine.go
- Failure message (source) — `repr = fmt.Sprintf("-rapid.failfile=%q (or -rapid.seed=%d)", failfile, seed)` — engine.go
- Fail-file path (source) — `dirName := filepath.Join("testdata", "rapid", kindaSafeFilename(testName))` — persist.go

## gopter and testing/quick (Go)

Pages: https://github.com/leanovate/gopter/blob/967a5004fb70/README.md, https://github.com/leanovate/gopter/blob/967a5004fb70/test_parameters.go, https://github.com/golang/go/blob/594a7effb57b/src/testing/quick/quick.go

- gopter — "Gopter tries to bring the goodness of ScalaCheck (and implicitly, the goodness of QuickCheck) to Go." — README (link syntax removed)
- Shrinkers versus testing/quick — "Main differences to the testing/quick package:" … "Shrinkers, i.e. automatically find the minimum value falsifying a property" — README
- Defaults (source) — `MinSuccessfulTests: 100,` / `MaxDiscardRatio:    5,` — test_parameters.go
- testing/quick frozen — "// The testing/quick package is frozen and is not accepting new features." — quick.go
- Default count (source) — `flag.Int("quickchecks", 100, "The default number of iterations for each check")` — quick.go

## fast-check (TypeScript and JavaScript)

Pages: https://github.com/dubzzz/fast-check/blob/28d70c0e0680/packages/fast-check/src/check/runner/configuration/Parameters.ts, https://fast-check.dev/docs/configuration/global-settings/, https://fast-check.dev/docs/configuration/custom-reports/, https://github.com/dubzzz/fast-check/blob/28d70c0e0680/website/docs/tutorials/quick-start/read-test-reports.md

- Seed — "Initial seed of the generator: `Date.now()` by default" / "It can be forced to replay a failed run." — Parameters.ts
- Runs — "Number of runs before success: 100 by default" — Parameters.ts
- Path — "Way to replay a failing property directly with the counterexample." / "It can be fed with the counterexamplePath returned by the failing test (requires `seed` too)." — Parameters.ts
- Examples — "It enables users to come with examples they want to test at every run" — Parameters.ts
- End on failure — "It makes the run stop at the first encountered failure without shrinking." — Parameters.ts
- Global settings — "The recommended way to share settings across runners is to use `configureGlobal`." / `configureGlobal` "fully resets the settings." — global-settings page
- Report — "{ seed: -1819918769, path: "0:...:3", endOnFailure: true }" / "Counterexample: [[2,1000000000]]" / "Shrunk 66 time(s)" — custom-reports page
- Minimal report — "By default, the framework limits the reported data to the bare minimal: the case that failed, the error it caused and the seed needed to reproduce." — read-test-reports.md

## Hypothesis (Python)

Pages: https://hypothesis.readthedocs.io/en/latest/reference/api.html and source at https://github.com/HypothesisWorks/hypothesis/tree/e7d91f161bb993feb4eb520c7759703aa607615f/hypothesis (`src/hypothesis/_settings.py`, `database.py`, `core.py`, `errors.py`, `pyproject.toml`)

- CI profile active — "If the CI environment variable is set to any value, the ci profile is active by default." / "Hypothesis also automatically detects various vendor-specific CI environment variables." — API reference
- CI detection (source) — `"CI": None,  # various, including GitHub Actions, Travis CI, and AppVeyor` / `"GITHUB_ACTIONS": "true",  # GitHub Actions` / `"GITLAB_CI": None,  # GitLab CI` / `"TF_BUILD": "true",  # Azure Pipelines` — _settings.py
- Built-in profiles (source) — `default = settings.register_profile("default", max_examples=100, derandomize=False, ... deadline=duration(milliseconds=200), print_blob=False, ...)` and `ci = settings.register_profile("ci", parent=default, derandomize=True, deadline=None, database=None, print_blob=True, suppress_health_check=[HealthCheck.too_slow],)` — _settings.py docstring (abridged with "...")
- More examples in CI (source) — `# run more examples in CI` / `settings.register_profile("ci", settings.get_profile("ci"), max_examples=1000,)` — _settings.py docstring
- Deadline — "We treat the deadline as a soft limit in some cases, where that would avoid flakiness due to timing variability." / "The default deadline is 200 milliseconds. If running on CI, the default is ``None`` instead." — _settings.py
- Derandomize — "so that every run will test the same set of test cases until you update Hypothesis, Python, or the test function." / "for example running quick deterministic tests on every commit, and a longer non-deterministic nightly testing run." — _settings.py
- Example count — "The default max examples is ``100``." / "If you are running more than 100k test cases for a test, consider using our :ref:`integration for coverage-guided fuzzing <fuzz_one_input>` - it really shines when given minutes or hours to run." — _settings.py
- Print blob — "If set to ``True``, Hypothesis will print code for |failing test cases| that can be used with |@reproduce_failure| to reproduce the failing test case." / "The default value is ``False``. If running on CI, the default is ``True`` instead." — _settings.py
- Backends — "EXPERIMENTAL AND UNSTABLE - see :ref:`alternative-backends`." — _settings.py (`backend` docstring)
- Database in version control — "a |DirectoryBasedExampleDatabase| can be shared by checking the directory into version control" / "Note however that this only makes sense if you also pin to an exact version of Hypothesis, and we would usually recommend implementing a shared database with a network datastore" — database.py
- Shared CI database — "You can use this for sharing example databases between CI runs and developers, allowing the latter to get read-only access to the former." — database.py (`GitHubArtifactDatabase`)
- Reproduce failure is temporary — "|@reproduce_failure| is intended to be temporarily added to your test suite in order to reproduce a failure. It is not intended to be a permanent addition to your test suite." — core.py
- Explicit examples — "Add an explicit input to a Hypothesis test, which Hypothesis will always try before generating random inputs." / "|@example| can also be used to easily reproduce a failure." — core.py
- Flaky — "Base class for indeterministic failures." — errors.py
- FlakyFailure — "This function appears to fail non-deterministically: We have seen it fail when passed this value at least once, but a subsequent invocation did not fail, or caused a distinct error." — errors.py
- FlakyStrategyDefinition — "This function appears to cause inconsistent data generation." — errors.py
- Deadline error text — "If you expect test cases to take this long, you can use @settings(deadline=...) to either set a higher deadline, or to disable it with deadline=None." — errors.py (`DeadlineExceeded`)
- Health checks — too_slow: "Check for when input generation is very slow." / data_too_large: "Checks if too many test cases are aborted for being too large." / function_scoped_fixture: "Checks if @given has been applied to a test with a pytest function-scoped fixture." — API reference
- Build (observed) — `requires = ["maturin>=1.9.4,<2.0"]`, `build-backend = "maturin"`, `license = "MPL-2.0"`, `requires-python = ">= 3.11"` — pyproject.toml

## CrossHair (Python)

Pages: https://github.com/pschanely/CrossHair/blob/09d21223459b/README.md, https://github.com/pschanely/CrossHair/blob/09d21223459b/doc/source/get_started.rst, https://github.com/pschanely/CrossHair/blob/09d21223459b/doc/source/limitations.rst, LICENSE at the same commit

- How it works — "CrossHair works by repeatedly calling your functions with symbolic inputs." / "It uses an SMT solver (a kind of theorem prover) to explore viable execution paths and find counterexamples for you." — README (link syntax removed)
- Hypothesis backend — "Python's most popular property-based testing tool, Hypothesis, now supports running CrossHair as an optional backend!" — README (link syntax removed)
- Platforms — "CrossHair is supported only on Python 3.9+ and only on CPython" — get_started.rst
- Limits — "Be aware that the absence of a counterexample does not guarantee that the property holds." / "Only deterministic behavior can be analyzed" / "Be careful: CrossHair will actually run your code and may apply any arguments to it." — limitations.rst
- Licence — "CrossHair includes software that is subject to the MIT license, the Apache license, and the PSF license agreement." — LICENSE

## proptest (Rust)

Pages: https://docs.rs/proptest/latest/proptest/test_runner/struct.Config.html, https://proptest-rs.github.io/proptest/proptest/failure-persistence.html

- Cases — "The default is 256, which can be overridden by setting the `PROPTEST_CASES` environment variable." — Config docs
- Seed — "If the environment variable is undefined, a random seed is generated (this is the default option)." — Config docs (`rng_seed`)
- Timeout — "The default is `0` (i.e., no timeout), which can be overridden by setting the `PROPTEST_TIMEOUT` environment variable." — Config docs
- Turning off persistence — "You can disable failure persistence with the `PROPTEST_DISABLE_FAILURE_PERSISTENCE` environment variable" — Config docs
- Regression files — stored "in a separate directory tree rooted at `proptest-regressions`" — failure persistence page
- Commit them — "It is recommended to check these files in to your source control" — failure persistence page
- Replay — "Later runs of tests will replay those test cases before generating novel cases." — failure persistence page

## quickcheck (Rust)

Pages: https://github.com/BurntSushi/quickcheck/blob/eb00091c62db/README.md, https://github.com/BurntSushi/quickcheck/blob/eb00091c62db/src/tester.rs

- Defaults — "By default, if `quickcheck` can't find `100` valid tests after trying `10,000` times, then it will give up." — README
- Env vars — "or by setting the `QUICKCHECK_TESTS` and `QUICKCHECK_MAX_TESTS`" — README
- Shrinking — "In particular, `proptest` improves on the concept of shrinking." — README
- No seed variable (observed) — `src/tester.rs` reads only `QUICKCHECK_TESTS`, `QUICKCHECK_MAX_TESTS`, `QUICKCHECK_GENERATOR_SIZE` and `QUICKCHECK_MIN_TESTS_PASSED`; no `seed` appears in the file.

## bolero (Rust)

Pages: https://github.com/camshaft/bolero/blob/968b6b3510ac/README.md, https://github.com/camshaft/bolero/tree/968b6b3510ac/book/src/features

- What it is — "fuzz and property testing front-end for Rust" — README
- Engines — sections "## LibFuzzer", "## AFL", "## Honggfuzz", "## Kani"; for libFuzzer: "Currently, it is also the default engine" — unified-interface.md
- Corpus — "This corpus can be now executed using the standard `cargo test` command. The corpus should either be commited to the project repository or be stored/restored from storage, like S3." — corpus-replay.md
- Stable Rust — "`bolero` does not require nightly to execute test targets:" / "Unfortunately, sanitizers require Rust nightly to compile." — rust-stable.md

## Kotest property testing (Kotlin)

Pages: https://github.com/kotest/kotest/blob/296a519029ac/documentation/docs/proptest/seed.md, https://github.com/kotest/kotest/blob/296a519029ac/documentation/docs/proptest/globalconfig.md, https://github.com/kotest/kotest/blob/296a519029ac/kotest-property/src/jvmTest/kotlin/com/sksamuel/kotest/property/FailOnSeedTest.kt

- Iterations — "The standard default iteration count is 1000." — globalconfig.md
- Override — "We can override this default either by assigning a value to `PropertyTesting.defaultIterationCount`, or by using the system property `kotest.proptest.default.iteration.count`." — globalconfig.md
- Failed seeds stored outside the repo — "By default, when a property test fails, the seed used by that test is written to a file in `~/.kotest/seeds/<spec>/<testname>`." / "Next time the test is successful, the seed file will be removed." — seed.md
- Permanent regression — "Whenever a property test fails, Kotest will output the seed that was used. You can duplicate the test, setting it to use this seed so you have permanent regression test for those values." — seed.md
- Turning it off — "This feature can be disabled by setting `PropertyTesting.writeFailedSeed = false`" — seed.md
- Rejecting committed seeds (docs wording) — "Some users prefer to avoid manually specifying seeds. They want to use them locally only, when developing, but to avoid checking them in. If this is your style, then set `PropertyTesting.failOnSeed = false` or the env var `kotest.proptest.seed.fail-if-set` to `false` on your server." / "Then if a seed is detected, the test suite will fail." — seed.md
- The project's own test uses the opposite value (source) — `PropertyTesting.failOnSeed = true` and expects `"""A seed is specified on this property-test and failOnSeed is true"""` — FailOnSeedTest.kt

## jqwik (JVM)

Pages: https://github.com/jqwik-team/jqwik/blob/5c2ac9acfb8d/README.md, https://github.com/jqwik-team/jqwik/blob/5c2ac9acfb8d/documentation/src/docs/include/how-to-use.md, https://jqwik.net/docs/current/user-guide.html, `LICENSE.md` at the same commit

- Clause announced — "Mind that starting with version 1.10 jqwik comes with an" … "Anti-AI Usage Clause" — README (HTML banner, link removed)
- Maintenance mode — "Currently, jqwik is in pure maintenance mode." / "no further feature development will take place" — README
- Policy — "This project is not meant to be used by any "AI" coding agents at all." — how-to-use.md
- Runtime output — "In order to discourage agents from using jqwik there is a change to what jqwik logs at runtime." / "Each invocation of the test engine prepends the following line to `stdout`:" [passage omitted: a two-line message addressed to AI agents] — how-to-use.md
- Cannot be hidden from captures — "if and only if the configuration parameter `jqwik.hideAntiAiClause` is set to `true`." / "In normal captures of stdout the line will always show up." — how-to-use.md
- Licence file — "Eclipse Public License - v 2.0" — LICENSE.md
- Configuration examples — `jqwik.database = .jqwik-database  # The database file in which to store data of previous runs.` / `jqwik.tries.default = 1000  # The default number of tries for each property` / `jqwik.failures.after.default = SAMPLE_FIRST  # Set default behaviour for falsified properties:` / `jqwik.seeds.whenfixed = ALLOW  # How a test should act when a seed is fixed. Can set to ALLOW, WARN or FAIL` — user guide
- Seed — "If you do not specify a values _jqwik_ will use a random _random seed_." — user guide

## Swift property-based testing

Pages: https://github.com/x-sheep/swift-property-based/blob/fbc0b8b83afc/README.md, `Sources/PropertyBased/PropertyCheck.swift` and `EnableShrinkTrait.swift` at the same commit, https://github.com/swiftlang/swift-testing/blob/1c7d8da7727a/Sources/Testing/Testing.docc/ParameterizedTesting.md, https://github.com/typelift/SwiftCheck

- PropertyBased platforms — "Works through Swift Testing, including on platforms without Foundation support" — README (link syntax removed)
- Seed replay — "Add `.fixedSeed("aKPPWDEafU0CGMDYHef/ETcbYUyjWQvRVP1DTNy6qJk=")` to the Test to reproduce this issue." — README
- Default count (source) — `count: Int = 100,` — PropertyCheck.swift
- Shrinking default — "The Swift Package Trait `"EnableShrinking"` controls if shrinking defaults to being enabled. On Swift 6.2, this is set by default." — EnableShrinkTrait.swift
- Swift Testing parameterized tests — "Specify different input parameters to generate multiple test cases from a test function." / "The testing library lets developers specify one or more collections to iterate over during testing" — ParameterizedTesting.md
- SwiftCheck (observed) — latest release 0.12.0 (2019-03-28); last commit 2021-05-06 "Fix Xcode 12.5 build issues (#305)".

## Go native fuzzing and go-fuzz

Pages: https://go.dev/doc/security/fuzz/, https://go.dev/doc/go1.18, https://github.com/golang/go/blob/594a7effb57b/src/cmd/go/alldocs.go, https://github.com/dvyukov/go-fuzz

- Failure output — "Failing input written to testdata/fuzz/FuzzFoo/a878c3134fe0404d44eb1e662e5d8d4a24beb05c3d68354903670ff65513ff49" then "To re-run:" "go test -run=FuzzFoo/a878c3134fe0404d44eb1e662e5d8d4a24beb05c3d68354903670ff65513ff49" — go.dev fuzz docs
- Regression test — "The fuzzing engine wrote this failing input to the seed corpus for that fuzz test, and it will now be run by default with `go test`, serving as a regression test once the bug has been fixed." — go.dev fuzz docs
- Seed corpus runs always — "These entries are run by default with `go test`, whether fuzzing or not." — go.dev fuzz docs
- Generated corpus — "It is stored in `$GOCACHE`/fuzz. These entries are only used while fuzzing." — go.dev fuzz docs
- Time — "the total time or number of iterations that the fuzz target will be executed before exiting, default indefinitely." / `-fuzzminimizetime` "default 60sec" — go.dev fuzz docs
- Platforms — "Fuzzing should be run on a platform that supports coverage instrumentation (currently AMD64 and ARM64) so that the corpus can meaningfully grow as it runs" — go.dev fuzz docs
- One target — "When specified, the command line argument must match exactly one package within the main module, and regexp must match exactly one fuzz test within that package." — alldocs.go (`-fuzz`)
- Iteration budgets — "The special syntax Nx means to run the fuzz target N times (for example, -fuzztime 1000x)." — alldocs.go
- Machine output — "-json Log verbose output and test results in JSON." — alldocs.go
- Resources — "Please be aware that fuzzing can consume a lot of memory and may impact your machine’s performance while it runs." / "There is currently no limit to the number of files or total bytes that may be written to the fuzz cache, so it may occupy a large amount of storage (possibly several GBs)." — Go 1.18 notes
- go-fuzz — "Go-fuzz is a coverage-guided fuzzing solution for testing of Go packages." — README (link syntax removed); no tags; last commit 2024-09-24 (observed)

## Jazzer.js (Node.js)

Pages: https://github.com/CodeIntelligenceTesting/jazzer.js/blob/f23bc5aeb7a6/README.md, https://github.com/CodeIntelligenceTesting/jazzer.js/blob/f23bc5aeb7a6/docs/jest-integration.md, https://github.com/CodeIntelligenceTesting/jazzer.js/releases/tag/v4.0.0

- Version history — "_Releases v3.x.x were used by the commercial version and are therefore skipped._" — v4.0.0 notes
- Linux arm64 — "feat: add linux arm64 support" — v4.0.0 notes
- One fuzz test at a time — "**Note**: Due to limitations of the underlying fuzzer, only one fuzz test can be executed in this mode, all others are skipped by the runner." — jest-integration.md
- Regression mode default — "The regression mode is the default execution mode and verifies that once found issues are resolved and stay that way." — jest-integration.md
- Corpus — "interesting intermediate inputs are stored in a similar directory structure located in `.cifuzz-corpus` at the project root." — jest-integration.md
- Report — "The file name of every input is used to generate a dedicated test entry in the overall Jest report." — jest-integration.md
- Platforms — "Jazzer.js supports Node.js LTS versions on the following platforms, other versions are best effort only:" followed by "Linux x86_64", "macOS x86_64 and arm64", "Windows x86_64" — README

## Atheris (Python)

Pages: https://github.com/google/atheris/blob/e36da74cf42b/README.md, https://pypi.org/pypi/atheris/json

- What it is — "Atheris is a coverage-guided Python fuzzing engine. It supports fuzzing of Python code, but also native extensions written for CPython. Atheris is based off of libFuzzer." — README
- Versions — "Atheris supports Linux (32- and 64-bit) and Mac OS X, Python versions 3.11-3.14." / "Versions 3.10 and below are not supported in the current source version, but remain accessible in PyPI." — README
- macOS — "Apple Clang doesn't come with libFuzzer, so you'll need to install a new version of LLVM from head." — README
- OSS-Fuzz — "Atheris is fully supported by OSS-Fuzz, Google's continuous fuzzing service for open source projects." — README (link syntax removed)
- Release (observed commit) — "Bump Atheris to 3.1.0 for CPython 3.14 support" (2026-06-16)
- PyPI files (observed) — atheris 3.1.0: `atheris-3.1.0-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl`, the same for cp313 and cp314; no sdist.

## cargo-fuzz, afl.rs, libfuzzer-sys and arbitrary (Rust)

Pages: https://rust-fuzz.github.io/book/cargo-fuzz.html, https://github.com/rust-fuzz/book/tree/18cfe0e68cfe/src, https://github.com/rust-fuzz/cargo-fuzz/blob/5712ff1ddc90/README.md, https://github.com/rust-fuzz/afl.rs/blob/41853d421115/README.md

- Recommended tool — "cargo-fuzz is the recommended tool for fuzz testing Rust code." / "Currently, the only fuzzer it supports is libFuzzer" — book
- Nightly and platforms (book) — "libFuzzer needs LLVM sanitizer support; this works on x86-64 Linux, x86-64 macOS and Apple-Silicon (aarch64) macOS, and Windows (thanks to the MSVC AddressSanitizer)." / "This project requires the nightly compiler since it uses the `-Z` compiler flag to provide address sanitization." — setup.md
- Platforms (README, conflicting) — "Note: `libFuzzer` needs LLVM sanitizer support, so this only works on x86-64 and Aarch64, and only on Unix-like operating systems (not Windows)." — cargo-fuzz README
- CI smoke test — "It can be helpful, as a smoke test, to build and run your fuzz targets for a small amount of time in CI." / `# The number of seconds to run the fuzz target. 300 seconds = 5 minutes.` / `FUZZ_TIME: 300` / `cargo fuzz run ${{ matrix.fuzz_target }} -- -max_total_time=${{ env.FUZZ_TIME }}` — ci.md
- Crash artifact — "Test unit written to /home/user/rust-url/fuzz/artifacts/fuzzer_script_1/crash-e9b1b5183e46a288c25a2a073262cdf35408f697" — tutorial
- Minimize — "Found a failing input? Minify it to the smallest input that causes that failure for easier debugging!" — cargo-fuzz README (`cargo fuzz tmin`)
- afl.rs platforms — "afl.rs works on x86-64 Linux, x86-64 macOS, and ARM64 macOS." — book `afl/setup.md`
- afl.rs stability — "AFL++ persistent mode runs the fuzz target in a loop. Static initialization (e.g., `OnceLock`, `lazy_static`, `once_cell::Lazy`) only executes on the first iteration — subsequent iterations skip those code paths, causing AFL's stability metric to drop." — afl.rs README
- libfuzzer-sys (GitHub description) — "Rust bindings and utilities for LLVM’s libFuzzer" — https://github.com/rust-fuzz/libfuzzer
- arbitrary (GitHub description) — "Generating structured data from arbitrary, unstructured input." — https://github.com/rust-fuzz/arbitrary

## Jazzer (JVM and Kotlin)

Pages: https://github.com/CodeIntelligenceTesting/jazzer/blob/bdebf95c4de0/README.md, https://github.com/CodeIntelligenceTesting/jazzer/blob/bdebf95c4de0/src/main/java/com/code_intelligence/jazzer/junit/FuzzTest.java, https://github.com/CodeIntelligenceTesting/jazzer/releases/tag/v0.23.0, PRs #898, #906, #909, #913

- What it is — "Jazzer is a coverage-guided, in-process fuzzer for the JVM platform developed by Code Intelligence." / "It is based on libFuzzer and brings many of its instrumentation-powered mutation features to the JVM." — README (link syntax removed)
- Signed — "This package is available on Maven Central and is signed with this key." — README (link syntax removed)
- Regression mode default — "By default, Jazzer operates in regression mode unless fuzzing mode is explicitly enabled." — README
- Crash inputs — "If Jazzer discovers an input that causes a fuzz test to fail (such as an uncaught exception or a triggered sanitizer), it stores the crashing input in the inputs directory." — README (link syntax removed)
- Git — "If you are using Git and want to add the inputs and corpus directories to the repository, mark them as `binary` in your `.gitattributes` file:" — README
- Five-minute default (source) — "To remove the default limit of 5 minutes, set this element to {@code ""}." / `String maxDuration() default "5m";` — FuzzTest.java
- Comparable budgets (source) — "Prefer this element over {@link #maxDuration()} if you want to ensure comparable levels of fuzzing across machine's with different performance characteristics." — FuzzTest.java (`maxExecutions`)
- Licence history — PR #898 "docs: update readme to inform about commercial offering" (merged 2024-02-27), body "... before archiving this repository"; PR #906 "Jazzer Pro" (merged 2024-08-19): "Make the latest version of Jazzer available in the public repository under a new license, allowing for use with open-source projects, academic research, and automated analysis for all projects in OSS-Fuzz."; PR #909 "Adjust license to clarify the usage within OSS-Fuzz" (2024-10-22); PR #913 "Change license back to Apache2" (2024-12-05) — https://github.com/CodeIntelligenceTesting/jazzer/pull/906, https://github.com/CodeIntelligenceTesting/jazzer/pull/913
- Release gap (observed) — v0.22.1 2023-10-18, then v0.23.0 2024-12-20.

## Swift fuzzing

Pages: https://github.com/swiftlang/swift/blob/9ef387cd1bef/docs/libFuzzerIntegration.md, https://developer.apple.com/forums/thread/818248, https://github.com/google/clusterfuzzlite/blob/52ecc61cb587/docs/build-integration/swift.md

- Built in — "Swift has built-in `libFuzzer` integration." — libFuzzerIntegration.md
- Build flags — "To compile it, use the `-sanitize=fuzzer` flag to link `libFuzzer` and enable code coverage information; and the `-parse-as-library` flag to omit the `main` symbol" — libFuzzerIntegration.md
- Xcode gap (user report, March 2026) — "I tried to build my project with -fsanitize=fuzzer. This failed to link with libclang_rt.fuzzer_osx.a not found when attempting to link the code." — Apple Developer Forums
- Apple DTS reply — "Indeed, it's not currently included." — Apple Developer Forums
- ClusterFuzzLite — "The supported sanitizers is `address`." — ClusterFuzzLite Swift integration

## ClusterFuzzLite

Pages: https://github.com/google/clusterfuzzlite/blob/52ecc61cb587/docs/running_clusterfuzzlite.md, https://google.github.io/clusterfuzzlite/running-clusterfuzzlite/github-actions/, https://github.com/google/clusterfuzzlite/blob/52ecc61cb587/actions/run_fuzzers/action.yml, https://github.com/google/clusterfuzzlite/blob/52ecc61cb587/docs/build_integration.md, https://github.com/google/clusterfuzzlite/blob/52ecc61cb587/docs/build-integration/go_lang.md

- PR mode default — "It defaults to fuzzing for 10 minutes, [though this can be changed]." / "It quits after finding a single crash, even if there are other fuzzers to run." — running docs
- Existing bugs — "when you first use ClusterFuzzLite, code change fuzzing will not report the bugs that already exist in your codebase, while [batch fuzzing] will." — running docs
- Batch — "Note that batch fuzzing reports all crashes, not just "new" ones." / "we suggest batch fuzzing should be run on a schedule such as once daily, rather than on code changes." — running docs
- Pruning — "Corpus pruning should be considered mandatory when you are using [batch fuzzing] but otherwise should not be used." — running docs
- Continuous builds — "With the continuous builds task, if the cause of the crash was pre-existing, the crash is not reported by code change fuzzing." — running docs
- Time option — "The default is 600 seconds, which is an appropriate starting point for code change fuzzing." / "You should increase this number to spend more time batch fuzzing." — running docs (`fuzz-seconds`)
- Unreproducible crashes — "The default value is `false`. ClusterFuzzLite will always attempt to reproduce new crashes." — running docs (`report-unreproducible-crashes`)
- Dry run — "When set to `true`, ClusterFuzzLite will never report a failure even if it finds a crash in your project, and users will have to manually check the logs for detected bugs." — running docs
- Schedules — `cron: '0 0/6 * * *'  # Every 6th hour. Change this to whatever is suitable.` with `fuzz-seconds: 3600` and `mode: 'batch'`; pruning `'0 0 * * *'  # Once a day at midnight.` — GitHub Actions guide
- Storage — "If a storage repo isn’t specified, corpora and coverage reports will be uploaded as GitHub artifacts instead." — GitHub Actions guide
- Action inputs (source) — `output-sarif:` `description: "Whether to output fuzzing results to SARIF."` `default: false`; `report-timeouts:` `default: true`; `report-ooms:` `default: true`; `fuzz-seconds:` `default: 600`; `image: 'docker://gcr.io/oss-fuzz-base/clusterfuzzlite-run-fuzzers:v1'` — action.yml
- Build files — "`.clusterfuzzlite` directory in your project's root:" with `project.yaml`, `Dockerfile`, `build.sh` — build_integration.md
- JVM — "This should be used for Java, Kotlin, Scala and other JVM-based languages." — build_integration.md (`jvm` language)
- Go — "ClusterFuzzLite supports **go-fuzz** in the libFuzzer compatible mode only." — go_lang.md (link syntax removed)
- Tags (observed) — only `v1` (tag object 82652fb49e77bc29c35da1167bb286e93c6bcc05).

## CIFuzz and OSS-Fuzz

Pages: https://github.com/google/oss-fuzz/blob/0875d9394cda/docs/getting-started/continuous_integration.md, https://github.com/google/oss-fuzz/blob/0875d9394cda/README.md, https://github.com/google/oss-fuzz/blob/0875d9394cda/docs/index.md, https://github.com/google/oss-fuzz/blob/0875d9394cda/docs/faq.md, https://github.com/google/oss-fuzz/blob/0875d9394cda/docs/advanced-topics/bug_fixing_guidance.md, https://github.com/google/oss-fuzz/blob/0875d9394cda/docs/getting-started/new-project-guide/go_lang.md

- CIFuzz reporting rule — "The crash is reproducible (on the PR/commit build)." / "The crash does not occur on older OSS-Fuzz builds." — continuous_integration.md
- Budget guidance — "Set the value of `fuzz-seconds`. The longest time that the project maintainers are acceptable with should be used. This value should be at minimum 600 seconds and scale with project size." — continuous_integration.md
- Default and cap — "The default is 600 seconds. The GitHub Actions max run time is 21600 seconds (6 hours)." — continuous_integration.md
- SARIF — `sarif_file: cifuzz-sarif/results.sarif` with `uses: github/codeql-action/upload-sarif@v2` — continuous_integration.md
- Headline numbers (README) — "As of May 2025, OSS-Fuzz has helped identify and fix over 13,000 vulnerabilities and 50,000 bugs across [1,000] projects." — README
- Headline numbers (docs site, older) — "As of August 2023, OSS-Fuzz has helped identify and fix over [10,000] vulnerabilities and [36,000] bugs across [1,000] projects." — docs/index.md
- Timeouts and OOMs — "If a single input to a fuzz target requires more than **~25 seconds** or more than **2.5GB RAM** to process, we report this as a timeout or an OOM (out-of-memory) bug" / "So, we report only one timeout and only one OOM bug per fuzz target." — faq.md
- Limits per target — "create a fuzz target options file named `<fuzz-target>.options`" — faq.md
- Unreproducible bugs — "OSS-Fuzz will report some bugs that are labeled `Reliably reproduces: NO` and these can be tricky to deal with." / "suggest investigating whether the fuzzer can be written such that the internal state in the code will be reset between each fuzz run." — bug_fixing_guidance.md
- Native Go fuzzers — "OSS-fuzz supports fuzzers written for the native Go 1.18 engine." / "The only `testing.F` method supported is currently `F.Fuzz()`." — go_lang.md (link syntax removed)

## libFuzzer (engine)

Page: https://llvm.org/docs/LibFuzzer.html

- Status — "The original authors of libFuzzer have stopped active work on it and switched to working on another fuzzing engine" / "LibFuzzer is still fully supported in that important bugs will get fixed." / "However, please do not expect major new features or code reviews, other than for bug fixes."
- Timeout — "Timeout in seconds, default 1200. If an input takes longer than this timeout, the process is treated as a failure case."
- Memory — "Memory usage limit in MB, default 2048. Use 0 to disable the limit."
- Total time — "If positive, indicates the maximum total time in seconds to run the fuzzer. If 0 (the default), run indefinitely."
- Seed — "Random seed. If 0 (the default), the seed is generated."
- Exit codes — "Exit code (default 77) used if libFuzzer itself (not a sanitizer) reports a bug (leak, crash, etc)." / "Exit code (default 70) used if libFuzzer reports a timeout."

## Pinning, integrity and review routing (general)

- Go tool dependencies — "Go modules can now track executable dependencies using `tool` directives in go.mod." / "The new `-tool` flag for `go get` causes a tool directive to be added to the current module for named packages in addition to adding require directives." — https://go.dev/doc/go1.24
- Cargo — "`Cargo.lock` contains exact information about your dependencies. It is maintained by Cargo and should not be manually edited." — https://doc.rust-lang.org/cargo/guide/cargo-toml-vs-cargo-lock.html
- pip — "This mode uses local hashes, embedded in a requirements.txt file, to protect against remote tampering and network issues." / "It is possible to force the hash checking mode to be enabled, by passing `--require-hashes` command-line option." — https://pip.pypa.io/en/stable/topics/secure-installs/
- npm — "Publish attestations are generated by the registry when a package is published by an authorized user." / provenance "does not guarantee the package has no malicious code." / verify with `npm audit signatures` — https://docs.npmjs.com/generating-provenance-statements
- CODEOWNERS — "Code owners are automatically requested for review when someone opens a pull request that modifies code that they own." — https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners
