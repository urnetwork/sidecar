# Evidence: CI gate, hermetic builds and fast test loops

Sources were fetched on 2026-12-08. They are the projects' own repositories, docs, registries and changelogs, plus two Google Testing Blog posts and one Meta paper. This file backs `tools-detail/ci-tests.md` in the research folder.

How to read the quotes:

- Quotes are exact.
- Where I removed markdown link syntax, reST roles or emoji icons inside a quote, the words are unchanged.
- In GitHub docs quotes, Liquid variables appear as their rendered names, for example "GitHub Actions" for `{% data variables.product.prodname_actions %}`.
- Text taken from HTML pages has its whitespace normalized.
- A few pages were read through a summarizing fetch tool, not as raw text. Those bullets say "(via fetch tool)"; their wording was not re-checked against the raw page.
- "Vendor claim" marks a number a company published about its own product.

---

## Versions and licences (registries and GitHub API, 2026-12-08)

These are data, not quotes. Calls: `gh api repos/OWNER/REPO --jq '{archived, pushed_at, license: .license.spdx_id}'` and `gh api repos/OWNER/REPO/releases/latest`, plus PyPI JSON, the npm registry and the crates.io API. None of the repos below is archived.

- Bazel 9.3.3 (2026-11-19, Apache-2.0); Bazelisk v1.31.0 (2026-11-26); Buck2 (repo `meta/buck2`, moved from `facebook/buck2`) date tags, newest `2026-12-01` (prerelease); Pants release_2.32.2 (2026-11-01); Nix tag 2.36.0 (commit 2026-11-18, LGPL-2.1 by GitHub detection); `@devcontainers/cli` 0.92.0 (2026-12-04, MIT); mise v2026.12.5 (2026-12-07, MIT); aqua v2.66.1 (2026-11-04; GitHub API licence "none", LICENSE file says "MIT License"); Earthly v0.8.16 (2025-07-16, MPL-2.0); EarthBuild v0.8.20 (2026-11-26, MPL-2.0).
- sccache v0.21.0 (2026-12-04, Apache-2.0); cargo-nextest 0.9.152 (2026-11-13; crates.io licence "Apache-2.0 OR MIT"); rustup tag 1.29.3 (commit 2026-11-02).
- gotestsum v1.13.0 (2025-09-11; last push 2026-04-15; Apache-2.0); Go: go1.27.5 is first in https://go.dev/dl/?mode=json; golang/go BSD-3-Clause.
- Vitest 5.1.2 (2026-11-25, MIT); Jest 30.5.2 (2026-09-18, MIT); jest-junit v17.0.0 (2026-04-24, Apache-2.0); Nx 24.1.1 (2026-12-03, MIT); turbo 2.11.14 (2026-12-06, MIT); @playwright/test 1.65.2 (2026-12-01, Apache-2.0); mocha 12.0.3 (2026-10-01, MIT); eslint-plugin-jest 29.17.4 (2026-12-08, MIT); @vitest/eslint-plugin 1.6.28 (2026-10-22, MIT).
- pytest 9.2.0 (2026-10-27, MIT); pytest-xdist 3.8.0 (2025-07-01, MIT); pytest-testmon 2.4.2 (2026-12-08, MIT); pytest-rerunfailures 16.7 (2026-09-17, MPL-2.0); pytest-randomly 5.1.0 (2026-11-08, MIT); pytest-split 0.11.0 (2026-02-03, MIT); pytest-json-report 1.5.0 (2022-03-15; last push 2023-07-31; MIT); flaky 3.8.1 (2024-03-12; box/flaky last push 2025-09-08; Apache-2.0); uv 0.13.13 (2026-12-04, "MIT OR Apache-2.0"); diffoscope 341 (2026-12-04, GPL-3+); reprotest 0.7.33 (2026-09-21, GPL-3+, "Development Status :: 3 - Alpha").
- swift-package-manager and swift-testing swift-6.4.3-RELEASE (2026-11-20, Apache-2.0); xcbeautify 3.2.1 (2026-04-04, MIT).
- Gradle v9.9.3 (2026-11-27, Apache-2.0); test-retry-gradle-plugin v1.6.6 (2026-09-07, Apache-2.0); gradle/actions v6.4.1 (2026-10-28); JUnit (junit-team/junit-framework) r6.1.3 (2026-08-07, EPL-2.0).
- zizmor v1.33.1 (2026-11-22, MIT); pinact v5.0.2 (2026-10-25, MIT); Renovate 45.23.2 (2026-12-08, AGPL-3.0); dependabot-core v0.408.0 (2026-12-07, MIT); act v0.2.99 (2026-11-28, MIT); actionlint v1.7.12 (2026-03-30; last push 2026-07-16; MIT); OpenSSF Scorecard v5.7.0 (2026-11-19, Apache-2.0); step-security/harden-runner v2.24.0 (2026-12-02, Apache-2.0; not researched further).

---

## Bazel

Pages: https://github.com/bazelbuild/bazel/blob/master/docs/external/lockfile.mdx , .../docs/docs/user-manual.mdx , .../docs/remote/bep.mdx , .../docs/remote/caching.mdx , .../docs/reference/test-encyclopedia.mdx , .../src/main/java/com/google/devtools/build/docgen/templates/attributes/test/flaky.html , .../src/main/java/com/google/devtools/build/lib/buildeventstream/proto/build_event_stream.proto

- Lockfile name — "The lockfile is generated under the workspace root with the name `MODULE.bazel.lock`." — https://github.com/bazelbuild/bazel/blob/master/docs/external/lockfile.mdx
- Strict lockfile mode for CI — "`error`: Like `update`, but if any information consulted during resolution is missing or out-of-date, Bazel will fail with an error. This mode never changes the lockfile or performs network requests during resolution." — same page
- Pin Bazel with the lockfile — "Use `bazelisk` to run Bazel, and include a `.bazelversion` file in version control that specifies the Bazel version corresponding to the lockfile. Because Bazel itself is a dependency of your build, the lockfile is specific to the Bazel version, and will change even between backwards compatible Bazel releases." — same page
- Test result caching — "If this option is set to 'auto' (the default) then Bazel will only rerun a test if any of the following conditions applies:" / "Bazel detects changes in the test or its dependencies" / "the test is marked as `external`" / "multiple test runs were requested with `--runs_per_test`" / "the test failed." / "If 'no', all tests will be executed unconditionally." — https://github.com/bazelbuild/bazel/blob/master/docs/docs/user-manual.mdx (`--cache_test_results`)
- FLAKY counts as passed for the exit code — "A test that initially fails but eventually succeeds is reported as `FLAKY` on the test summary. It is, however, considered to be passed when it comes to identifying Bazel exit code or total number of passed tests. Tests that fail all allowed attempts are considered to be failed." — same page (`--flaky_test_attempts`)
- Attempt limits — "By default (when this option is not specified, or when it is set to default), only a single attempt is allowed for regular tests, and 3 for test rules with the `flaky` attribute set. You can specify an integer value to override the maximum limit of test attempts. Bazel allows a maximum of 10 test attempts in order to prevent abuse of the system." — same page
- Detecting flakes by repetition — "If this option is specified (by default it is not), Bazel will detect flaky test shards through `--runs_per_test`. If one or more runs for a single shard fail and one or more runs for the same shard pass, the target will be considered flaky with the flag. If unspecified, the target will report a failing status." — same page (`--runs_per_test_detects_flakes`)
- Terse summary — "`terse` lists only failed and flaky tests." — same page (`--test_summary`)
- The `flaky` attribute — "If set, executes the test up to three times, marking it as failed only if it fails each time. By default, this attribute is set to False and the test is executed only once. Note, that use of this attribute is generally discouraged - tests should pass reliably when their assertions are upheld." — flaky.html template
- BEP as JSON — "The following Bazel command line flags will output the BEP in human-readable formats, such as text and JSON:" followed by `--build_event_text_file` and `--build_event_json_file` — https://github.com/bazelbuild/bazel/blob/master/docs/remote/bep.mdx
- Retries in BEP — "For test executions, `TargetComplete` announces initial test attempts (`TestResult`), while each retry attempt is announced by the attempt that immediately preceded it." — same page
- BEP status values (proto excerpt) — `enum TestStatus { NO_STATUS = 0; PASSED = 1; FLAKY = 2; TIMEOUT = 3; FAILED = 4; INCOMPLETE = 5; REMOTE_FAILURE = 6; FAILED_TO_BUILD = 7; TOOL_HALTED_BEFORE_TESTING = 8; }` — build_event_stream.proto
- Hermetic tests — "Tests should be *hermetic*: that is, they ought to access only those resources on which they have a declared dependency. If tests are not properly hermetic then they do not give historically reproducible results." — https://github.com/bazelbuild/bazel/blob/master/docs/reference/test-encyclopedia.mdx
- Pass means exit code zero — "If a test process runs to completion and terminates normally with an exit code of zero, the test has passed. Any other result is considered a test failure. In particular, writing any of the strings `PASS` or `FAIL` to stdout has no significance to the test runner." — same page
- XML results — "Location to which test actions should write a test result XML output file. Otherwise, Bazel generates a default XML output file wrapping the test log as part of the test action. The XML schema is based on the JUnit test result schema." (`XML_OUTPUT_FILE`) — same page
- Who writes the remote cache — "Take care in who has the ability to write to the remote cache. You may want only your CI system to be able to write to the remote cache." / "Use the following flag in addition to the one above to only read from the remote cache:" `build --remote_upload_local_results=false` — https://github.com/bazelbuild/bazel/blob/master/docs/remote/caching.mdx
- Poisoning is a recognized case — "Create a clean cache after a cache was poisoned" — same page
- Known correctness gaps — "When an input file is modified during a build, Bazel might upload invalid results to the remote cache." / "Bazel currently does not track tools outside a workspace. This can be a problem if, for example, an action uses a compiler from `/usr/bin/`. Then, two users with different compilers installed will wrongly share cache hits because the outputs are different but they have the same action hash." — same page

## Bazelisk

Page: https://github.com/bazelbuild/bazelisk (README)

- Pin per repo — "As a company using Bazel or as a project owner, add a `.bazelversion` file to your repository."
- Checksum only on request — "By default Bazelisk retrieves Bazel releases, release candidates and binaries built at green commits from Google Cloud Storage. The downloaded artifacts are validated against the SHA256 value recorded in `BAZELISK_VERIFY_SHA256` if this variable is set in the configuration file."

## Buck2

Pages: https://github.com/meta/buck2/blob/main/docs/rule_authors/test_execution.md , .../docs/getting_started/install.md , .../docs/users/build_observability/build_report.md , README

- Open-source test runner — "In its open-source build, Buck2 ships with a built-in simplistic test runner." / "This test runner receives the commands defined by `ExternalRunnerTestInfo` and simply executes them. Exit code zero means the test passed, and any other exit code means it failed." — test_execution.md
- Pinning — "Set `BUCK2_VERSION` to a release tag to install that release instead of `latest`." / "Additionally, for each bi-monthly release there is a dotslash file that is appropriate for committing to a repository. This will automatically fetch the correct version and architecture for each user, and ensures a consistent build environment for each commit in the repo." — install.md
- Machine output — "To request a build report, pass `--build-report <path>` to `buck build` on the CLI. `buck test` also supports `--build-report <path>`. Its final report includes `test_exit_code`, the test verdict before build errors take precedence in the command's exit status." — build_report.md
- Status and licence — the README badges read `release-unstable, "Developer Edition"` and `license-MIT OR Apache--2.0`. The repo holds `LICENSE-APACHE` and `LICENSE-MIT`.

## Pants

Pages: https://github.com/pantsbuild/pants/blob/main/docs/docs/python/goals/test.mdx , .../docs/docs/using-pants/advanced-target-selection.mdx , .../docs/docs/getting-started/initial-configuration.mdx , .../docs/docs/getting-started/installing-pants.mdx

- Fine-grained invalidation — "If you run `pants test ::`, and then you only change one file, then only tests that depended on that changed file will need to rerun." — test.mdx
- Hermetic test env — "Test runs are _hermetic_, meaning that they are stripped of the parent `pants` process's environment variables. This is important for reproducibility, and it also increases cache hits." — test.mdx
- Forcing a run — "To force your tests to run again, rather than reading from the cache, run `pants test --force path/to/test.py`." — test.mdx
- Retries — "Pants can automatically retry failed tests. This can help keep your builds passing even with flaky tests, like integration tests." with `[test]` / `attempts_default = 3` — test.mdx
- JUnit — "To save JUnit XML result files, set the option `[test].report`" / "This will default to writing test reports to `dist/test/reports`." — test.mdx
- Selection — "By default, `--changed-since` will only run over files directly changed. Often, though, you will want to run over any dependents of those changed files, meaning any targets that depend on the changed files. Use ` --changed-dependents=direct` or ` --changed-dependents=transitive` for this:" — advanced-target-selection.mdx
- Version pin — "where `$PANTS_VERSION` is the version of Pants that you want to pin your repo to. When you'd like to upgrade Pants, edit `pants_version` and the `pants` script will self-update on the next run." — initial-configuration.mdx
- Launcher verification — the install page shows `gh attestation verify ~/.local/bin/pants --repo pantsbuild/scie-pants --signer-repo pantsbuild/scie-pants`, and a `.sha256` file next to each launcher download — installing-pants.mdx

## Nix flakes

Pages: https://github.com/NixOS/nix/blob/master/src/nix/flake.md , https://github.com/NixOS/nix/blob/master/src/libutil/experimental-features.cc

- Lock file — "Inputs specified in `flake.nix` are typically "unlocked" in the sense that they don't specify an exact revision. To ensure reproducibility, Nix will automatically generate and use a *lock file* called `flake.lock` in the flake's directory. The lock file is a UTF-8 JSON file." — flake.md
- Still experimental upstream (source excerpt) — `.tag = Xp::Flakes, .name = "flakes", .description = R"( Enable flakes. ...` with `.trackingUrl = "https://github.com/NixOS/nix/milestone/27"` in the experimental-features table — experimental-features.cc on `master`

## Dev containers

Pages: https://github.com/devcontainers/spec/blob/main/docs/specs/devcontainer-lockfile.md , https://github.com/devcontainers/cli (README)

- Implemented — "This has now been implemented:" — devcontainer-lockfile.md
- Purpose — "Introduce a lockfile that records the exact version, download information and checksums for each feature listed in the devcontainer.json." / "Improved security by detecting when a feature's release artifact changes after its checksum was first recorded in the lockfile ("trust on first use")." — devcontainer-lockfile.md
- Spec's file name — "The lockfile is named `devcontainer-lock.json`, is located in the same folder as the `devcontainer.json` and contains a JSON object with a `"features"` property holding the above keys." — devcontainer-lockfile.md
- CLI behaviour and its file name — "Lockfiles (`.devcontainer-lock.json`) are generated by default when running `build` or `up` to pin feature versions for reproducible builds. Use `--no-lockfile` to opt out, or `--frozen-lockfile` to enforce an existing lockfile." — CLI README

## mise

Pages: https://github.com/jdx/mise/blob/main/docs/dev-tools/mise-lock.md , https://github.com/jdx/mise/blob/main/docs/continuous-integration.md

- What the lock holds — "`mise.lock` records the exact versions that the requests in `mise.toml` resolved to, with download URLs and checksums where the backend provides them. Commit it next to `mise.toml` so every machine and CI job installs the same tools." — mise-lock.md
- Commands — `mise lock             # resolve the configured tools and write mise.lock` / `mise install --locked # install exactly what mise.lock records` — mise-lock.md
- Missing checksum fails — "Each of those URLs also needs a checksum, or mise fails before downloading, naming the tool, platform and URL." — mise-lock.md
- Provenance is checked at lock time — "That is what `mise lock` verified, not what every install repeats: when an entry records both a checksum and provenance, a locked install may check only the checksum unless `locked_verify_provenance` is set." — mise-lock.md
- Not offline — "A locked install is not an offline install." — mise-lock.md
- CI pin — "Use the `version` input to pin mise" — continuous-integration.md

## aqua

Pages: https://aquaproj.github.io/docs/reference/security/checksum/ (HTML text), https://github.com/aquaproj/aqua (README)

- What it is — "Declarative CLI Version Manager written in Go." — README
- Checksum verification — "Checksum Verification is a feature verifying downloaded assets with checksum. Checksum Verification prevents the supply chain attack and allows you to install tools securely." — checksum page
- Trust on first use — "If the checksum isn't found in aqua-checksums.json , the expected checksum is added to aqua-checksums.json" — checksum page
- Off by default; can be enforced — "You can enforce checksum verification by environment variables AQUA_ENFORCE_CHECKSUM and AQUA_ENFORCE_REQUIRE_CHECKSUM ." / "Checksum verification is disabled by default, and you can disable checksum verification by setting." (sentence as published) / "If you manage a Monorepo and want to make checksum verification mandatory in CI, you can set these environment variables in CI." — checksum page (section marked "aqua >= v2.27.0")
- Signed checksum files — the expected checksum comes from "checksum files that each tools publish, if the signature verification of the checksum file is configured" — checksum page

## Go: toolchains and reproducible builds

Pages: https://go.dev/doc/toolchain (source https://github.com/golang/website/blob/master/_content/doc/toolchain.md), https://go.dev/blog/rebuild (2023-08-28, Russ Cox), https://pkg.go.dev/cmd/go

- `go` line — "That is, the `go` line sets the minimum required Go version necessary to use a module or workspace." — toolchain doc
- `toolchain` line — "In this case, the `toolchain` line in `go.mod` or `go.work` sets a preferred toolchain that takes precedence over the `go` line when the `go` command is deciding which toolchain to use." — toolchain doc
- Force the bundled toolchain — "When `GOTOOLCHAIN` is set to `local`, the `go` command always runs the bundled Go toolchain." — toolchain doc
- Verified downloads — "Toolchains are downloaded like any other module, meaning that toolchain downloads can be proxied by setting `GOPROXY` and have their checksums checked by the Go checksum database." / "Instead, toolchain downloads fail for lack of verification if `GOSUMDB=off`." — toolchain doc
- Reproducible toolchains — "As of Go 1.21, the Go toolchain is perfectly reproducible: its only relevant input is the source code for that build." — Go blog
- Reproducible user builds — "For Go programs that don’t need `cgo`, a reproducible build is as simple as compiling with `CGO_ENABLED=0 go build -trimpath`. Disabling `cgo` removes the host C toolchain as a relevant input, and `-trimpath` removes the current directory." — Go blog
- `-trimpath` — "remove all file system paths from the resulting executable." — `go help build` (alldocs.go)

## Go: `go test`, test cache and test2json

Pages: https://pkg.go.dev/cmd/go (source https://github.com/golang/go/blob/master/src/cmd/go/alldocs.go), https://pkg.go.dev/cmd/test2json (source https://github.com/golang/go/blob/master/src/cmd/test2json/main.go)

- When results are cached — "In package list mode only, go test caches successful package test results to avoid unnecessary repeated running of tests. When the result of a test can be recovered from the cache, go test will redisplay the previous output instead of running the test binary again. When this happens, go test prints '(cached)' in place of the elapsed time in the summary line." — `go help test`
- Cacheable flags — "The rule for a match in the cache is that the run involves the same test binary and the flags on the command line come entirely from a restricted set of 'cacheable' test flags, defined as -benchtime, -coverprofile, -cpu, -failfast, -fullpath, -list, -outputdir, -parallel, -run, -short, -skip, -timeout and -v." — `go help test`
- Bypass, and what is tracked — "The idiomatic way to disable test caching explicitly is to use -count=1. Tests that open files within the package's module or that consult environment variables only match future runs in which the files and environment variables are unchanged. A cached test result is treated as executing in no time at all, so a successful package test result will be cached and reused regardless of -timeout setting." — `go help test`
- Local directory mode is uncached — "In this mode, caching (discussed below) is disabled." (for `go test` with no package arguments) — `go help test`
- cgo blind spot — "However, the build cache does not detect changes to C libraries imported with cgo." — `go help cache`
- Clearing and debugging — "Running 'go clean -testcache' removes all cached test results (but not cached build results)." / "GODEBUG=gocachetest=1 causes the go command to print details of its decisions about whether to reuse a cached test result." / "The GOCACHEPROG environment variable can be used to provide an externally managed build cache." — `go help cache`
- JSON output — "Convert test output to JSON suitable for automated processing. See 'go doc test2json' for the encoding details. Also emits build output in JSON. See 'go help buildjson'." — `go help test` (`-json`)
- Random order — "Randomize the execution order of tests and benchmarks. It is off by default." / "In both cases, the seed will be reported for reproducibility." — `go help testflag` (`-shuffle`)
- test2json actions — "skip   - the test was skipped or the package contained no tests" (the list also has `start`, `run`, `pause`, `cont`, `pass`, `bench`, `fail`, `output`) / "Every JSON stream begins with a "start" event." — test2json
- Durations — "The Elapsed field is set for "pass" and "fail" events. It gives the time elapsed for the specific test or the overall package test that passed or failed." — test2json

## gotestsum

Pages: https://github.com/gotestyourself/gotestsum (README), source files named below

- What it is — "`gotestsum` runs tests using `go test -json`, prints formatted test output, and a summary of the test run." — README
- JUnit — "When the `--junitfile` flag or `GOTESTSUM_JUNITFILE` environment variable are set to a file path, `gotestsum` will write a test report, in JUnit XML format, to the file." — README
- Reruns — "When the `--rerun-fails` flag is set, `gotestsum` will re-run any failed tests. The tests will be re-run until each passes once, or the number of attempts exceeds the maximum attempts. Maximum attempts defaults to 2, and can be changed with `--rerun-fails=n`." — README
- Rerun guard — "To avoid re-running tests when there are real failures, the re-run will be skipped when there are too many test failures. By default this value is 10, and can be changed with `--rerun-fails-max-failures=n`." — README
- Source-read, JUnit keeps both attempts — `for _, tc := range pkg.Failed { ... jtc.Failure = &JUnitFailure{ Message: "Failed", ...` then `for _, tc := range pkg.Skipped { ... jtc.SkipMessage = ...` then `for _, tc := range pkg.Passed {` — https://github.com/gotestyourself/gotestsum/blob/main/internal/junitxml/report.go
- Source-read, exit status is the last rerun's — `rerunFailed` loops over attempts and ends with `return rec.lastErr` — https://github.com/gotestyourself/gotestsum/blob/main/cmd/rerunfails.go

## cargo-nextest

Pages: https://github.com/nextest-rs/nextest/tree/main/site/src/docs (published at https://nexte.st/docs/), https://github.com/nextest-rs/nextest/blob/main/nextest-metadata/src/exit_codes.rs

- Flaky defined — "cargo-nextest supports _retrying_ failed tests with the `--retries` option. If a test succeeds during a retry, the test is marked _flaky_." — features/retries.md
- Default treatment — "By default, flaky tests are treated as ultimately successful. If there are no other tests that failed, the exit code for the test run is 0." — features/retries.md
- Failing on flaky (0.9.131+) — "To fail a test run on flaky tests, pass in `--flaky-result fail` or set `NEXTEST_FLAKY_RESULT=fail` in the environment. In this mode, if retries are configured, tests will be retried if they fail, and will be treated as failing even if they pass during a rerun." — features/retries.md
- In repo config — "Failure on flaky tests can be set in repository configuration via `flaky-result = "fail"`, and also through per-test settings:" — features/retries.md
- JUnit marks — "Flaky tests are marked with `<flakyFailure>` or `<flakyError>` tags." / "Tests that were rerun and continued to fail are marked with `<rerunFailure>` or `<rerunError>` tags." — features/retries.md
- JUnit location — "If `--profile ci` is selected on the command line, a JUnit report will be written out to `target/nextest/ci/junit.xml` within the workspace root." — machine-readable/junit.md
- Skips left out by default (0.9.143+) — "`report-skipped`: Which skipped tests to emit as `<testcase>` elements with a `<skipped>` child." / "`"none"` (the default) does not emit any skipped tests." — machine-readable/junit.md
- Main machine format — "For test runs, the main mechanism available is JUnit XML." — machine-readable/index.md
- JSON is experimental — "Enable with: Set `NEXTEST_EXPERIMENTAL_LIBTEST_JSON=1` in the environment" / "The upstream libtest JSON format is currently unstable as of 2023-12." — machine-readable/libtest-json.md
- Empty runs fail — "If set to `fail` and no tests are found, nextest exits with the advisory code 4 (`NO_TESTS_RUN`)." / "The default is `fail`. In prior versions, the default was `pass` or `warn`." (marked version 0.9.85) — running.md (`--no-tests`)
- Ignored tests — "`--run-ignored=only`: Run only ignored tests." / "`--run-ignored=all`: Run both ignored and non-ignored tests." — running.md
- Exit codes (source excerpt) — `NO_TESTS_RUN: i32 = 4;` `TEST_RUN_FAILED: i32 = 100;` `BUILD_FAILED: i32 = 101;` `REQUIRED_VERSION_NOT_MET: i32 = 92;` and "Unknown/unexpected failures will always result in exit code 1." — exit_codes.rs
- Config file — "cargo-nextest supports repository-specific configuration at the location `.config/nextest.toml` from the Cargo workspace root." — configuration/index.md
- Version floor — "If the current version of nextest is lower than the required version, nextest will produce an error and exit with code 92" with `nextest-version = "0.9.55"` — configuration/minimum-versions.md
- Install pin and checksum — "The version to install: `latest` (the default), a version series like `0.9`, or an exact version like `0.9.150`." / "**Verification.** The download's SHA-256 checksum is verified before anything is installed." — installation/pre-built-binaries.md
- Sharding — "Slices are specified with `--partition slice:m/n`, where m and n are both integers, and 1 ≤ m ≤ n." / "The main benefit of hashed sharding is that it is completely deterministic" / "Tests not in the current bucket are marked skipped." — ci-features/partitioning.md
- Stress — "Nextest can run one or more tests many times in a loop. To do so, use the `--stress-count` or `--stress-duration` options." — features/stress-tests.md
- Vendor benchmark — table rows include "crucible ... 483 ... 5.14 ... 1.52 ... 3.38×", "penumbra ... 144 ... 125.38 ... 90.96 ... 1.37×", "tokio ... 1138 ... 24.27 ... 11.60 ... 2.09×". Setup: "Processor: AMD Ryzen 9 7950X x86_64, 16 cores/32 threads" / "Rust: version 1.66.0" / "The measurements do not include time taken to build the tests." — benchmarks/index.md

## sccache

Pages: https://github.com/mozilla/sccache (README), https://github.com/mozilla/sccache/blob/main/docs/Rust.md

- What it is — "sccache is a ccache-like compiler caching tool. It is used as a compiler wrapper and avoids compilation when possible, storing cached results either on local disk or in one of several cloud storage backends." — README
- Use binaries in CI — "Note that this will compile sccache from source which is fairly resource-intensive. For CI purposes you should use prebuilt binary packages." — README
- Rust limits — "Crates compiled with `rustc`'s incremental compilation (by default, in the debug profile, cargo's workspace members and path dependencies, see The Cargo Book) are not cached by default." / "Crates that invoke the system linker cannot be cached. Examples are `bin`, `dylib`, `cdylib`, and `proc-macro` crates." — docs/Rust.md

## Rust toolchain pin and Clippy

Pages: https://github.com/rust-lang/rustup/blob/main/doc/user-guide/src/overrides.md , https://github.com/rust-lang/rust-clippy/blob/master/CHANGELOG.md

- Toolchain file — "Some projects find themselves 'pinned' to a specific release of Rust and want this information reflected in their source repository." / "In these cases the toolchain can be named in the project's directory in a file called `rust-toolchain.toml` or `rust-toolchain`." — overrides.md
- Ignored tests need a reason — "Added [`ignore_without_reason`] to `pedantic` [#13931]" under "## Rust 1.88" — clippy CHANGELOG

## uv

Pages: https://github.com/astral-sh/uv/blob/main/docs/concepts/projects/sync.md , https://github.com/astral-sh/uv/blob/main/docs/concepts/python-versions.md

- Frozen-lock check — "To disable automatic locking, use the `--locked` option:" / "If the lockfile is not up-to-date, uv will raise an error instead of updating the lockfile." — sync.md
- Python pin — "A `.python-version` file can be created in the current directory with the `uv python pin` command." — python-versions.md

## SOURCE_DATE_EPOCH, diffoscope, reprotest

Pages: https://reproducible-builds.org/specs/source-date-epoch/ (HTML text), https://salsa.debian.org/reproducible-builds/diffoscope (README.rst, diffoscope/main.py), https://salsa.debian.org/reproducible-builds/reprotest (README.rst, main branch)

- Spec — "The value MUST be reproducible (deterministic) across different executions of the build, depending only on the source code. It SHOULD be set to the last modification time of the source, incorporating any packaging-specific modifications. Build processes MUST use this variable for embedded timestamps in place of the "current" date and time." — SOURCE_DATE_EPOCH spec (Revision 1.1, 27 November 2017)
- diffoscope exit status — "Exit status is 0 if inputs are the same, 1 if different, 2 if trouble." — diffoscope README
- diffoscope JSON — `"--json"`, `help="Write JSON text output to given file (use - for stdout)"` (also `--html`, `--text`, `--markdown`, `--restructured-text`) — diffoscope/main.py
- reprotest — "reprotest builds the same source code twice in different environments, and then checks the binaries produced by each build for differences. If any are found, then ``diffoscope(1)`` (or if unavailable then ``diff(1)``) is used to display them in detail for later analysis." — reprotest README

## Earthly

Page: https://github.com/earthly/earthly (README)

- Status — "Earthly is no longer actively maintained" (title) / "Earthly Technologies has ended active maintenance of the Earthly open-source project, and Earthly Cloud (including Satellites) was shut down on July 16th, 2025." / "A community-maintained fork is available at EarthBuild."

## Vitest

Pages: https://github.com/vitest-dev/vitest/tree/main/docs (published at https://vitest.dev)

- `.only` in CI — "By default, Vitest does not permit tests marked with the `only` flag in Continuous Integration (CI) environments." Default: `!process.env.CI`. "When disabled, Vitest will fail the test suite if tests marked with `only` are detected, including in local development environments." — config/allowonly.md
- Empty runs — "Default: `false`" / "Vitest will not fail, if no tests will be found." — config/passwithnotests.md
- Retry — "Retry the test specific number of times if it fails." / `vitest --retry.count 3 --retry.delay 500 --retry.condition 'ECONNREFUSED|timeout'` — config/retry.md
- Changed — "Run tests only against changed files. If no value is provided, it will run tests against uncommitted changes (including staged and unstaged)." — config/changed.md
- Related — "Run only tests that cover a list of source files. Works with static imports (e.g., `import('./index.js')` or `import index from './index.js`), but not the dynamic ones (e.g., `import(filepath)`)." — guide/cli.md (`vitest related`)
- Sharding — "Vitest splits your _test files_, not your test cases, into shards." / `vitest run --merge-reports` — guide/improving-performance.md
- Report files — "`json` writes `.vitest/json/output.json`" / "`junit` writes `.vitest/junit/output.xml`" — guide/reporters.md
- JSON shape — "Generates a report of the test results in a JSON format compatible with Jest's `--json` option." The sample includes `"numPendingTests": 1` and `"numTodoTests": 1` — guide/reporters.md
- Flaky only in the reporter API — `/** If test passed on a second retry. */ readonly flaky: boolean` / "Note that the test with `passed` state can still have errors attached - this can happen if `retry` was triggered at least once." — api/advanced/test-case.md
- Vendor claim — "Some ports have seen test running an order of magnitude faster." — guide/why.md

## Jest

Pages: https://github.com/jestjs/jest/blob/main/docs/CLI.md , .../docs/JestObjectAPI.md , .../docs/Configuration.md

- JSON — "Prints the test results in JSON. This mode will send all other test output and user messages to stderr." (`--json`) / "Write test results to a file when the `--json` option is also specified." (`--outputFile`) — CLI.md
- Selection — "Attempts to identify which tests to run based on which files have changed in the current repository. Only works if you're running tests in a git/hg repository at the moment and requires a static dependency graph (ie. no dynamic requires)." (`--onlyChanged`) / "Runs tests related to the changes since the provided branch or commit hash." (`--changedSince`) / "Find and run the tests that cover a space separated list of source files that were passed in as arguments." (`--findRelatedTests`) — CLI.md
- Empty runs — "Allows the test suite to pass when no files are found." (`--passWithNoTests`) — CLI.md
- Shards — "When `shard` is specified the configured `testSequencer` has to implement a `shard` method." — CLI.md
- CI snapshots — "Instead of the regular behavior of storing a new snapshot automatically, it will fail the test and require Jest to be run with `--updateSnapshot`." (`--ci`) — CLI.md
- Retries — "Runs failed tests n-times until they pass or until the max number of retries is exhausted." / "This function is only available with the default jest-circus runner." — JestObjectAPI.md (`jest.retryTimes`)
- Result status (documented shape excerpt) — `"status": "failed" | "pending" | "passed",` with totals `"numPendingTests": number,` and `"numTodoTests": number,` — Configuration.md (`testResultsProcessor`)
- Config file — "The file will be discovered automatically, if it is named `jest.config.js|ts|mjs|mts|cjs|cts|json`." — Configuration.md

## Playwright Test

Pages: https://github.com/microsoft/playwright/blob/main/docs/src/test-retries-js.md , https://github.com/microsoft/playwright/blob/main/docs/src/test-cli-js.md

- Categories — "Playwright Test will categorize tests as follows:" / ""passed" - tests that passed on the first run;" / ""flaky" - tests that failed on the first run, but passed when retried;" / ""failed" - tests that failed on the first run and failed all retries." — test-retries-js.md
- Flags (table rows) — "`--fail-on-flaky-tests` | Fail if any test is flagged as flaky (default: false)." / "`--forbid-only` | Fail if `test.only` is called (default: false). Useful on CI." / "`--pass-with-no-tests` | Makes test run succeed even if no tests were found." / "`--only-changed [ref]` | Only run test files that have been changed between 'HEAD' and 'ref'." — test-cli-js.md

## Mocha

Page: https://github.com/mochajs/mocha/blob/main/docs/src/content/docs/running/cli.mdx

- Focused tests — "`--forbid-only` causes Mocha to fail when an exclusive ("only'd") test or suite is encountered, and it will abort further test execution." / "Since v12, it defaults to `true` when the `CI` environment variable is set, and `false` otherwise."
- Pending tests — "--forbid-pending                   Fail if pending test(s) encountered"

## ESLint rules for skipped and focused tests

Pages: https://github.com/jest-community/eslint-plugin-jest/blob/main/docs/rules/no-disabled-tests.md , .../no-focused-tests.md ; https://github.com/vitest-dev/eslint-plugin-vitest/blob/main/docs/rules/no-disabled-tests.md , .../no-focused-tests.md

- jest/no-disabled-tests — "Disallow disabled tests." / "This rule _warns_ in the `recommended` config." (icons removed)
- jest/no-focused-tests — "Disallow focused tests." / "This rule is enabled in the `recommended` config." (icons removed)
- vitest/no-disabled-tests — "Disallow disabled tests." / "This rule _warns_ in the following configs: `all`, `recommended`." (icons removed)
- vitest/no-focused-tests — "This rule is enabled in the `recommended` config. This rule _warns_ in the `all` config." / "This rule is automatically fixable by the `--fix` CLI option." (icons removed)

## Nx

Pages: https://github.com/nrwl/nx/tree/master/astro-docs/src/content/docs (published at https://nx.dev/docs), https://github.com/nrwl/nx/blob/master/packages/nx/src/migrations/update-24-0-0/enable-legacy-affected.md

- Affected — "`nx affected` selects and runs only the tasks that need to run for the given changes." — features/CI Features/affected.mdoc
- Nx 24 change — "In Nx 24, `nx affected -t` selects only the tasks whose inputs a change reaches, instead of every task of each affected project." / "This migration sets `affected.legacy` to `true` in `nx.json`, so existing workspaces keep selecting whole projects after upgrading." — enable-legacy-affected.md
- Flaky detection (Nx Cloud) — "If Nx ever encounters a task that fails with a particular set of inputs and then succeeds with those same inputs, it marks that task as **flaky**." / "Flaky Task Detection is enabled by default if your workspace is connected to Nx Cloud and leverages Workers." / "Nx will **automatically send that task to a different agent** and run it again (up to 2 tries in total)." / "if a particular task has **no flakiness incidents for 2 weeks**, the `flaky` flag is removed for that task." — kb/flaky-tasks.mdoc
- Quarantine practice — "Treat the passing retry as evidence to investigate, not as proof that the problem disappeared." / "Record an owner and review date for each quarantine. A quarantine protects the pipeline, but it also reduces test coverage." / "Track the history outside one pipeline. A test that passed after one retry is still flaky, and a team cannot prioritize flakes from a set of disconnected build logs." — kb/flaky-tests-in-ci.mdoc
- Cache poisoning — "A cache hit replays files and terminal output without running the task, so the main risk is cache poisoning: a tampered entry that developers and CI then use as real task output." / "Use a read-write token only on protected branches, such as `main`. On other branches, a read-only token reads the shared cache and writes to a cache isolated to that run, so a pull request can't change what `main` restores." / "Nx Cloud protects against CREEP (CVE-2025-36852), where an untrusted pull request writes a poisoned artifact that a trusted build later restores." — features/CI Features/remote-cache.mdoc
- Vendor claim — "Fewer unnecessary cache misses mean fewer tasks to run, which can substantially reduce CI compute (**up to 3× in some cases**)." — features/CI Features/remote-cache.mdoc
- Self-hosted cache — "You can build your own caching server using the OpenAPI specification below and tailor it to your needs." — kb/self-hosted-caching.mdoc

## Turborepo

Pages: https://github.com/vercel/turborepo/blob/main/apps/docs/content/docs/reference/run.mdx , .../crafting-your-repository/caching.mdx , .../core-concepts/remote-caching.mdx

- Affected — "By default, the flag is equivalent to `--filter=...[main...HEAD]`. This considers changes between `main` and `HEAD` from Git's perspective." / "The comparison requires everything between base and head to exist in the checkout. If the checkout is too shallow, then all packages will be considered changed." — run.mdx
- JSON — "Specify `--dry=json` to get the output in JSON format." / "Generates a JSON file in `.turbo/runs` containing metadata about the run" (`--summarize`) — run.mdx
- Signed cache artifacts — "Turborepo can sign artifacts with a secret key before uploading them to the Remote Cache. Turborepo uses `HMAC-SHA256` signatures on artifacts using a secret key you provide." / "To enable this feature, set the `remoteCache` options on your `turbo.json` config to include `signature: true`. Then specify your secret key by declaring the `TURBO_REMOTE_CACHE_SIGNATURE_KEY` environment variable." — remote-caching.mdx
- Two hashes — "Under the hood, Turborepo creates two hashes: a global hash and a task hash. If either of the hashes change, the task will miss cache." — caching.mdx

## pytest

Pages: https://github.com/pytest-dev/pytest/tree/main/doc/en (published at https://docs.pytest.org), https://github.com/pytest-dev/pytest/blob/main/src/_pytest/junitxml.py

- Rerun failures first — "`--lf, --last-failed` - to only re-run the failures." / "`--ff, --failed-first` - to run the failures first and then the rest of the tests." — how-to/cache.rst
- Cache plugin can be turned off — "This plugin is enabled by default, but can be disabled if needed: see cmdunregister (the internal name for this plugin is ``cacheprovider``)." — how-to/cache.rst
- Disabling plugins — "To avoid loading of plugins, use the ``no:`` prefix, e.g. ``no:doctest``." — reference/reference.rst (`-p NAME`)
- Exit codes — "Exit code 0: All tests were collected and passed successfully" / "Exit code 1: Tests were collected and run but some of the tests failed" / "Exit code 5: No tests were collected" / "Exit code 6: Maximum number of warnings exceeded" — reference/exit-codes.rst
- JUnit — "To create result files which can be read by Jenkins or other Continuous integration servers, use this invocation:" `pytest --junit-xml=path` — how-to/output.rst. The option is listed as `--junit-xml=PATH, --junitxml=PATH` — reference/reference.rst
- How skips and xfails land in JUnit (source excerpt) — `skipped = ET.Element("skipped", type="pytest.xfail", message=xfailreason)` and `"skipped", type="pytest.skip", message=bin_xml_escape(skipreason)` — junitxml.py
- Skip reasons — "with the specified reason appearing in the summary when using ``-rs``." — how-to/skipping.rst
- Strict mode (9.0+) — "If set to ``true``, enable "strict mode", which enables the following options:" (`strict_config`, `strict_markers`, `strict_parametrization_ids`, `strict_xfail`) / "Therefore, you should only enable strict mode if you use a pinned/locked version of pytest, or if you want to proactively adopt new strictness options as they are added." — reference/reference.rst
- Strict xfail — "If set to ``true``, tests marked with ``@pytest.mark.xfail`` that actually succeed will by default fail the test suite." — reference/reference.rst
- xfail as quarantine — "pytest.mark.xfail with ``strict=False`` can be used to mark a test so that its failure does not cause the whole build to break. This could be considered like a manual quarantine, and is rather dangerous to use permanently." — explanation/flaky.rst
- Reruns — "Rerunning any failed tests can mitigate the negative effects of flaky tests by giving them additional chances to pass, so that the overall build does not fail." — explanation/flaky.rst
- Config files — "``pytest.toml`` or ``pyproject.toml``" are recommended to hold configuration; the lookup order is "the first pytest.toml|pytest.ini|tox.ini|setup.cfg|pyproject.toml file found" — reference/reference.rst

## pytest plugins

Pages: READMEs at https://github.com/pytest-dev/pytest-xdist , https://github.com/tarpas/pytest-testmon , https://github.com/pytest-dev/pytest-rerunfailures , https://github.com/pytest-dev/pytest-randomly , https://github.com/jerry-git/pytest-split , https://github.com/numirias/pytest-json-report ; https://testmon.org/ci/

- pytest-xdist — "With this call, pytest will spawn a number of workers processes equal to the number of available CPUs, and distribute the tests randomly across them." (after `pytest -n auto`)
- pytest-testmon — "This is a pytest plug-in which automatically selects and re-executes only tests affected by recent changes." / "# build the dependency database and save it to .testmondata"
- pytest-testmon, vendor claim — "Millions of CI jobs use testmon to make testing more efficient."
- testmon in CI (via fetch tool) — "restore and save a file with your CI cache" / "free, no account" / "an API key and `--tmnet`" / "Move to testmon.net when the limits above cost you more full runs than you save." — https://testmon.org/ci/
- pytest-rerunfailures — "pytest-rerunfailures is a plugin for pytest that re-runs tests to eliminate intermittent failures." / `$ pytest --reruns 5` / "To mark individual tests as flaky, and have them automatically re-run when they fail, add the ``flaky`` mark with the maximum number of times you'd like the test to run:" `@pytest.mark.flaky(reruns=5)`
- pytest-rerunfailures output — "======================= 1 failed, 2 rerun in 0.02 seconds ====================" / "Note that output will show all re-runs. Tests that fail on all the re-runs will be marked as failed."
- pytest-rerunfailures compatibility — "This plugin is *not* compatible with the plugin flaky, you can only have ``pytest-rerunfailures`` or ``flaky`` but not both."
- pytest-randomly — "Pytest plugin to randomly order tests and control ``random.seed``." / "The base random seed is printed at the start of the test run, and can be passed in to repeat a failure caused by test ordering or random data."
- pytest-split — "This produces .test_durations file which should be stored in the repo in order to have it available during future test runs." / `pytest --splits 3 --group 1`
- pytest-json-report — "`--json-report` | Create JSON report" / "`--json-report-file=PATH` | Target path to save JSON report (use "none" to not save the report)". Latest release v1.5.0 on 2022-03-15.

## Swift: SwiftPM and Swift Testing

Pages: https://github.com/swiftlang/swift-package-manager/blob/main/Sources/Commands/SwiftTestCommand.swift , https://github.com/swiftlang/swift-testing/blob/main/Documentation/ABI/JSON.md

- xUnit output — "The path where the test command generates the xUnit XML." (`--xunit-output`) — SwiftTestCommand.swift
- Parallel and skip — "Determines whether tests run in parallel." (`--parallel`) / "Skip test cases that match a regular expression. For example: '--skip PerformanceTests'." (`--skip`) — SwiftTestCommand.swift
- Repetition, main branch — "The maximum number of times each test will repeat. Only supported for Swift Testing test suites." / "The condition upon which to stop repeating a test. Must be either `pass` or `fail`. Only supported for Swift Testing test suites." — SwiftTestCommand.swift
- JSON event stream, hidden flag — `/// Path where swift-testing's JSON output should be written.` with `.customLong("event-stream-output-path"), help: .hidden` — SwiftTestCommand.swift
- Event kinds — `"issueRecorded" | "testCaseEnded" | "testEnded" | "testSkipped" |` `"runEnded" | "valueAttached" | "testCancelled" | "testCaseCancelled"` / `["isKnown": <bool> | <comment>] ; whether the issue is known` — JSON.md
- Format — "A stream consists of a sequence of values encoded as JSON Lines." — JSON.md

## Xcode: xcodebuild, xcresulttool, xcbeautify

Pages: https://developer.apple.com/videos/play/wwdc2021/10296/ (transcript, via fetch tool), https://keith.github.io/xcode-man-pages/xcodebuild.1.html and https://keith.github.io/xcode-man-pages/xcresulttool.1.html (third-party mirrors of Apple's man pages; Xcode version not stated; HTML text), https://github.com/cpisciotta/xcbeautify

- Since Xcode 13 (via fetch tool) — "Test repetition, added in Xcode 13, allows you to repeat a test up to a specified number of iterations with a stopping condition." — WWDC21 10296
- Flags (via fetch tool) — "Pass -test-iterations with a number to run a test a fixed number of times or combine it with -retry-tests-on-failure or -run-tests-until-failure to use it with one of the other stopping conditions." / "Retry on failure will retry your test until it succeeds up to a specified maximum." — WWDC21 10296
- Retry limit — "-retry-tests-on-failure If specified, tests will retry on failure. May be used in conjunction with -test-iterations number , in which case number will be the maximum number of iterations. Otherwise, a maximum of 3 is assumed." — xcodebuild(1) mirror
- Relaunch — "-test-repetition-relaunch-enabled [ YES | NO ] Whether or not each repetition of test should use a new process for its execution." — xcodebuild(1) mirror
- Results — "get test-results summary Print the test results summary. get test-results tests Print the tests structure." with synopsis `xcresulttool get test-results summary [ --schema ] [ --schema-version 0.0.0 ] --path Example.xcresult [ --compact ]` — xcresulttool(1) mirror
- xcbeautify — "Supports generating JUnit reports." — README

## Gradle

Pages: https://github.com/gradle/gradle/tree/master/platforms/documentation/docs/src/docs/userguide (published at https://docs.gradle.org), https://github.com/gradle/test-retry-gradle-plugin (README)

- JUnit XML location — "By default, the files are written to `layout.buildDirectory.dir("test-results/$testTaskName")` with a file per test class." — reference/platforms/jvm/java_testing.adoc
- Merged reruns — "When `mergeReruns` is enabled, if a test fails but is then retried and succeeds, its failures will be recorded as `<flakyFailure>` instead of `<failure>`, within one `<testcase>`." / "If your CI server understands this format, it will indicate that the test was flaky. If it does not, it will indicate that the test succeeded as it will ignore the `<flakyFailure>` information." / "When `mergeReruns` is disabled (the default), each execution of a test will be listed as a separate test case." — java_testing.adoc
- Forcing a run — "You can always use the `--rerun` built-in task option to force a task to rerun." — java_testing.adoc
- Empty runs fail in Gradle 9 — "When test sources are present and no filters are applied, the `test` task will now fail with an error if it runs but doesn’t discover any tests." with `failOnNoDiscoveredTests = false` to turn it off — releases/upgrading/upgrading_major_version_9.adoc
- Build cache trust model — "We expect that developers will not be allowed to populate the remote build cache, and all continuous integration builds populate the build cache after running the `clean` task." — optimizing-builds/build-cache/build_cache.adoc
- Turning on the build cache — "Put `org.gradle.caching=true` in your `gradle.properties`" — build_cache.adoc
- Configuration cache — "This feature is _not enabled by default_." — configuration_cache_status.adoc; "By default, Gradle does not use the Configuration Cache." — configuration_cache_enabling.adoc
- Wrapper checksum — "The Gradle Wrapper allows for verification of the downloaded Gradle distribution via SHA-256 hash sum comparison." / "Gradle will report a build failure if the configured checksum does not match the checksum found on the server hosting the distribution." / "Checksum verification is only performed if the configured Wrapper distribution hasn't been downloaded yet." — reference/runtime-configuration/gradle_wrapper.adoc
- Wrapper JAR validation — "As of v4, Wrapper validation is built in, no separate action is needed." (about the setup-gradle action) — gradle_wrapper.adoc
- test-retry default — "By default, all failed tests passing on retry prevents the test task from failing. This mode prevents _flaky_ tests from causing build failure. This setting can be changed so that flaky tests cause build failure, which can be used to identify flaky tests." — test-retry README
- test-retry warning — "Retrying tests alone is not a viable flaky test mitigation strategy. This plugin should only be used alongside processes for tracking and fixing discovered flaky tests." — test-retry README
- test-retry reporting — "Each execution of a test is discretely reported in Gradle-generated XML and HTML reports." / "Gradle build scans (`--scan` option) report discrete test executions as "Execution [N of total]" and will mark a test with both a _failed_ and then a _passed_ outcome as _flaky_." — test-retry README
- `failOnPassedAfterRetry` — "This setting defaults to {@code false}, which results in the task not failing if all tests pass on retry." — test-retry README (API excerpt)

## JUnit (JVM)

Page: https://github.com/junit-team/junit-framework/blob/main/documentation/modules/ROOT/pages/extensions/conditional-test-execution.adoc

- Run disabled tests anyway — "For example, you may wish to run tests even if they are annotated with `@Disabled` in order to see if they are still _broken_." / "`-Djunit.jupiter.conditions.deactivate=org.junit.*DisabledCondition`"

## Test selection: Develocity and Meta

Pages: https://docs.develocity.ai/predictive-test-selection/ (via fetch tool; redirected from docs.gradle.com), https://arxiv.org/abs/1810.05286 (via fetch tool)

- How Develocity picks tests (via fetch tool) — "The machine learning model was trained with millions of test executions and dozens of projects from Gradle’s data partners." / "Tests which have already passed against the same sources and dependencies are less likely to be selected."
- Vendor claim (via fetch tool) — "The system is calibrated to catch over 99% of non-flaky test task/goal failures for many different types of projects…" (truncated by the tool)
- Trade-off (via fetch tool) — "Predictive Test Selection trades testing comprehensiveness for faster feedback" / "However, it’s advisable to run the remaining tests in a subsequent stage of the CI pipeline…" (truncated by the tool)
- Scope (via fetch tool) — "It’s available for Gradle and Apache Maven™ builds" / "Develocity Predictive Test Selection is an extension and may not be enabled for your installation."
- Meta, "Predictive Test Selection" (Machalica, Samylkin, Porth, Chandra; v2 revised 2019-05-29), abstract (via fetch tool) — "Deployed in production, the strategy reduces the total infrastructure cost of testing code changes by a factor of two," "while guaranteeing that over 95% of individual test failures and over 99.9% of faulty changes" "are still reported back to developers."

## GitHub: required checks, rulesets, merge queue, CODEOWNERS

Pages: https://github.com/github/docs (content files named below; published at https://docs.github.com)

- Skipped counts as passing — "Required status checks must have a `successful`, `skipped`, or `neutral` status before collaborators can make changes to a protected branch." — content/repositories/.../managing-protected-branches/about-protected-branches.md
- Strict is the default — "**Strict** | The **Require branches to be up to date before merging** checkbox is checked. | The branch **must** be up to date with the base branch before merging. | This is the default behavior for required status checks." — about-protected-branches.md
- Admins exempt by default — "By default, the restrictions of a branch protection rule don't apply to people with admin permissions to the repository or custom roles with the "bypass branch protections" permission. You can optionally apply the restrictions to administrators and roles with the "bypass branch protections" permission, too." — about-protected-branches.md
- Status spoofing — "Any person or integration with write permissions to a repository can set the state of any status check in the repository, but in some cases you may only want to accept a status check from a specific GitHub App. When you add a required status check rule, you can select an app as the expected source of status updates." / "If the status is set by any other person or integration, merging won't be allowed." — content/repositories/.../managing-rulesets/available-rules-for-rulesets.md
- Central required workflows — "Ruleset workflows can be configured at the organization or enterprise level to require workflows to pass before merging pull requests." / "When you add this rule to a ruleset, in your organization settings, you specify the source repository and the workflow you want to enforce." — available-rules-for-rulesets.md and data/reusables/repositories/rulest-workflows-intro-paragraph.md
- Code owner review — "Optionally, you can choose to require reviews from code owners. If you do, any pull request that modifies content with a code owner must be approved by that code owner before the pull request can be merged into the protected branch." — available-rules-for-rulesets.md
- Merge queue trigger — "You **must** use the `merge_group` event to trigger your GitHub Actions workflow when a pull request is added to a merge queue." — content/repositories/.../configuring-pull-request-merges/managing-a-merge-queue.md
- Merge queue and flakes — "Pull requests that have failed required checks can be added to a group as long as the last pull request in the group has passed required checks." / "Leaving this checkbox unselected can be useful if you have intermittent test failures, but don't want false negatives to hold up the queue." — managing-a-merge-queue.md
- CODEOWNERS location — "To use a CODEOWNERS file, create a new file called `CODEOWNERS` in the `.github/`, root, or `docs/` directory of the repository, in the branch where you'd like to add the code owners." — content/repositories/.../customizing-your-repository/about-code-owners.md
- Silent errors — "If any line in your CODEOWNERS file contains invalid syntax, that line will be skipped." — about-code-owners.md

## GitHub Actions: lockfiles, SHA pinning, caching, Dependabot

Pages: https://github.com/github/docs (content files named below); changelog https://github.blog/changelog/2026-10-28-github-actions-workflow-lockfiles-are-generally-available (redirects to blog.github.com; via fetch tool)

- Lockfile, what and where — "A workflow dependency lockfile pins a commit SHA to every action your workflows depend on, including transitive dependencies. It doesn't pin calls to reusable workflows (`jobs.<job_id>.uses`)." / "The lockfile is defined in a repository at `.github/workflows/actions.lock`. It's generated by `gh actions-lock`, a GitHub CLI extension, and should never be edited by hand." — content/actions/concepts/security/workflow-dependency-lockfiles.md
- Lockfile records repo identity — "**`owner_id` and `repo_id`**: The numeric identity of the source repository. GitHub Actions uses these to confirm at run time that the repository behind the name is still the one you locked." — same page
- Lockfile vs SHA pinning — "For repositories that adopt a lockfile, SHA pinning within workflow files is **no longer necessary**." — same page
- Strongest measure — "The best measure is to **lock your workflow dependencies** with a lockfile. This records the exact commit for every action your workflows depend on, including transitive dependencies, and verifies the identity of each source repository at run time. This is the strongest protection available, and supersedes SHA pinning for repositories that adopt it." — content/actions/reference/security/secure-use.md
- Require lockfile policy — "The **Require lockfile** protection blocks runs of targeted workflows that aren't onboarded to the repository's lockfile." / "A lockfile satisfies the SHA-pinning requirement for workflows that are onboarded to a lockfile." — content/actions/how-tos/administer/control-workflow-execution.md
- Docs history — commits to the lockfile concept page include "Actions dependency lockfiles [preview] (#63674)" on 2026-10-12 — GitHub API, commits for that path
- GA (via fetch tool) — "GitHub Actions workflow lockfiles are generally available" (dated October 28, 2026) / "GitHub Enterprise Cloud, GitHub Enterprise Cloud with data residency, Team, and Free plans" / Dependabot: "it also regenerates the matching lockfile entry in the same pull request" / "Enterprise, organization, and repository administrators can use the Require lockfile policy to enforce adoption." — changelog
- SHA pinning — "Pin references to actions to a commit SHA in your workflow files. This helps mitigate the risk of a bad actor adding a backdoor to the action's repository, as they would need to generate a SHA-1 collision for a valid Git object payload." / "When selecting a SHA, you should verify it is from the action's repository and not a repository fork." — secure-use.md and data/reusables/actions/actions-pin-commit-sha.md
- Dependabot alert gap — "Dependabot only creates alerts for vulnerable actions that use semantic versioning and will not create alerts for actions pinned to SHA values." — secure-use.md
- Dependabot update scope — "Dependabot will ignore actions or reusable workflows referenced locally (for example, `./.github/actions/foo.yml`)." / "Dependabot updates the version documentation of GitHub Actions when the comment is on the same line, such as `actions/checkout@<commit> #<tag or link>` or `actions/checkout@<tag> #<tag or link>`." — data/reusables/actions/dependabot-version-updates-actions-caveats.md
- Cache scope — "Workflow runs can restore caches created in either the current branch or the default branch (usually `main`)." / "Workflow runs cannot restore caches created for child branches or sibling branches." — content/actions/reference/workflows-and-actions/dependency-caching.md
- Cache poisoning and trusted triggers — "When these events run in the context of the default branch, they could be used to write a malicious cache that a later, more privileged workflow restores and trusts. This class of attack is known as _cache poisoning_." / "To reduce this risk, only these workflow triggers can create or overwrite caches in the default branch’s scope:" (`push`, `workflow_dispatch`, `repository_dispatch`, `delete`, `registry_package`, `page_build`, `schedule`) — dependency-caching.md
- Cache secrets — "Anyone with read access can create a pull request on a repository and access the contents of a cache." — content/actions/reference/workflows-and-actions/dependency-caching.md

## zizmor

Pages: https://github.com/zizmorcore/zizmor/blob/main/docs/usage.md , .../docs/audits.md , .../docs/configuration.md , .../docs/installation.md

- SARIF — "`zizmor` supports SARIF via `--format=sarif`." — usage.md
- GitHub annotations — "`zizmor` supports GitHub annotations via `--format=github`." — usage.md
- Exit codes (table rows) — "0 | Successful audit; no findings to report (or SARIF mode enabled)." / "3 | No inputs were collected." / "13 | One or more findings found; highest finding is "medium" level." / "14 | One or more findings found; highest finding is "high" level." — usage.md
- Lockfile-aware — "This audit has no effect on workflows that are covered by a workflow lockfile." (`unpinned-uses`) — audits.md
- Cache poisoning audit — "Detects two common cache-poisoning primitives in GitHub Actions:" / "Potentially compromised **reads** from caches, within release workflows." — audits.md
- Unpinned tools — "Even though the referenced action may itself by pinned, the action's configuration may still cause it to fetch the "latest" version of the tools used by it." — audits.md (`unpinned-tools`)
- Config file — "typically named `zizmor.yml` or `zizmor.yaml`." — configuration.md
- Install pin — "Passing `--locked` to `cargo install` is **strongly recommended**, as an unlocked build may pull in different dependency versions than have been tested upstream." — installation.md

## pinact

Pages: https://github.com/suzuki-shunsuke/pinact (README), https://github.com/suzuki-shunsuke/pinact/blob/main/docs/config.md

- What it is — "pinact is a CLI to pin GitHub Actions and Reusable Workflows."
- With lockfiles — "If `.github/workflows/actions.lock` exists, pinact leaves actions locked by the lockfile to the lockfile, and pins the rest, including reusable workflows, as usual." / "pinact also reports actions that the lockfile is missing."
- Check mode — `pinact run --check` / "The run exits with a non-zero code when something needs pinning."
- Config — "pinact supports a configuration file `.pinact.yaml`, `.github/pinact.yaml`, `.pinact.yml` or `.github/pinact.yml`." — config.md

## actionlint

Pages: https://github.com/rhysd/actionlint (README), https://github.com/rhysd/actionlint/blob/main/docs/usage.md

- What it is — "actionlint is a static checker for GitHub Actions workflow files." / "**Security checks**; script injection by untrusted inputs, hard-coded credentials" — README
- Output — "`-format` option can flexibly format error messages with Go template syntax." with `actionlint -format '{{json .}}'` and a SARIF template example — usage.md

## Renovate

Page: https://github.com/renovatebot/renovate/blob/main/lib/config/presets/internal/helpers.preset.ts

- Preset (source excerpt) — `pinGitHubActionDigests: { description: 'Pin \`github-action\` digests.', packageRules: [ { matchDepTypes: ['action', 'workflow'], pinDigests: true, }, ], },`

## OpenSSF Scorecard

Pages: https://github.com/ossf/scorecard/blob/main/docs/checks.md , https://github.com/ossf/scorecard (README)

- Branch-Protection — "This check determines whether a project's default and release branches are protected with GitHub's branch protection or repository rules settings." / "Note: The following settings queried by the Branch-Protection check require an admin token: `DismissStaleReviews`, `EnforceAdmins`, `RequireLastPushApproval`, `RequiresStatusChecks` and `UpToDateBeforeMerge`." — checks.md
- CI-Tests — "This check tries to determine if the project runs tests before pull requests are merged." — checks.md
- Output — "The currently supported formats are `default` (text) and `json`." — README

## act

Pages: https://github.com/nektos/act (README), https://nektosact.com/usage/runners.html (via fetch tool)

- Purpose — "Run your GitHub Actions locally!" / "**Fast Feedback** - Rather than having to commit/push every time you want to test out the changes you are making to your `.github/workflows/` files (or for any changes to embedded GitHub actions), you can use `act` to run the actions locally." — README
- Limits (via fetch tool) — "These default images do not contain all the tools that GitHub Actions offers by default in their runners." / "Many things can work improperly or not at all while running those image." — runners page

## GitLab

Page: https://docs.gitlab.com/ci/pipelines/merge_trains/ (via fetch tool)

- "Use merge trains to put merge requests in a queue." / "Tier: Premium, Ultimate" / "If a merge train pipeline fails, the merge request is not merged."

## Flaky tests at Google

Pages: https://testing.googleblog.com/2016/05/flaky-tests-at-google-and-how-we.html (2016-05-27, John Micco; HTML text), https://testing.googleblog.com/2017/04/where-do-our-flaky-tests-come-from.html (2017-04-17, Jeff Listfield; HTML text)

- Rate — "Unfortunately, across our entire corpus of tests, we see a continual rate of about 1.5% of all test runs reporting a "flaky" result." — 2016
- Definition — "We define a "flaky" test result as a test that exhibits both a passing and a failing result with the same code." — 2016
- Share of tests — "Almost 16% of our tests have some level of flakiness associated with them!" — 2016
- Effect on CI signal — "What we find in practice is that about 84% of the transitions we observe from pass to fail involve a flaky test!" — 2016
- Mitigations and their cost — "We have several mitigation strategies for flaky tests during presubmit testing, including the ability to re-run only failing tests, and an option to re-run tests automatically when they fail. We even have a way to denote a test as flaky - causing it to report a failure only if it fails 3 times in a row. This reduces false positives, but encourages developers to ignore flakiness in their own tests" — 2016
- Quarantine — "A tool that monitors the flakiness of tests and if the flakiness is too high, it automatically quarantines the test. Quarantining removes the test from the critical path and files a bug for developers to reduce the flakiness. This prevents it from becoming a problem for developers, but could easily mask a real race condition or some other bug" — 2016
- Size predicts flakiness — "Overwhelmingly, the larger the test (as measured by binary size, RAM use, or number of libraries built), the more likely it is to be flaky." — 2017
