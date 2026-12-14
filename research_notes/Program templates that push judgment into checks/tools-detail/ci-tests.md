# Tools for template 2: CI gate plus a fast test loop ("ci-tests")

Researched 2026-12-08. Versions, dates and licences come from the GitHub API (`repos/OWNER/REPO` and `releases/latest`), PyPI, npm and crates.io, all read the same day. Every other fact comes from the project's own docs or source. The quotes behind them are in `notes-folder/Program templates that push judgment into checks/evidence-tools-ci-tests.md`.

Conventions:

- **Vendor** marks a claim that a maker published about its own product.
- **Source-read** marks a fact I took from source code because the docs don't say it.
- **Inference** marks my own conclusion from the cited facts.
- **Not checked** means I did not verify it.
- A date is a release date unless the cell says "tag commit".

---

## 1. Tools

### 1.1 Hermetic builds and pinned toolchains (cross-language)

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| Bazel | Hermetic, cached builds and tests for many languages | Apache-2.0 [1] | 9.3.3, 2026-11-19 [1] | Run through Bazelisk with `.bazelversion`; commit `MODULE.bazel.lock` [2][9] | `MODULE.bazel`, `MODULE.bazel.lock`, `.bazelrc`, `BUILD` files [2][3] | `--build_event_json_file` writes the Build Event Protocol as JSON [5]. BEP `TestStatus` values include `PASSED`, `FLAKY`, `FAILED` and `TIMEOUT` [6]. Per-test XML on the JUnit schema via `XML_OUTPUT_FILE` [8]. | None in the docs read | Test results are cached by default (`--cache_test_results=auto`) [3]. `flaky = True` runs a test up to 3 times; the docs call it "generally discouraged" [4]. With `--flaky_test_attempts` (max 10), a test that passes on retry shows `FLAKY` but counts as passed for the exit code [3]. `--runs_per_test` plus `--runs_per_test_detects_flakes` finds flakes [3]. `--lockfile_mode=error` fails on a stale lockfile and makes no network calls [2]. Docs advise that only CI writes the remote cache; `--remote_upload_local_results=false` makes a client read-only [7]. |
| Bazelisk | Launcher that runs the Bazel version the repo names | Apache-2.0 [9] | v1.31.0, 2026-11-26 [9] | `brew install bazelisk`, npm `@bazel/bazelisk`, or mise [9] | `.bazelversion`, `.bazeliskrc` [9] | n/a | n/a | Checks the download's SHA-256 only when `BAZELISK_VERIFY_SHA256` is set [9]. |
| Buck2 | Meta's build system, remote-execution first | MIT OR Apache-2.0 (README badge) [10] | Bi-monthly tags, newest 2026-12-01 (marked prerelease). README badge: "unstable, Developer Edition" [10] | Commit the DotSlash file published per release; the install script takes `BUCK2_VERSION` [10] | `BUCK` files (the rest not checked) | `buck2 test --build-report <path>` writes JSON that includes `test_exit_code` [10] | None found | The open-source build ships a "simplistic" test runner: exit 0 passes, anything else fails. No retries documented [10]. |
| Pants | Build system (Python, Go, JVM and more) with fine-grained caching | Apache-2.0 [11] | 2.32.2, 2026-11-01 [11] | `pants_version` in `pants.toml`; the `scie-pants` launcher ships GitHub attestations and `.sha256` files [11] | `pants.toml`, `BUILD` files [11] | pytest JUnit XML via `[test].report`, written to `dist/test/reports` [11] | None found | Caches test results; after a change only dependent tests rerun; `--force` reruns [11]. Selection: `--changed-since=origin/main --changed-dependents=transitive` [11]. Retries: `[test] attempts_default = 3`; how flaky passes are reported is not documented [11]. Test runs drop the parent process's environment ("hermetic") [11]. |
| Nix flakes | Pinned inputs; reproducible dev shells and builds | LGPL-2.1 (GitHub detection) [12] | 2.36.0 (tag commit 2026-11-18) [12] | `flake.lock` (JSON) records each input with a `narHash` [12] | `flake.nix`, `flake.lock` [12] | Not checked | None | `flakes` is still an experimental feature in upstream Nix [12]. CI flags that refuse lockfile updates: not checked. |
| Dev containers (spec and CLI) | Container dev and CI environment from one file | Spec: CC-BY-4.0 (docs) and MIT (code). CLI: MIT [13] | CLI 0.92.0, 2026-12-04 (npm) [13] | `npm install -g @devcontainers/cli` or install script. Features are locked with `sha256` integrity [13] | `devcontainer.json`. Lockfile name differs: `devcontainer-lock.json` (spec) vs `.devcontainer-lock.json` (CLI README) [13] | Not checked | None | The CLI writes the lockfile by default on `build` and `up`; `--frozen-lockfile` enforces it [13]. Pinning the base image by digest is plain OCI and not covered in the pages read. |
| mise | Polyglot tool versions (and tasks) | MIT [14] | v2026.12.5, 2026-12-07 [14] | `mise lock`, then `mise install --locked`; `jdx/mise-action` takes a `version` input [14] | `mise.toml`, `mise.lock` [14] | n/a | None | The lock records versions, URLs and checksums. A locked install fails on a missing checksum unless `locked_require_checksum=false` [14]. Provenance (`minisign`, `cosign`, `slsa`, `github-attestations`) is checked at lock time; installs re-check it only with `locked_verify_provenance` [14]. |
| aqua | Declarative CLI version manager | MIT (LICENSE file; the API reports none) [15] | v2.66.1, 2026-11-04 [15] | Versions in `aqua.yaml`; Renovate updates them [15] | `aqua.yaml`, `aqua-checksums.json` [15] | n/a | None | Its docs say "Checksum verification is disabled by default". Force it with `AQUA_ENFORCE_CHECKSUM` and `AQUA_ENFORCE_REQUIRE_CHECKSUM` (v2.27.0+) [15]. Can verify signed checksum files when configured [15]. |
| Go `toolchain` line | Pins the Go toolchain per module | BSD-3-Clause [16] | go1.27.5 is the newest on go.dev/dl (2026-12-08) [16] | `go` line = minimum; `toolchain` line = preferred; `GOTOOLCHAIN=local` forces the bundled toolchain [16] | `go.mod`, `go.work` [16] | n/a | n/a | Downloaded toolchains are checked against the Go checksum database; the download fails if `GOSUMDB=off` [16]. Go toolchains are "perfectly reproducible" since 1.21; for your own builds the Go team suggests `CGO_ENABLED=0 go build -trimpath` [17][18]. |
| `rust-toolchain.toml` (rustup) | Pins the Rust toolchain per repo | rustup: Apache-2.0 (GitHub detection) [19] | rustup 1.29.3 (tag commit 2026-11-02) [19] | `[toolchain]` with `channel`, `components`, `targets`, `profile` [19] | `rust-toolchain.toml` [19] | n/a | n/a | — |
| uv | Python project manager; pins Python and dependencies | MIT OR Apache-2.0 [20] | 0.13.13, 2026-12-04 [20] | `uv python pin` writes `.python-version`; `uv run --locked` errors if `uv.lock` is stale [20] | `pyproject.toml`, `uv.lock`, `.python-version` [20] | n/a | Not checked | — |
| `SOURCE_DATE_EPOCH` | Standard variable for build timestamps | Spec (no licence checked) | Rev. 1.1, 2017-11-27 [21] | Export it in the build environment | Build scripts | n/a | n/a | The value "MUST be reproducible (deterministic) across different executions of the build, depending only on the source code" [21]. |
| diffoscope | Explains why two build outputs differ | GPL-3.0-or-later [22] | 341, 2026-12-04 (PyPI) [22] | PyPI or a distro package | n/a | `--json`, `--html`, `--text`, `--markdown`, `--restructured-text`. Exit 0 = same, 1 = different, 2 = trouble [22] | n/a | — |
| reprotest | Builds the same source twice in varied environments and compares | GPL-3.0-or-later [23] | 0.7.33, 2026-09-21 (PyPI, "Alpha" classifier) [23] | PyPI or a distro package | Command line | Shows differences with diffoscope [23] | n/a | Presets for Debian and RPM; any build via `reprotest 'make' 'dist/*.tar.gz'` [23]. |
| Earthly | Repeatable container builds | MPL-2.0 [24] | v0.8.16, 2025-07-16. README: "no longer actively maintained" [24] | — | `Earthfile` | — | — | Do not use in new templates. Community fork EarthBuild: v0.8.20, 2026-11-26 [24]. |

The Gradle wrapper checksum is in table 1.7.

Sources:
1. Bazel releases (GitHub API: 9.3.3, 2026-11-19; Apache-2.0): https://github.com/bazelbuild/bazel/releases
2. Bazel lockfile docs: https://github.com/bazelbuild/bazel/blob/master/docs/external/lockfile.mdx (published at https://bazel.build/external/lockfile)
3. Bazel user manual (test flags): https://github.com/bazelbuild/bazel/blob/master/docs/docs/user-manual.mdx (https://bazel.build/docs/user-manual)
4. Bazel `flaky` attribute: https://github.com/bazelbuild/bazel/blob/master/src/main/java/com/google/devtools/build/docgen/templates/attributes/test/flaky.html (https://bazel.build/reference/be/common-definitions#test.flaky)
5. Build Event Protocol: https://github.com/bazelbuild/bazel/blob/master/docs/remote/bep.mdx (https://bazel.build/remote/bep)
6. BEP proto, `enum TestStatus`: https://github.com/bazelbuild/bazel/blob/master/src/main/java/com/google/devtools/build/lib/buildeventstream/proto/build_event_stream.proto
7. Bazel remote caching: https://github.com/bazelbuild/bazel/blob/master/docs/remote/caching.mdx (https://bazel.build/remote/caching)
8. Bazel test encyclopedia: https://github.com/bazelbuild/bazel/blob/master/docs/reference/test-encyclopedia.mdx (https://bazel.build/reference/test-encyclopedia)
9. Bazelisk README and releases (v1.31.0, 2026-11-26): https://github.com/bazelbuild/bazelisk
10. Buck2 README, install, test execution and build report docs; releases: https://github.com/meta/buck2 , https://github.com/meta/buck2/blob/main/docs/getting_started/install.md , https://github.com/meta/buck2/blob/main/docs/rule_authors/test_execution.md , https://github.com/meta/buck2/blob/main/docs/users/build_observability/build_report.md
11. Pants (release_2.32.2, 2026-11-01): https://github.com/pantsbuild/pants/blob/main/docs/docs/python/goals/test.mdx , https://github.com/pantsbuild/pants/blob/main/docs/docs/using-pants/advanced-target-selection.mdx , https://github.com/pantsbuild/pants/blob/main/docs/docs/getting-started/installing-pants.mdx , https://github.com/pantsbuild/pants/blob/main/docs/docs/getting-started/initial-configuration.mdx
12. Nix (tag 2.36.0): https://github.com/NixOS/nix/blob/master/src/nix/flake.md , https://github.com/NixOS/nix/blob/master/src/libutil/experimental-features.cc
13. Dev container lockfile spec: https://github.com/devcontainers/spec/blob/main/docs/specs/devcontainer-lockfile.md ; CLI README: https://github.com/devcontainers/cli ; npm `@devcontainers/cli`
14. mise lockfile and CI docs (v2026.12.5, 2026-12-07): https://github.com/jdx/mise/blob/main/docs/dev-tools/mise-lock.md , https://github.com/jdx/mise/blob/main/docs/continuous-integration.md
15. aqua (v2.66.1, 2026-11-04): https://github.com/aquaproj/aqua ; https://aquaproj.github.io/docs/reference/security/checksum/
16. Go toolchains: https://go.dev/doc/toolchain ; release list: https://go.dev/dl/?mode=json
17. "Perfectly Reproducible, Verified Go Toolchains", Russ Cox, 2023-08-28: https://go.dev/blog/rebuild
18. `go build -trimpath`: https://pkg.go.dev/cmd/go (source: https://github.com/golang/go/blob/master/src/cmd/go/alldocs.go)
19. rustup toolchain file: https://github.com/rust-lang/rustup/blob/main/doc/user-guide/src/overrides.md
20. uv (0.13.13, 2026-12-04): https://github.com/astral-sh/uv/blob/main/docs/concepts/projects/sync.md , https://github.com/astral-sh/uv/blob/main/docs/concepts/python-versions.md
21. SOURCE_DATE_EPOCH specification: https://reproducible-builds.org/specs/source-date-epoch/
22. diffoscope README and source; PyPI 341: https://salsa.debian.org/reproducible-builds/diffoscope (README.rst, diffoscope/main.py), https://pypi.org/project/diffoscope/
23. reprotest README (main branch); PyPI 0.7.33: https://salsa.debian.org/reproducible-builds/reprotest , https://pypi.org/project/reprotest/
24. Earthly README: https://github.com/earthly/earthly ; EarthBuild: https://github.com/EarthBuild/earthbuild

### 1.2 Go: test runner, caching and selection

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| `go test` and test2json | Go's built-in test runner, with a result cache | BSD-3-Clause | Ships with Go; go1.27.5 is newest [5] | `toolchain` line in `go.mod` (table 1.1) | No test config file; flags live in scripts | `go test -json` emits test2json events. Actions: `start`, `run`, `pause`, `cont`, `pass`, `bench`, `fail`, `output`, `skip`. `skip` also means "the package contained no tests" [1][2] | None published | Caches passing package results only in package-list mode (`go test ./...`), and only when every flag is "cacheable" [1]. `-count=1` is "the idiomatic way to disable test caching explicitly" [1]. Tracks files in the module and env vars the test reads [1]. The build cache "does not detect changes to C libraries imported with cgo" [1]. `go clean -testcache`; `GODEBUG=gocachetest=1` explains cache decisions; `GOCACHEPROG` plugs in an external cache [1]. A cached pass is reused "regardless of -timeout" [1]. `-shuffle on` prints its seed; `-skip regexp` [1]. No retries built in. test2json reports `skip` for a package with no tests; the exit status in that case was not checked [2]. |
| gotestsum | Wraps `go test -json`: summary, JUnit, reruns | Apache-2.0 [3] | v1.13.0, 2025-09-11 (last push 2026-04-15; slow cadence) [3] | Release binaries, or `go install gotest.tools/gotestsum@<version>` [3] | Flags or `GOTESTSUM_*` env vars [3] | `--junitfile` (JUnit XML), `--jsonfile` (raw test2json) [3] | None | `--rerun-fails` reruns failed tests (default max 2 attempts) and skips reruns when more than 10 tests fail (`--rerun-fails-max-failures`) [3]. Source-read: the exit status is the last rerun's, so a test that passes on rerun exits 0. JUnit then holds the failed attempt and the passing attempt as two testcases, with no flaky marker [4]. |

Sources:
1. `go help test`, `go help testflag`, `go help cache`: https://pkg.go.dev/cmd/go (source: https://github.com/golang/go/blob/master/src/cmd/go/alldocs.go)
2. test2json: https://pkg.go.dev/cmd/test2json (source: https://github.com/golang/go/blob/master/src/cmd/test2json/main.go)
3. gotestsum README and releases: https://github.com/gotestyourself/gotestsum
4. gotestsum source: https://github.com/gotestyourself/gotestsum/blob/main/internal/junitxml/report.go , https://github.com/gotestyourself/gotestsum/blob/main/cmd/rerunfails.go
5. Go release list: https://go.dev/dl/?mode=json

### 1.3 TypeScript and JavaScript: runners, caching and selection

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| Vitest | Vite-native test runner with a Jest-compatible API | MIT [1] | v5.1.2, 2026-11-25 [1] | npm package; the package-manager lockfile pins it | `vitest.config.*` (`test` block) [2] | `--reporter=json` (Jest-compatible shape, includes `numPendingTests`, `numTodoTests`) and `--reporter=junit`. Defaults: `.vitest/json/output.json`, `.vitest/junit/output.xml`; override with `--outputFile` [4]. `blob` reporter for shards [6]. | Vendor: "Some ports have seen test running an order of magnitude faster" [7] | Selection: `--changed [since]`, `vitest related <files>`, `--lastFailed` [3]. `--shard=i/n` splits test files, not test cases; merge with `--merge-reports` [6]. `retry` (count, delay, condition) [2]. A flaky flag exists only in the reporter API (`diagnostic().flaky`), not in the JSON sample [4][5]. `allowOnly` defaults to false in CI, so `.only` fails the run [2]. `passWithNoTests` defaults to false [2]. |
| Jest | JavaScript test runner | MIT [8] | v30.5.2, 2026-09-18 [8] | npm package | `jest.config.js` (also `.ts`, `.mjs`, `.mts`, `.cjs`, `.cts`, `.json`) [8] | `--json` (other output goes to stderr) with `--outputFile`. Test status is `failed`, `pending` or `passed`; totals include `numPendingTests` and `numTodoTests` [8]. JUnit needs `jest-junit` [9] | None found | Selection: `--onlyChanged`, `--changedSince`, `--findRelatedTests`, `--onlyFailures` [8]. `--shard` needs a test sequencer with a `shard` method [8]. `--randomize`, `--ci` (new snapshots fail) [8]. `jest.retryTimes()` works only with the default jest-circus runner [8]. The documented JSON shape has no retry or flaky field [8]. `--passWithNoTests` [8]. |
| jest-junit | JUnit reporter for Jest | Apache-2.0 [9] | v17.0.0, 2026-04-24 [9] | npm | Not checked | JUnit XML | — | README not read. |
| Playwright Test | Browser and end-to-end test runner | Apache-2.0 [10] | v1.65.2, 2026-12-01 [10] | npm `@playwright/test` | `playwright.config.*` [10] | Reporters not checked | None checked | Sorts results into "passed", "flaky" (failed, then passed on retry) and "failed" [10]. `--fail-on-flaky-tests`, `--forbid-only`, `--pass-with-no-tests`, `--only-changed [ref]`, `--last-failed`, `--shard` [10]. |
| Mocha | JavaScript test runner | MIT [11] | v12.0.3, 2026-10-01 [11] | npm | `.mocharc.*` (not checked) | Not checked | — | `--forbid-only` defaults to true when `CI` is set, since v12. `--forbid-pending` fails on skipped tests [11]. |
| Nx | Monorepo task runner with caching and affected selection | MIT [12] | 24.1.1, 2026-12-03 [12] | npm `nx` | `nx.json` (`targetDefaults`, `namedInputs`, `inputs`, `outputs`), `project.json` [12] | Not checked | Vendor (Nx Cloud "Ultracache"): "up to 3× in some cases" less CI compute [12] | In Nx 24, `nx affected -t test` selects the tasks whose inputs a change touches. A migration sets `affected.legacy: true` to keep whole-project selection [12]. Flaky-task detection and retry on another agent need Nx Cloud (commercial) [12]. Self-hosted remote cache: implement Nx's OpenAPI spec [12]. |
| Turborepo | JS/TS monorepo task runner with caching | MIT [13] | v2.11.14, 2026-12-06 [13] | npm `turbo` | `turbo.json` [13] | `--dry=json`; `--summarize` writes JSON to `.turbo/runs` [13] | None found | `--affected` equals `--filter=...[main...HEAD]`; in a too-shallow clone every package counts as changed [13]. `--force` skips the cache [13]. Remote-cache artifacts can be signed with HMAC-SHA256 (`remoteCache.signature: true`, `TURBO_REMOTE_CACHE_SIGNATURE_KEY`) [13]. The docs read list no retry option. |
| eslint-plugin-jest | Lint rules for Jest tests | MIT [14] | v29.17.4, 2026-12-08 [14] | npm | ESLint config | ESLint output | — | `jest/no-disabled-tests` (warns in `recommended`), `jest/no-focused-tests` (error in `recommended`) [14]. |
| @vitest/eslint-plugin | Lint rules for Vitest tests | MIT [15] | 1.6.28, 2026-10-22 [15] | npm | ESLint config | ESLint output | — | `vitest/no-disabled-tests` (warns), `vitest/no-focused-tests` (`recommended`, auto-fixable) [15]. |

Sources:
1. Vitest releases: https://github.com/vitest-dev/vitest/releases
2. Vitest config docs: https://github.com/vitest-dev/vitest/blob/main/docs/config/allowonly.md , .../passwithnotests.md , .../retry.md , .../changed.md (published under https://vitest.dev/config/)
3. Vitest CLI: https://github.com/vitest-dev/vitest/blob/main/docs/guide/cli.md , https://github.com/vitest-dev/vitest/blob/main/docs/guide/cli-generated.md
4. Vitest reporters: https://github.com/vitest-dev/vitest/blob/main/docs/guide/reporters.md
5. Vitest reporter API, TestCase: https://github.com/vitest-dev/vitest/blob/main/docs/api/advanced/test-case.md
6. Vitest "Improving performance" (sharding): https://github.com/vitest-dev/vitest/blob/main/docs/guide/improving-performance.md
7. Vitest "Why Vitest": https://github.com/vitest-dev/vitest/blob/main/docs/guide/why.md
8. Jest releases and docs: https://github.com/jestjs/jest/releases , https://github.com/jestjs/jest/blob/main/docs/CLI.md , https://github.com/jestjs/jest/blob/main/docs/JestObjectAPI.md , https://github.com/jestjs/jest/blob/main/docs/Configuration.md
9. jest-junit: https://github.com/jest-community/jest-junit
10. Playwright releases and docs: https://github.com/microsoft/playwright/blob/main/docs/src/test-retries-js.md , https://github.com/microsoft/playwright/blob/main/docs/src/test-cli-js.md
11. Mocha CLI docs: https://github.com/mochajs/mocha/blob/main/docs/src/content/docs/running/cli.mdx
12. Nx docs: https://github.com/nrwl/nx/blob/master/astro-docs/src/content/docs/features/CI%20Features/affected.mdoc , .../features/cache-task-results.mdoc , .../features/CI%20Features/remote-cache.mdoc , .../kb/flaky-tasks.mdoc , .../kb/flaky-tests-in-ci.mdoc , .../kb/self-hosted-caching.mdoc ; https://github.com/nrwl/nx/blob/master/packages/nx/src/migrations/update-24-0-0/enable-legacy-affected.md
13. Turborepo docs: https://github.com/vercel/turborepo/blob/main/apps/docs/content/docs/reference/run.mdx , .../crafting-your-repository/caching.mdx , .../core-concepts/remote-caching.mdx
14. eslint-plugin-jest rules: https://github.com/jest-community/eslint-plugin-jest/blob/main/docs/rules/no-disabled-tests.md , https://github.com/jest-community/eslint-plugin-jest/blob/main/docs/rules/no-focused-tests.md
15. @vitest/eslint-plugin rules: https://github.com/vitest-dev/eslint-plugin-vitest/blob/main/docs/rules/no-disabled-tests.md , https://github.com/vitest-dev/eslint-plugin-vitest/blob/main/docs/rules/no-focused-tests.md

### 1.4 Python: runners, caching and selection

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| pytest | Python test runner | MIT [1] | 9.2.0, 2026-10-27 [1] | PyPI; pin in `uv.lock` or similar | `pytest.toml`, `pytest.ini`, `pyproject.toml`, `tox.ini` or `setup.cfg` [4] | `--junit-xml=PATH` (alias `--junitxml`). Skips appear as `<skipped type="pytest.skip">` and xfails as `<skipped type="pytest.xfail">` [3][5]. No built-in JSON. | None | Exit codes: 0 pass, 1 failures, 2 interrupted, 3 internal error, 4 usage error, 5 no tests collected, 6 too many warnings [2]. Cache plugin: `--lf`, `--ff`, `--nf`, `--cache-clear`; turn it off with `-p no:cacheprovider` [1][4]. `strict = true` (9.0+) turns on `strict_config`, `strict_markers`, `strict_parametrization_ids` and `strict_xfail` [4]. `-rs` prints skip reasons [3]. |
| pytest-xdist | Runs tests across CPUs | MIT [7] | v3.8.0, 2025-07-01 (repo active) [7] | PyPI | CLI or `addopts` | — | None | `pytest -n auto` starts one worker per CPU and spreads tests among them [7]. |
| pytest-testmon | Runs only tests affected by recent changes | MIT [8] | v2.4.2, 2026-12-08 [8] | PyPI | `.testmondata` database [8] | — | None found. Vendor: "Millions of CI jobs use testmon" [8] | In CI, carry `.testmondata` in the CI cache ("free, no account"), or use the paid testmon.net service with an API key and `--tmnet` [8]. |
| pytest-rerunfailures | Reruns failing tests | MPL-2.0 [9] | 16.7, 2026-09-17 [9] | PyPI | `--reruns` or `@pytest.mark.flaky(reruns=5)` [9] | Terminal shows `RERUN` lines and an "N rerun" count [9]. JUnit treatment not documented. | — | `--reruns-delay`, `--only-rerun REGEX` [9]. Not compatible with `flaky`, `pytest-forked` or xdist's `--looponfail` [9]. |
| pytest-randomly | Random test order and reset seeds | MIT [10] | 5.1.0, 2026-11-08 [10] | PyPI | — | Prints the seed at start [10] | — | Shuffles test order, resets `random.seed()` per test, `--randomly-seed` to reproduce [10]. |
| pytest-split | Splits a suite into balanced groups for CI | MIT [11] | 0.11.0, 2026-02-03 [11] | PyPI | `.test_durations` file, committed [11] | — | — | `pytest --store-durations`, then `pytest --splits 3 --group 1` [11]. |
| pytest-json-report | JSON report for pytest | MIT [12] | 1.5.0, 2022-03-15; last push 2023-07-31: stale [12] | PyPI | — | `--json-report`, `--json-report-file=PATH`, `--json-report-summary`; per-test `outcome` [12] | — | Treat as unmaintained; JUnit XML is the safer machine format. |
| flaky (box) | Rerun plugin for flaky tests | Apache-2.0 [13] | 3.8.1, 2024-03-12 (PyPI); last push 2025-09-08 [13] | PyPI | Decorators | — | — | Low activity. Cannot be combined with pytest-rerunfailures [9]. |

Python toolchain pinning (uv) is in table 1.1.

Sources:
1. pytest releases; cache docs: https://github.com/pytest-dev/pytest/releases , https://github.com/pytest-dev/pytest/blob/main/doc/en/how-to/cache.rst
2. pytest exit codes: https://github.com/pytest-dev/pytest/blob/main/doc/en/reference/exit-codes.rst
3. pytest output and skipping: https://github.com/pytest-dev/pytest/blob/main/doc/en/how-to/output.rst , https://github.com/pytest-dev/pytest/blob/main/doc/en/how-to/skipping.rst
4. pytest reference (`strict`, `strict_xfail`, `-p`): https://github.com/pytest-dev/pytest/blob/main/doc/en/reference/reference.rst
5. pytest JUnit writer (source-read): https://github.com/pytest-dev/pytest/blob/main/src/_pytest/junitxml.py
6. pytest "Flaky tests": https://github.com/pytest-dev/pytest/blob/main/doc/en/explanation/flaky.rst
7. pytest-xdist: https://github.com/pytest-dev/pytest-xdist
8. pytest-testmon README; testmon CI page: https://github.com/tarpas/pytest-testmon , https://testmon.org/ci/
9. pytest-rerunfailures README; PyPI: https://github.com/pytest-dev/pytest-rerunfailures , https://pypi.org/project/pytest-rerunfailures/
10. pytest-randomly README; PyPI: https://github.com/pytest-dev/pytest-randomly
11. pytest-split README: https://github.com/jerry-git/pytest-split
12. pytest-json-report README and releases: https://github.com/numirias/pytest-json-report
13. flaky: https://github.com/box/flaky , https://pypi.org/project/flaky/

### 1.5 Rust: runners, caching and selection

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| cargo-nextest | Rust test runner, one process per test | Apache-2.0 OR MIT (crates.io) [1] | 0.9.152, 2026-11-13 [1] | Install script with `--version 0.9.152`; it checks the SHA-256 before installing. `taiki-e/install-action` takes a version [9]. `nextest-version = { required = "..." }` fails older nextest with exit 92 [7] | `.config/nextest.toml`, with profiles such as `[profile.ci]` [7] | JUnit: set `[profile.ci.junit] path`; written to `target/nextest/ci/junit.xml` [3]. Flaky tests get `<flakyFailure>`/`<flakyError>`; tests that kept failing get `<rerunFailure>` [2]. Skips are left out unless `report-skipped` is set (0.9.143+) [3]. libtest-style JSON is experimental (`NEXTEST_EXPERIMENTAL_LIBTEST_JSON=1`, `--message-format libtest-json`) [4]. | Vendor benchmark: 1.37× to 3.38× faster than `cargo test` on 9 projects (Ryzen 9 7950X, Rust 1.66; excludes build time) [10] | Exit codes: 0 OK, 4 no tests run (default `--no-tests=fail` since 0.9.85), 100 test failures, 101 build failed, 92 version too old [6][8]. `--retries N`: a test that passes on retry is "flaky" and, by default, the run exits 0 [2]. `--flaky-result fail` or `flaky-result = "fail"` (0.9.131+) fails flaky tests; per-test overrides allowed [2]. `--partition slice:m/n` or `hash:m/n` [5]. `--stress-count` repeats tests [11]. `--run-ignored only` or `all` runs `#[ignore]` tests [6]. |
| `cargo test` (libtest) | Built-in Rust test runner | MIT OR Apache-2.0 (Rust) | Ships with Rust | `rust-toolchain.toml` (table 1.1) | `Cargo.toml` | JSON output is unstable upstream [4] | — | Use nextest for machine output. |
| sccache | Compiler cache (C/C++, Rust, CUDA) with remote backends | Apache-2.0 [12] | v0.21.0, 2026-12-04 [12] | Prebuilt binaries "for CI purposes" [12]; `RUSTC_WRAPPER=sccache` | Env vars, cargo config `build.rustc-wrapper` [12] | `sccache --show-stats` [12] | None in README | Backends: local disk, S3, R2, Redis, Memcached, GCS, Azure, GitHub Actions cache [12]. Incremental crates are not cached by default. Crates that invoke the linker (`bin`, `dylib`, `cdylib`, `proc-macro`) cannot be cached [12]. |
| Clippy `ignore_without_reason` | Flags `#[ignore]` tests that give no reason | MIT OR Apache-2.0 (Rust) | Added to `pedantic` in Rust 1.88 [13] | Ships with Rust | `clippy.toml`, lint attributes | Clippy output | — | Lets a template require a reason on every ignored test [13]. |

Sources:
1. nextest releases; crates.io: https://github.com/nextest-rs/nextest/releases , https://crates.io/crates/cargo-nextest
2. Retries and flaky tests: https://github.com/nextest-rs/nextest/blob/main/site/src/docs/features/retries.md (https://nexte.st/docs/features/retries/)
3. JUnit support: https://github.com/nextest-rs/nextest/blob/main/site/src/docs/machine-readable/junit.md
4. Machine-readable output and libtest JSON: https://github.com/nextest-rs/nextest/blob/main/site/src/docs/machine-readable/index.md , https://github.com/nextest-rs/nextest/blob/main/site/src/docs/machine-readable/libtest-json.md
5. Partitioning: https://github.com/nextest-rs/nextest/blob/main/site/src/docs/ci-features/partitioning.md
6. Running tests: https://github.com/nextest-rs/nextest/blob/main/site/src/docs/running.md
7. Configuration and minimum versions: https://github.com/nextest-rs/nextest/blob/main/site/src/docs/configuration/index.md , https://github.com/nextest-rs/nextest/blob/main/site/src/docs/configuration/minimum-versions.md
8. Exit codes: https://github.com/nextest-rs/nextest/blob/main/nextest-metadata/src/exit_codes.rs
9. Installation: https://github.com/nextest-rs/nextest/blob/main/site/src/docs/installation/pre-built-binaries.md , https://github.com/nextest-rs/nextest/blob/main/site/src/docs/installation/release-urls.md
10. Benchmarks: https://github.com/nextest-rs/nextest/blob/main/site/src/docs/benchmarks/index.md
11. Stress tests: https://github.com/nextest-rs/nextest/blob/main/site/src/docs/features/stress-tests.md
12. sccache README and Rust notes: https://github.com/mozilla/sccache , https://github.com/mozilla/sccache/blob/main/docs/Rust.md
13. Clippy changelog: https://github.com/rust-lang/rust-clippy/blob/master/CHANGELOG.md

### 1.6 Swift: runners and results

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| `swift test` (SwiftPM) | Runs XCTest and Swift Testing suites | Apache-2.0 [1] | swift-6.4.3-RELEASE, 2026-11-20 [1] | Ships with the Swift toolchain (pinning not checked) | `Package.swift` | `--xunit-output <path>` writes xUnit XML [1]. Swift Testing's JSON Lines event stream via `--event-stream-output-path` (hidden in help) [1][2] | None | `--parallel`, `--num-workers`, `--skip <regex>` [1]. On SwiftPM's main branch: `--maximum-repetitions` and `--repeat-until pass` or `fail`, Swift Testing only; not confirmed in a release [1]. |
| Swift Testing event stream | JSON schema for test events | Apache-2.0 [2] | swift-6.4.3-RELEASE [2] | — | — | Event kinds include `testSkipped`, `issueRecorded` (with `isKnown` for known issues), `testCancelled`, `runEnded` [2] | — | Skips and known issues are visible in machine output [2]. |
| xcodebuild test repetitions | Retry or repeat tests under Xcode | Proprietary (Xcode) | Since Xcode 13 [3] | Xcode version | Test plans, or flags | `-resultBundlePath` writes an `.xcresult` bundle [4] | — | `-test-iterations N`, `-retry-tests-on-failure` (max 3 unless `-test-iterations` is set), `-run-tests-until-failure`, `-test-repetition-relaunch-enabled` [4]. How a pass-on-retry is labelled in results: not checked. |
| xcresulttool | Reads `.xcresult` bundles | Proprietary (Xcode) | — | Xcode | — | `xcrun xcresulttool get test-results summary` (or `tests`) `--path X.xcresult [--compact]`; `--schema` prints the schema [5] | — | Man page read from a third-party mirror; its Xcode version is not stated [5]. |
| xcbeautify | Formats xcodebuild output | MIT [6] | 3.2.1, 2026-04-04 [6] | Homebrew or SwiftPM (not checked) | — | README: "Supports generating JUnit reports" (flag not checked) [6] | — | — |

Sources:
1. SwiftPM `swift test` options: https://github.com/swiftlang/swift-package-manager/blob/main/Sources/Commands/SwiftTestCommand.swift ; releases: https://github.com/swiftlang/swift-package-manager/releases
2. Swift Testing JSON ABI: https://github.com/swiftlang/swift-testing/blob/main/Documentation/ABI/JSON.md
3. WWDC21 "Diagnose unreliable code with test repetitions": https://developer.apple.com/videos/play/wwdc2021/10296/
4. xcodebuild man page (third-party mirror of Apple's page): https://keith.github.io/xcode-man-pages/xcodebuild.1.html
5. xcresulttool man page (third-party mirror): https://keith.github.io/xcode-man-pages/xcresulttool.1.html
6. xcbeautify: https://github.com/cpisciotta/xcbeautify

### 1.7 Kotlin and the JVM (Gradle): runners, caching and selection

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| Gradle `Test` task | Runs JVM and Kotlin tests | Apache-2.0 [1] | v9.9.3, 2026-11-27 [1] | Gradle wrapper (below) | `build.gradle(.kts)`, `gradle.properties` | JUnit XML, one file per class, in `build/test-results/<task>` [2]. With `mergeReruns`, a pass after failure records `<flakyFailure>` in one testcase; by default each execution is a separate testcase [2]. | None | Unchanged tests are skipped as up to date; `--rerun` or `cleanTest` forces a run [2]. Gradle 9: the `test` task fails when test sources exist but no tests are found (`failOnNoDiscoveredTests`) [3]. |
| Gradle build cache | Reuses task outputs locally or remotely | Apache-2.0 | Part of Gradle | `org.gradle.caching=true` or `--build-cache` [4] | `settings.gradle(.kts)` `buildCache {}` [4] | — | None | Recommended setup: CI populates the remote cache; developers only load from it [4]. |
| Gradle configuration cache | Caches the configuration phase | Apache-2.0 | Part of Gradle | `org.gradle.configuration-cache=true` [5] | `gradle.properties` | — | None | "Not enabled by default" [5]. |
| test-retry plugin | Retries failed tests within the same task | Apache-2.0 [7] | v1.6.6, 2026-09-07 [7] | Plugin `org.gradle.test-retry` | `retry { maxRetries; maxFailures; failOnPassedAfterRetry; failOnSkippedAfterRetry }` [7] | Each execution reported separately in Gradle's XML and HTML; Develocity build scans mark failed-then-passed as flaky [7] | — | `failOnPassedAfterRetry` defaults to false, so flaky tests pass the task. Set it to true to make them fail [7]. README: "Retrying tests alone is not a viable flaky test mitigation strategy." [7] |
| Gradle wrapper | Pins and verifies the Gradle version | Apache-2.0 | Part of Gradle | `distributionSha256Sum` in `gradle-wrapper.properties`; a mismatch fails the build [6]. The setup-gradle action validates the wrapper JAR (v4+) [6][8] | `gradle/wrapper/gradle-wrapper.properties` [6] | — | — | `gradle/actions`: v6.4.1, 2026-10-28; LICENSE says "primarily licensed under the MIT License" [8]. |
| JUnit Jupiter | JVM test framework | EPL-2.0 [9] | r6.1.3, 2026-08-07 [9] | Maven/Gradle dependency | `junit-platform.properties` | Through Gradle or Maven reports | — | `-Djunit.jupiter.conditions.deactivate=org.junit.*DisabledCondition` runs `@Disabled` tests, to check whether they still fail [9]. |
| Develocity Predictive Test Selection and flaky detection | Commercial: ML picks the tests to run; flags flaky tests | Commercial | Not checked | Develocity server and extension [10] | Gradle or Maven plugin config | Build scans | Vendor: "calibrated to catch over 99% of non-flaky test task/goal failures" [10] | Gradle and Maven only. Recommends running the remaining tests in a later CI stage [10]. Meta's in-house version, in production: halved test infrastructure cost while still reporting over 95% of individual test failures and over 99.9% of faulty changes [11]. |

Sources:
1. Gradle releases: https://github.com/gradle/gradle/releases
2. Testing in Java and JVM projects: https://github.com/gradle/gradle/blob/master/platforms/documentation/docs/src/docs/userguide/reference/platforms/jvm/java_testing.adoc
3. Upgrading to Gradle 9.0.0: https://github.com/gradle/gradle/blob/master/platforms/documentation/docs/src/docs/userguide/releases/upgrading/upgrading_major_version_9.adoc
4. Build cache: https://github.com/gradle/gradle/blob/master/platforms/documentation/docs/src/docs/userguide/optimizing-builds/build-cache/build_cache.adoc
5. Configuration cache: https://github.com/gradle/gradle/blob/master/platforms/documentation/docs/src/docs/userguide/optimizing-builds/configuration-cache/configuration_cache_status.adoc , .../configuration_cache_enabling.adoc
6. Gradle wrapper: https://github.com/gradle/gradle/blob/master/platforms/documentation/docs/src/docs/userguide/reference/runtime-configuration/gradle_wrapper.adoc
7. test-retry plugin README: https://github.com/gradle/test-retry-gradle-plugin
8. gradle/actions: https://github.com/gradle/actions
9. JUnit user guide, conditional test execution: https://github.com/junit-team/junit-framework/blob/main/documentation/modules/ROOT/pages/extensions/conditional-test-execution.adoc
10. Develocity Predictive Test Selection: https://docs.develocity.ai/predictive-test-selection/
11. Machalica et al., "Predictive Test Selection" (Meta), arXiv:1810.05286, v2 2019-05-29: https://arxiv.org/abs/1810.05286

### 1.8 CI gate and workflow security

| Tool | Purpose | License | Maintenance (latest release, date) | Pin and install | Config as code | Machine output | Run time (published) | Notes |
|---|---|---|---|---|---|---|---|---|
| GitHub required status checks (branch protection or rulesets) | Block merges until named checks pass | Service | Current docs [1][2] | Repo or org settings | Settings, not files in the repo | Checks API | — | A required check passes when it is `successful`, `skipped` or `neutral` [1]. "Strict" (branch must be up to date) is the default [1]. Any writer can set any status unless the rule names an expected source app [2]. |
| GitHub ruleset "Require workflows to pass before merging" | Org- or enterprise-level required workflow | Service | Current docs [2] | Org settings | Workflow file in a separate source repository [2] | Checks | — | Inference: the gate workflow lives outside the PR's repo, so a PR cannot edit it. |
| GitHub merge queue | Tests the combined change before merging | Service | Current docs [3] | Repo settings | Workflows must trigger on `merge_group` [3] | Checks | — | "Only merge non-failing pull requests" can be switched off "if you have intermittent test failures" [3]. |
| CODEOWNERS | Required reviewers per path | Service | Current docs [4] | — | `CODEOWNERS` in `.github/`, root or `docs/` [4] | API lists CODEOWNERS errors [4] | — | Invalid lines are skipped silently [4]. Works with "Require review from Code Owners" [2]. |
| GitHub Actions workflow lockfile | Locks every action, including transitive ones, to a commit | Service; CLI extension `gh actions-lock` | GA 2026-10-28 (preview 2026-10-14) [6] | `gh actions-lock`; never edit by hand [5] | `.github/workflows/actions.lock` [5] | — | — | Records `ref`, `commit`, `owner_id`, `repo_id`; checked at run time [5]. Does not cover reusable workflows called with `jobs.<id>.uses` [5]. "Require lockfile" policy blocks workflows not in the lockfile [5]. Dependabot updates the lockfile entry in the same PR [6]. Plans: Enterprise Cloud, Team, Free; GHES not mentioned [6]. |
| GitHub SHA-pinning policy | Requires actions pinned to full-length commit SHAs | Service | Current docs [5][7] | Org or repo Actions settings | — | Runs blocked | — | A lockfile satisfies this policy for onboarded workflows [5]. Dependabot does not alert on actions pinned to SHAs [7]. |
| Actions cache scoping | Limits which runs may read or write caches | Service | Current docs [8] | — | `cache-mode` in workflows [8] | — | — | Runs read caches from the current, base and default branch only. Only `push`, `workflow_dispatch`, `repository_dispatch`, `delete`, `registry_package`, `page_build` and `schedule` can write the default branch's cache, against cache poisoning [8]. |
| zizmor | Static security audit of workflows and actions | MIT [10] | v1.33.1, 2026-11-22 [10] | Homebrew, PyPI (`uvx zizmor`), crates.io (`cargo install --locked`), Docker [10] | `zizmor.yml` or `.github/zizmor.yml` [10] | `--format=plain`, `json`, `sarif`, `github` [10]. Exit 0 clean, 1 error, 2 bad arguments, 3 no inputs, 11-14 = highest finding informational to high [10] | — | Audits include `unpinned-uses`, `cache-poisoning`, `dangerous-triggers`, `excessive-permissions`, `template-injection`, `impostor-commit`, `unpinned-images`, `unpinned-tools` [10]. `unpinned-uses` skips workflows covered by a lockfile [10]. Offline unless a GitHub token is set [10]. |
| pinact | Pins actions and reusable workflows to SHAs | MIT [11] | v5.0.2, 2026-10-25 [11] | See INSTALL.md (not checked) | `.pinact.yaml` or `.github/pinact.yaml` (optional) [11] | SARIF via a documented option [11]; `pinact run --check` exits non-zero when something needs pinning [11] | — | With `actions.lock` present, leaves locked actions alone, pins the rest (including reusable workflows) and reports actions missing from the lockfile [11]. |
| actionlint | Static checker for workflow files | MIT [12] | v1.7.12, 2026-03-30 (last push 2026-07-16) [12] | Release binaries (not checked) | — | `-format` with Go templates: JSON, JSON Lines, SARIF examples [12] | — | Type-checks `${{ }}` expressions, runs shellcheck on `run:` scripts, flags script injection [12]. |
| Dependabot (`github-actions` ecosystem) | PRs that update actions | MIT (dependabot-core) [9] | dependabot-core v0.408.0, 2026-12-07 [9] | GitHub-hosted | `.github/dependabot.yml` [9] | PRs | — | Updates SHA-pinned actions and the version comment on the same line; ignores local actions and `docker://` references [9]. |
| Renovate | PRs that update dependencies, including actions | AGPL-3.0 [13] | 45.23.2, 2026-12-08 [13] | Hosted app or self-hosted | `renovate.json` | PRs | — | Preset `helpers:pinGitHubActionDigests` pins action digests [13]. |
| OpenSSF Scorecard | Scores a repo's supply-chain practices | Apache-2.0 [14] | v5.7.0, 2026-11-19 [14] | Release archives with SLSA provenance; GitHub Action [14] | — | `--format=json` (or default text) [14] | — | Checks include Branch-Protection, CI-Tests, Pinned-Dependencies, Dangerous-Workflow, Token-Permissions [14]. Some branch-protection settings need an admin token [14]. |
| act | Runs GitHub Actions workflows locally in Docker | MIT [15] | v0.2.99, 2026-11-28 [15] | Release binaries (not checked) | `.actrc` (not checked) | Console | — | Default images "do not contain all the tools that GitHub Actions offers"; "Many things can work improperly or not at all" [15]. Use for fast feedback, not as the gate. |

Other CI systems, briefly: GitLab has merge trains, which queue merge requests, on Premium and Ultimate. "If a merge train pipeline fails, the merge request is not merged." [16]. I did not research Buildkite or CircleCI gates.

Sources:
1. About protected branches: https://github.com/github/docs/blob/main/content/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches.md (https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches)
2. Available rules for rulesets: https://github.com/github/docs/blob/main/content/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets.md
3. Managing a merge queue: https://github.com/github/docs/blob/main/content/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue.md
4. About code owners: https://github.com/github/docs/blob/main/content/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners.md
5. Workflow dependency lockfiles; control workflow execution; enforce lockfiles: https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles (source: https://github.com/github/docs/blob/main/content/actions/concepts/security/workflow-dependency-lockfiles.md), https://github.com/github/docs/blob/main/content/actions/how-tos/administer/control-workflow-execution.md , https://github.com/github/docs/blob/main/content/actions/how-tos/administer/enforce-workflow-lockfiles.md
6. Changelog, "GitHub Actions workflow lockfiles are generally available", 2026-10-28: https://github.blog/changelog/2026-10-28-github-actions-workflow-lockfiles-are-generally-available (redirects to blog.github.com). Preview entry: https://github.blog/changelog/2026-10-14-github-actions-workflow-lockfiles-in-public-preview/ (seen in search results only, not opened)
7. Secure use reference: https://github.com/github/docs/blob/main/content/actions/reference/security/secure-use.md
8. Dependency caching reference: https://github.com/github/docs/blob/main/content/actions/reference/workflows-and-actions/dependency-caching.md
9. Dependabot caveats for Actions: https://github.com/github/docs/blob/main/data/reusables/actions/dependabot-version-updates-actions-caveats.md ; dependabot-core releases: https://github.com/dependabot/dependabot-core/releases
10. zizmor docs: https://github.com/zizmorcore/zizmor/blob/main/docs/usage.md , https://github.com/zizmorcore/zizmor/blob/main/docs/audits.md , https://github.com/zizmorcore/zizmor/blob/main/docs/installation.md , https://github.com/zizmorcore/zizmor/blob/main/docs/configuration.md
11. pinact README and configuration doc: https://github.com/suzuki-shunsuke/pinact , https://github.com/suzuki-shunsuke/pinact/blob/main/docs/config.md
12. actionlint README and usage: https://github.com/rhysd/actionlint , https://github.com/rhysd/actionlint/blob/main/docs/usage.md
13. Renovate helpers preset: https://github.com/renovatebot/renovate/blob/main/lib/config/presets/internal/helpers.preset.ts
14. Scorecard checks and README: https://github.com/ossf/scorecard/blob/main/docs/checks.md , https://github.com/ossf/scorecard
15. act README; runners page: https://github.com/nektos/act , https://nektosact.com/usage/runners.html
16. GitLab merge trains: https://docs.gitlab.com/ci/pipelines/merge_trains/

### 1.9 Summary: retries, flaky status, skips and empty runs, by runner

| Runner | Retry setting | Flaky shown distinctly? | Can fail the run on flaky? | Skips in machine output | Run with zero tests |
|---|---|---|---|---|---|
| `go test` | None | — | — | test2json `"Action":"skip"` [1.2:2] | test2json reports `skip` for a package with no tests; exit status not checked [1.2:2] |
| gotestsum | `--rerun-fails` | No: two testcases, one failed, one passed (source-read) [1.2:4] | No; exits 0 if reruns pass (source-read) [1.2:4] | JUnit `<skipped>` (source-read) [1.2:4] | As `go test` |
| Bazel | `flaky = True`; `--flaky_test_attempts` | Yes: `FLAKY` in summary and BEP [1.1:3][1.1:6] | Not by exit code (FLAKY counts as passed); a gate must parse BEP [1.1:3] | Test's own XML via `XML_OUTPUT_FILE` [1.1:8] | Not checked |
| cargo-nextest | `--retries`; `retries` in config | Yes: `TRY 2 PASS`; JUnit `<flakyFailure>` [1.5:2] | Yes: `flaky-result = "fail"` (0.9.131+) [1.5:2] | JUnit `<skipped>` only with `report-skipped` [1.5:3] | Fails: exit 4 (default since 0.9.85) [1.5:6] |
| Vitest | `retry` | Only in reporter API (`flaky`) [1.3:5] | No documented switch | JSON `numPendingTests`, `numTodoTests`; JUnit `skipped=` [1.3:4] | Fails unless `passWithNoTests` [1.3:2] |
| Jest | `jest.retryTimes()` | Not in documented JSON [1.3:8] | No documented switch | JSON status `pending` [1.3:8] | Fails unless `--passWithNoTests` [1.3:8] |
| Playwright Test | `retries` | Yes: `flaky` category [1.3:10] | Yes: `--fail-on-flaky-tests` [1.3:10] | Not checked | Fails unless `--pass-with-no-tests` [1.3:10] |
| pytest + rerunfailures | `--reruns`; `@pytest.mark.flaky` | Terminal `RERUN` lines and count; JUnit not documented [1.4:9] | No documented switch | JUnit `<skipped type="pytest.skip">`; xfail as `<skipped type="pytest.xfail">` [1.4:5] | Fails: exit 5 [1.4:2] |
| Gradle + test-retry | `retry { maxRetries }` | Yes: separate executions; `<flakyFailure>` with `mergeReruns` [1.7:2][1.7:7] | Yes: `failOnPassedAfterRetry = true` [1.7:7] | Counted in reports [1.7:2] | Fails when test sources exist (Gradle 9) [1.7:3] |
| xcodebuild | `-retry-tests-on-failure` | Attempts listed separately in reports (WWDC demo) [1.6:3] | Not checked | `.xcresult` (schema not checked) | Not checked |
| Swift Testing | `--repeat-until` (main branch) | — | — | JSON `testSkipped`; known issues flagged `isKnown` [1.6:2] | Not checked |

Citations in this table use [table:source], for example [1.5:2] is source 2 under table 1.5.

### 1.10 Published guidance on flaky tests

- Google (2016): about 1.5% of all test runs report a flaky result; almost 16% of tests have some flakiness; about 84% of pass-to-fail transitions involve a flaky test. Mitigations include rerunning failures, marking a test flaky so it fails only after 3 failures in a row, and a tool that auto-quarantines very flaky tests and files a bug. The post warns that marking tests flaky "encourages developers to ignore flakiness in their own tests" and quarantine "could easily mask a real race condition". [1]
- Google (2017): "the larger the test (as measured by binary size, RAM use, or number of libraries built), the more likely it is to be flaky." [2]
- Bazel calls its `flaky` attribute "generally discouraged". [3]
- Gradle's test-retry plugin: "Retrying tests alone is not a viable flaky test mitigation strategy." [4]
- pytest: `xfail` with `strict=False` "could be considered like a manual quarantine, and is rather dangerous to use permanently." [5]
- Nx (vendor docs, tool-neutral advice): give each quarantine an owner and a review date; "A test that passed after one retry is still flaky". [6]
- nextest: retries are on only when configured, and flaky tests can be made to fail with `flaky-result = "fail"`. [7]

Sources:
1. "Flaky Tests at Google and How We Mitigate Them", John Micco, 2016-05-27: https://testing.googleblog.com/2016/05/flaky-tests-at-google-and-how-we.html
2. "Where do our flaky tests come from?", Jeff Listfield, 2017-04-17: https://testing.googleblog.com/2017/04/where-do-our-flaky-tests-come-from.html
3. Bazel `flaky` attribute (table 1.1 source 4)
4. test-retry plugin README (table 1.7 source 7)
5. pytest "Flaky tests": https://github.com/pytest-dev/pytest/blob/main/doc/en/explanation/flaky.rst
6. Nx "What Is a Flaky Test?": https://github.com/nrwl/nx/blob/master/astro-docs/src/content/docs/kb/flaky-tests-in-ci.mdoc
7. nextest retries (table 1.5 source 2)

---

## 2. Done criteria

Each criterion names the machine check that decides it. Numbers marked N are design choices for the template, not published figures.

1. **The gate's required checks are all green, and none was skipped.** GitHub treats a required check as passed when it is `successful`, `skipped` or `neutral` [1]. Inference: the template should add one aggregate job that always runs and fails unless every gate job concluded `success`. Make that job the only required check, and name the app that may report it (the expected source) [2].
2. **The gate is out of the agent's reach.** `.github/`, CI config, test config and `CODEOWNERS` itself are owned in `CODEOWNERS`, and code-owner review is required [2][3]. Where the org allows it, the gate runs as a ruleset-required workflow from a separate repository [2]. Branch protection does not bind admins by default, so turn that on [1]. Scorecard's Branch-Protection check can audit it, including bypass actors [4].
3. **Every flaky pass counts as a failure in the gate.** Use nextest `flaky-result = "fail"` [5], Playwright `--fail-on-flaky-tests` [6], or Gradle `failOnPassedAfterRetry = true` [7]. Bazel and gotestsum need a parser: Bazel counts `FLAKY` as passed [8]; gotestsum exits 0 after a passing rerun (source-read) [9]. A pass after retry is logged as a flaky event with its test ID.
4. **No quarantined test is older than N days, and each has an owner and an issue.** No runner tracks quarantine age; the template's checker must keep the list. Nx's advice: an owner and a review date for each quarantine [10]. Google's quarantine tool files a bug for each test [11].
5. **The skip count never rises without an approved reason.** Count skips from machine output and compare with the base branch: test2json `skip` [12], JUnit `<skipped>` (pytest [13], nextest with `report-skipped` [14]), Jest and Vitest `pending`/`numPendingTests` [15][16], Swift Testing `testSkipped` [17]. Every skip carries a reason: Clippy `ignore_without_reason` [18], pytest `-rs` [13].
6. **The test count does not drop, and is never zero.** The empty-run defaults already fail: nextest exit 4 [14], pytest exit 5 [13], Gradle 9 `failOnNoDiscoveredTests` [7]; Jest, Vitest and Playwright fail unless told otherwise [15][16][6]. A drop against the base branch needs a diff of test IDs from JUnit or JSON. No tool does this alone.
7. **No `.only` or focused test reaches the gate.** Vitest `allowOnly` is false in CI [16]; Mocha v12 `--forbid-only` is on in CI [19]; Playwright `--forbid-only` [6]; ESLint `no-focused-tests` [20].
8. **The fast loop meets a time budget of N minutes at p90, measured from machine output.** Durations come from JUnit `time` attributes, test2json `Elapsed`, or Vitest/Jest JSON `duration`. The fast loop may use selection (`go test` cache, `vitest --changed`, `jest --changedSince`, `pytest --testmon`, `nx affected`, `turbo --affected`, Bazel caching). The gate (merge queue) runs the full suite [21][22]. Develocity also advises running the remaining tests in a later stage [23].
9. **Caches are trusted and checked.** An uncached run on a schedule must pass: `go test -count=1` [12], `bazel test --cache_test_results=no` [8], `gradle test --rerun` [7], `pants test --force` [24], `turbo run --force` [21]. Only trusted triggers write shared caches [25][26].
10. **Toolchains and tools are pinned and verified.** Lockfiles are committed and checked in frozen mode: `mise install --locked` [27], `bazel --lockfile_mode=error` [8], `uv run --locked` [28], `devcontainer ... --frozen-lockfile` [29], Gradle `distributionSha256Sum` [7], the Go `toolchain` line [30], `rust-toolchain.toml` [18]. Workflow actions are locked by `actions.lock` (with the Require lockfile policy) or SHA-pinned (`pinact run --check`) [31][32].
11. **Reproducibility is checked by building twice.** Two builds from the same commit are compared byte for byte with `diffoscope` (exit 0 = identical) [33], or with `reprotest` [34]. Go: `CGO_ENABLED=0 go build -trimpath` [30]. Timestamps come from `SOURCE_DATE_EPOCH` [35].
12. **Workflow audits are clean.** `zizmor --format=sarif` shows no findings at or above a chosen level (exit codes 11 to 14 give the highest level) [36], and `actionlint` passes [37].

Sources:
1. GitHub, about protected branches (table 1.8 source 1)
2. GitHub, available rules for rulesets (table 1.8 source 2)
3. GitHub, about code owners (table 1.8 source 4)
4. Scorecard checks (table 1.8 source 14)
5. nextest retries (table 1.5 source 2)
6. Playwright CLI and retries (table 1.3 source 10)
7. Gradle testing, upgrade, wrapper docs; test-retry README (table 1.7 sources 2, 3, 6, 7)
8. Bazel user manual and lockfile docs (table 1.1 sources 2, 3)
9. gotestsum source (table 1.2 source 4)
10. Nx flaky tests guide (table 1.3 source 12)
11. Google Testing Blog, 2016 (section 1.10 source 1)
12. `go help test`, test2json (table 1.2 sources 1, 2)
13. pytest exit codes, skipping, JUnit writer (table 1.4 sources 2, 3, 5)
14. nextest running, JUnit, exit codes (table 1.5 sources 3, 6, 8)
15. Jest CLI and Configuration (table 1.3 source 8)
16. Vitest config and reporters (table 1.3 sources 2, 4)
17. Swift Testing JSON ABI (table 1.6 source 2)
18. Clippy changelog; rustup toolchain file (table 1.5 source 13; table 1.1 source 19)
19. Mocha CLI (table 1.3 source 11)
20. eslint-plugin-jest and @vitest/eslint-plugin rules (table 1.3 sources 14, 15)
21. Turborepo run reference (table 1.3 source 13)
22. GitHub merge queue (table 1.8 source 3)
23. Develocity PTS (table 1.7 source 10)
24. Pants test goal (table 1.1 source 11)
25. GitHub dependency caching (table 1.8 source 8)
26. Bazel remote caching (table 1.1 source 7)
27. mise lockfile (table 1.1 source 14)
28. uv sync docs (table 1.1 source 20)
29. devcontainers CLI README (table 1.1 source 13)
30. Go toolchains; Go blog "rebuild" (table 1.1 sources 16, 17)
31. GitHub workflow lockfiles (table 1.8 source 5)
32. pinact README (table 1.8 source 11)
33. diffoscope (table 1.1 source 22)
34. reprotest (table 1.1 source 23)
35. SOURCE_DATE_EPOCH spec (table 1.1 source 21)
36. zizmor usage (table 1.8 source 10)
37. actionlint (table 1.8 source 12)

---

## 3. Failure modes and detection

| Failure mode | How it shows up | Prevent | Detect | Sources |
|---|---|---|---|---|
| Agent skips a test (`t.Skip`, `@pytest.mark.skip`, `it.skip`/`xit`, `#[ignore]`, `@Disabled`, `XCTSkip`, Swift Testing `.disabled`) | Skip count rises in machine output | Lint: `jest/no-disabled-tests`, `vitest/no-disabled-tests`, Clippy `ignore_without_reason`, Mocha `--forbid-pending`; CODEOWNERS on test dirs | Compare skip counts with the base branch (test2json `skip`, JUnit `<skipped>`, Jest/Vitest `pending`, Swift Testing `testSkipped`). Run disabled tests anyway on a schedule: JUnit `junit.jupiter.conditions.deactivate`, nextest `--run-ignored all` | [1][2][3][4][5][6][7][8] |
| Agent focuses tests (`.only`) so the rest never run | Test count falls; run still green | Vitest `allowOnly` false in CI; Mocha v12 `--forbid-only` in CI; Playwright `--forbid-only`; ESLint `no-focused-tests` | Test-ID diff with the base branch | [3][9][10] |
| Agent deletes tests or test files | Test count falls | CODEOWNERS on test paths; required code-owner review | Test-ID diff from JUnit or JSON. Empty-run defaults catch only zero tests (nextest exit 4, pytest exit 5, Gradle 9) | [6][11][12][13] |
| Agent turns a failure into `xfail` | pytest JUnit shows `<skipped type="pytest.xfail">`, so it looks like a skip | `strict = true` (includes `strict_xfail`) so unexpected passes fail | Count xfail markers; diff with base | [1][14] |
| Agent adds retries to hide flakiness | Run passes; flakiness hidden | Fail on flaky: nextest `flaky-result = "fail"`, Playwright `--fail-on-flaky-tests`, Gradle `failOnPassedAfterRetry` | Diff retry settings: nextest `retries`, `jest.retryTimes`, Vitest `retry`, pytest `--reruns` and `@pytest.mark.flaky`, Gradle `retry {}`, Bazel `flaky`/`--flaky_test_attempts`, Playwright `retries`. Parse Bazel BEP for `FLAKY`. For gotestsum, find test names with both a failed and a passed testcase | [15][16][17][18][19][20] |
| Agent allows empty runs (`--passWithNoTests`, `--pass-with-no-tests`, `--no-tests=pass`, `failOnNoDiscoveredTests = false`) | Green run with no tests | Defaults already fail; keep these flags out of the gate config | Grep config and CI files for these flags; check test count > 0 | [3][9][10][12][13] |
| Agent edits CI config, required checks or the gate job (for example an `if:` condition or a path filter) | A required job reports `skipped` or `neutral`, which still satisfies GitHub | CODEOWNERS on `.github/`; ruleset-required workflow from a central repo; expected-source app on required checks; one always-run aggregate job | Diff `.github/workflows`; Scorecard Branch-Protection; audit ruleset changes | [21][22][23][24] |
| Agent spoofs a status | Any writer can set a status | Require an expected source app for each required check | Check the reporting app in the checks API | [22] |
| Merge queue lets failing PRs through | PRs merge after a failed check | Keep "Only merge non-failing pull requests" on | Read the setting via API | [25] |
| The gate uses selection (affected, changed) and misses a regression | Green PR, red main | Selection only in the fast loop; full suite in the merge queue; Turbo treats a shallow clone as "all changed" | Scheduled full runs; compare selected vs full | [26][27][28] |
| Stale or wrong test cache | Cached pass despite a real change | Go caches only cacheable flags and tracks files and env vars, but misses cgo C libraries; Bazel misses tools outside the workspace and leaked env vars | Scheduled uncached runs (`-count=1`, `--cache_test_results=no`, `--rerun`, `--force`); `GODEBUG=gocachetest=1` | [29][30][31] |
| Cache poisoning (untrusted run writes a cache a trusted run reads) | Bad artifacts restored as real output | GitHub: only trusted triggers write the default branch's cache. Bazel: only CI writes; developers read-only. Turborepo: signed artifacts. Nx: read-only tokens on PR branches (vendor; CVE-2025-36852 "CREEP") | zizmor `cache-poisoning` audit | [30][32][33][34][35] |
| Non-hermetic step (network, unpinned tool, `latest` image, env leak) | Different results across runs or machines | Bazel test encyclopedia rules; Pants hermetic test env; mise/aqua checksums; devcontainer frozen lockfile; Nix flakes; `--lockfile_mode=error` | zizmor `unpinned-images`, `unpinned-tools`; build twice and diff (diffoscope, reprotest) | [36][37][38][39][40][41][42][43] |
| Moved tags or compromised actions | Workflow runs code nobody reviewed | `actions.lock` with the Require lockfile policy; SHA-pinning policy; Dependabot or Renovate update PRs | zizmor `unpinned-uses`, `impostor-commit`; `pinact run --check` | [44][45][46][47] |
| Test-order dependence hidden by a fixed order | Passes in CI, fails when reordered | Random order: Go `-shuffle on`, pytest-randomly, Vitest `--sequence.shuffle.tests`, Jest `--randomize` | Rerun with the printed seed | [29][48][49][50] |

Sources:
1. pytest skipping and JUnit writer (table 1.4 sources 3, 5)
2. test2json (table 1.2 source 2)
3. eslint-plugin-jest, @vitest/eslint-plugin, Mocha (table 1.3 sources 11, 14, 15)
4. Clippy changelog (table 1.5 source 13)
5. Jest Configuration (table 1.3 source 8)
6. nextest JUnit and running (table 1.5 sources 3, 6)
7. Swift Testing JSON ABI (table 1.6 source 2)
8. JUnit conditional execution (table 1.7 source 9)
9. Vitest allowOnly, passWithNoTests (table 1.3 source 2)
10. Playwright CLI (table 1.3 source 10)
11. GitHub about code owners (table 1.8 source 4)
12. pytest exit codes (table 1.4 source 2)
13. Gradle 9 upgrade notes (table 1.7 source 3)
14. pytest reference `strict` (table 1.4 source 4)
15. nextest retries (table 1.5 source 2)
16. Playwright retries (table 1.3 source 10)
17. test-retry README (table 1.7 source 7)
18. Bazel user manual; BEP proto (table 1.1 sources 3, 6)
19. gotestsum source (table 1.2 source 4)
20. pytest-rerunfailures README (table 1.4 source 9)
21. GitHub about protected branches (table 1.8 source 1)
22. GitHub rules for rulesets (table 1.8 source 2)
23. Scorecard checks (table 1.8 source 14)
24. GitHub about code owners (table 1.8 source 4)
25. GitHub merge queue (table 1.8 source 3)
26. Turborepo run reference (table 1.3 source 13)
27. Develocity PTS (table 1.7 source 10)
28. Nx affected (table 1.3 source 12)
29. `go help test`, `go help cache` (table 1.2 source 1)
30. Bazel remote caching (table 1.1 source 7)
31. Bazel user manual (table 1.1 source 3)
32. GitHub dependency caching (table 1.8 source 8)
33. Turborepo remote caching (table 1.3 source 13)
34. Nx remote cache security (table 1.3 source 12)
35. zizmor audits (table 1.8 source 10)
36. Bazel test encyclopedia (table 1.1 source 8)
37. Pants test goal (table 1.1 source 11)
38. mise lockfile (table 1.1 source 14)
39. aqua checksum (table 1.1 source 15)
40. Dev container lockfile and CLI (table 1.1 source 13)
41. Nix flakes (table 1.1 source 12)
42. Bazel lockfile (table 1.1 source 2)
43. diffoscope, reprotest (table 1.1 sources 22, 23)
44. GitHub workflow lockfiles and control workflow execution (table 1.8 source 5)
45. GitHub secure use (table 1.8 source 7)
46. pinact (table 1.8 source 11)
47. Dependabot caveats; Renovate preset (table 1.8 sources 9, 13)
48. pytest-randomly (table 1.4 source 10)
49. Vitest CLI (table 1.3 source 3)
50. Jest CLI (table 1.3 source 8)

---

## 4. Gaps

- **Speed numbers are thin and mostly from vendors.** Found: nextest's own benchmark (1.37× to 3.38×, measured with Rust 1.66), Vitest's "order of magnitude" for "some ports", Nx Cloud's "up to 3×", Develocity's "over 99%" calibration, and Meta's production result (half the test cost). No neutral numbers found for Go test-cache savings, remote-cache hit rates (Bazel, Turborepo, Nx), pytest-xdist speedups, or Vitest against Jest.
- **How some runners record a pass after retry is not documented.** gotestsum (source-read only). pytest-rerunfailures in JUnit (not documented, not checked). Jest JSON (no documented field). Vitest JSON and JUnit (flaky only in the reporter API). xcodebuild results (only the WWDC demo).
- **Xcode result schema.** The `xcresulttool` man page came from a third-party mirror of unknown Xcode version. The JSON status values for repeated tests were not checked.
- **Swift toolchain pinning** (for example swiftly or a `.swift-version` file) was not researched. SwiftPM's `--maximum-repetitions` and `--repeat-until` were seen only on the main branch.
- **Nix.** Flakes are still experimental upstream. CI flags that refuse lockfile updates were not checked, and Determinate Nix's status was not checked.
- **Dev containers.** The spec and the CLI README name the lockfile differently (`devcontainer-lock.json` vs `.devcontainer-lock.json`). Image pinning by digest is not covered in the pages read.
- **Buck2 and Pants flaky handling.** Buck2's open-source runner has no documented retries. Pants documents retries but not how flaky passes are reported.
- **GitHub workflow lockfiles are new** (GA 2026-10-28). They do not cover reusable workflows, GHES is not mentioned, and third-party write-ups disagree on the `gh actions-lock` version. The GitHub API showed no SHA-pinning-policy launch date; I did not look it up.
- **Not covered:** commercial flaky-test services (Trunk, BuildPulse, Datadog, Buildkite Test Engine), Buildkite and CircleCI gates, Node toolchain pinning beyond mise (Corepack), Kotest, Maven Surefire reruns (only referenced by Gradle's docs), and `step-security/harden-runner` (only its repo metadata was read: v2.24.0, 2026-12-02, Apache-2.0).
- **Not read in detail:** the Nx and Turborepo JSON output schemas, the jest-junit README, and the install pages for act, actionlint and pinact.
- **Earthly** is unmaintained. I did not evaluate the EarthBuild fork beyond its release metadata.
