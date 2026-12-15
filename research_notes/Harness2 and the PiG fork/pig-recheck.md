# PiG re-checked on 2026-12-11, against DESIGN-COMPUTE §7.3

After this note, the owner dropped PiG from the enclave image (CO-117, "Drop PiG"): enclaves ship no PiG, and PiG stays only the source of the Harness's Pi 1.5.0 goldens. What follows describes PiG as read, for the fork question, which the owner answered with sidecar's own Harness.

## Scope and method

- **What was read.** A blobless clone of `https://github.com/MichaelKinsy/PiG`, which now redirects to `https://github.com/Pi-in-Go/PiG`.
  - `main` is at `69c7e798de1040652e9f78d56595c78b7b0b42a9`, committed 2026-12-11T07:21:07-07:00: "Merge pull request #658 from Pi-in-Go/release/0.9.5". It is tagged `v0.9.5`.
  - I compared it with `40b509fbdf108c21ad95ce0d8e0108586dc8c5ae` (2026-11-18), the commit DESIGN-COMPUTE.md §7.3 cites.
- **Constraints.** I only read files. Nothing was built, run or tested.
- **My own counts.** Everything marked "measured" is mine:
  - `git ls-files` and `wc -l` for sizes;
  - `git log` and `git diff` for history;
  - a static import-closure script, `tools/goclosure.py`, with `tools/goclosure_js_files.py` for the js file list, both run with `python3 -I`. It reads `import` blocks and `//go:build` lines only and follows in-module imports, so it over-approximates.
- **Fetched.** The GitHub REST API (anonymous) and the Go module proxy, 2026-12-11 between about 16:10 and 16:30 UTC.
- **Where things are.**
  - Downloads: a clone of PiG, a treeless clone of upstream Pi and the API's JSON, kept with the research, outside the repository.
  - The 2026-11-23 baseline is research_notes/Compute extension building blocks/pig_harness.md.

Links below point at `69c7e798`, so their line numbers stay stable.

## The five §7.3 findings, then and now

| §7.3 finding, as of 40b509fb (2026-11-18) | At 69c7e798 (2026-12-11) | Still holds? |
|---|---|---|
| About 1.04M lines of non-test Go in 3,990 files. One release was retracted for passing Go's module size limit. A headless embed is 30–37 MB. | 1,227,572 lines in 4,647 files (+17.5%). The headless-embed ceilings are 30.4 MB stripped and 36.4 MB default on linux/amd64. `pig` is 64.0 MB. The module zips to 53.3 MB. | Yes, and it is larger |
| `agent` + `ai` do not compile for `GOOS=js` or `wasip1`. | Unchanged: the same unix- and windows-only files. Statically, 3 files included under `js` import `golang.org/x/sys/unix`. | Yes |
| Importing `agent` rewrites `http.DefaultTransport`'s TLS settings in an `init()`, and the registries are package globals. | Unchanged: the same `init()`, imported by `agent` and `ai`. The package-global state remains. | Yes |
| Built-in tools shell out to bash, `rg` and `fd`, and their file operations cannot be replaced from outside the module. | Unchanged: `exec` of the shell, `rg` and `fd`. The public tool constructors still take `internal/` option types. | Yes |
| Pre-stable. v0.5.3 and v0.7.0 broke its Go API. One author wrote 210 of the last 227 commits. | Still "pre-stable 0.x". v0.8.0, v0.9.0 and v0.9.5 each break APIs, and v0.9.5 changes the module path. 99.3% of non-merge commits since 40b509fb come from one author. | Yes, and more strongly |

Each row is detailed below.

## 1. Size

- **Non-test Go (measured).**
  - At 69c7e798: 4,647 files, 1,227,572 lines.
  - At 40b509fb: 3,990 files, 1,044,460 lines (pig_harness.md).
  - That is +183,112 lines (+17.5%) in 23 days.
- **Test Go (measured).** 11,354 files and 1,802,079 lines, against 9,028 files and 1,408,385 lines.
- **Other measured totals.** 27,407 tracked files. A 510 MB working tree, against 432 MB before.
- **Non-test lines by top-level directory (measured):**

  | Directory | Lines |
  |---|---|
  | `internal` | 224,207 |
  | `coding` | 181,317 |
  | `chord` | 144,128 |
  | `durable` | 122,670 |
  | `ai` | 109,057 |
  | `test` | 103,017 |
  | `third_party` | 99,526 (new) |
  | `tui` | 66,362 |
  | `extensions` | 58,824 |
  | `automation` | 33,679 |
  | `env` | 14,428 |
  | `bench` | 12,218 |
  | `mcp` | 10,898 |
  | `schema` | 9,971 |
  | `piglets` | 9,691 |
  | `agent` | 9,426 (30 files) |
  | `codemode` | 8,397 |

- **New vendored forks in `third_party/` (measured).**
  - awssdk: 67,616 lines.
  - goldmark: 8,629 lines.
  - sqlite: 8,556 lines.
  - collate: 7,448 lines.
  - jsonschema: 5,606 lines.
  - semver: 1,671 lines.
  - pi-packs: assets.
  - [third_party/](https://github.com/Pi-in-Go/PiG/tree/69c7e798de1040652e9f78d56595c78b7b0b42a9/third_party)
- **Minimal fork: `agent` and `ai` with everything they import (static closure, measured).**
  - Under every build tag: 53 in-module packages (47 of them `internal/...`), 570 files, 147,954 lines.
  - Under `GOOS=linux`: 52 packages, 513 files, 144,797 lines.
  - The `coding` SDK's closure: 148 packages (109 internal), 1,993 files, 540,307 lines.
- **Binary sizes (PiG's own gates).**
  - The headless-embed ceilings in [automation/perf/ratchet.toml:262-269](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/automation/perf/ratchet.toml#L262-L269) apply to `examples/headless`: the session API, MCP and one provider, built "stripped as released".

    | Build | linux/amd64 | darwin/arm64 |
    |---|---|---|
    | default | 36,413,440 B | 34,816,000 B |
    | stripped (every strip tag except `pig_strip_mcp`) | 30,380,032 B | 28,852,224 B |

  - `pig` itself: 63,987,712 B on linux/amd64 ([ratchet.toml:240](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/automation/perf/ratchet.toml#L240)).
  - The SDK docs: "On linux/amd64 at v0.8.0 … this is 35.7 MB (35,709,088 bytes), against 63.0 MB (63,008,928 bytes) for the `pig` binary" ([docs/site/docs/sdk.md:388](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/docs/site/docs/sdk.md#L388)).
  - The v0.8.0 release notes say `pig` shrank about 6.2 MB from v0.7.0 ([v0.8.0 notes](https://github.com/Pi-in-Go/PiG/releases/tag/v0.8.0), "Size and speed").
- **Module download.**
  - Proxy zip sizes: v0.7.0 68,211,321 B; v0.8.0 52,526,349 B; v0.9.0 52,743,518 B; v0.9.5 53,277,593 B ([proxy list](https://proxy.golang.org/github.com/!pi-in-!go/!pi!g/@v/list)).
  - `retract v0.5.0` remains, with the comment "its module source is larger than the Go module size limit" ([go.mod:5-6](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/go.mod#L5-L6)).
- **Module graph.**
  - PiG's go.mod has 240 require lines (38 direct, 202 indirect) and 6 `tool` lines (measured).
  - sidecar's go.mod has 87 require lines (37 direct).
  - PiG pins exactly one toolchain, `toolchain go1.27.5`: "Equal to .go-version, the one Go pin. make compliance and TestGoVersionPolicy reject any other version" ([go.mod:8-9](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/go.mod#L8-L9)).
  - sidecar declares `go 1.27.4`.

## 2. Commits and releases since 40b509fb

- **Commits (measured).**
  - 9,728 commits on `main` were not in 40b509fb (`git rev-list 40b509fb..69c7e798`). 7,814 of them are not merges, and 1,084 lie on the first-parent line.
  - Most were written Nov 1–17 on parallel release and pin-bump branches that merged after 40b509fb. For example, `57f480c28` (2026-11-18) "Merge batch4-next … into the follow chain" brought in 893 commits.
  - By author date, 1,537 commits (1,246 non-merge) were written on or after 2026-11-18. That is about 53 non-merge commits a day.
- **Code churn (measured).**
  - Non-test Go, `git diff 40b509fb 69c7e798`: 3,478 files changed, +256,596 / −73,484 lines.
  - That is 75% of today's non-test Go files.
  - About 5,400 to 6,500 of those lines are the module-path change in imports.
- **Churn in the two packages a minimal fork would keep (measured).**
  - `ai/` (non-test): 214 files, +24,852 / −13,465.
  - `agent/` (non-test): 26 files, +579 / −162.
- **Releases (tags).** [Releases](https://github.com/Pi-in-Go/PiG/releases); the tag dates are from git.

  | Release | Tag date | GitHub release | Pi it pins |
  |---|---|---|---|
  | v0.8.0 | 2026-11-24 | published 2026-11-25T18:43Z | Pi 1.6.0 (`faac5858`) |
  | v0.9.0 | 2026-11-29 | published 2026-11-29T18:15Z | Pi 1.7.0 (`fb0fe823`) |
  | v0.9.5 | 2026-12-11, on 69c7e798 | not published as of 16:25Z | Pi 1.9.0 |

  - v0.9.5 is already on the module proxy, timestamped 2026-12-11T14:21:07Z ([@latest](https://proxy.golang.org/github.com/!pi-in-!go/!pi!g/@latest)).
  - Its CHANGELOG heading reads "## [0.9.5] - 2026-12-03" ([CHANGELOG.md:11](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/CHANGELOG.md#L11)).
  - 0.9.5's Pi 1.9.0 pin is `ref=v1.9.0`, `commit=1a6ac0bd…` ([.upstream/pin:7-8](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/.upstream/pin#L7-L8)).
- **Fix volume.**
  - The bug ledger ([docs/bug-ledger.json](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/docs/bug-ledger.json)) holds 2,610 entries: 725 fixed in 0.8.0, 54 in 0.9.0, 16 in 0.9.5, and 550 "Unreleased".
  - By class: 2,431 `own`, 94 `pi-port`, 85 `ahead-of-pi`.
  - The v0.8.0 notes count "1,036 bug-fix ledger entries: 977 PiG defects, 44 Pi defects PiG fixed first and 15 Pi fixes ported".
- **GitHub, 2026-12-11.** 961 stars, 83 forks, 6 watchers, and 45 open issues plus PRs. The repository was created on 2026-09-17 ([repo API](https://api.github.com/repos/Pi-in-Go/PiG)).

## 3. Contributors

- **All history (measured).** 20 distinct author names. Michael Kinsy wrote 14,329 commits; the next is Dávid Balatoni with 50.
- **GitHub's contributor list.** 22 entries including anonymous ones. Under the login MichaelKinsy: 14,315 ([contributors API](https://api.github.com/repos/Pi-in-Go/PiG/contributors?anon=1)).
- **Since 40b509fb, non-merge (measured).** 4 authors: Michael Kinsy 7,763 of 7,814 (99.3%), Balatoni 45, Kappen 5, Boranna 1.
- **Written on or after 2026-11-18.** Kinsy 1,244 of 1,246.
- **Pull requests (GitHub search, 2026-12-11).**
  - Merged: 268 by the creator, 23 by other people and 6 by dependabot.
  - Closed without merge: 32 by other people and 54 by dependabot.
  - Since 2026-11-18, PRs not by the creator: 2 merged, 16 closed without merge, bots included.
  - CONTRIBUTING says a maintainer may land outside work in their own commit with a `Co-authored-by:` trailer ([.github/CONTRIBUTING.md:97, 146](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/.github/CONTRIBUTING.md#L97)), so "closed" overstates rejection.
- **Maintainers.** The core committee lists the creator as "Creator, maintainer, release authority, and security-response owner", plus five maintainers ([docs/project/MAINTAINERS.md](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/docs/project/MAINTAINERS.md)).
- **The repository moved** to the `Pi-in-Go` organization, homepage pi-in-go.dev ([repo API](https://api.github.com/repos/Pi-in-Go/PiG)).

## 4. API breaks since 40b509fb

Each release has an "Upgrading" section that opens: "Every breaking change and removal from <previous> is listed below."

- **v0.8.0** ([notes](https://github.com/Pi-in-Go/PiG/releases/tag/v0.8.0)):
  - Building now requires Go 1.27, for `encoding/json/v2`.
  - The extension wire rejects a bare `provider/id` in `setModel`. `ctx.SetModel` now takes a model object.
  - `coding.BuildModel` fails for unlisted ids, and `coding.ResolveModelScope` is removed.
  - `waitForIdle` is allowed only inside commands.
  - `context_edit` drafts need an explicit `replacement: null`.
  - Extension SDK types are no longer comparable.
  - `extension.NativeProvider.ResolveAuth` has a new signature.
  - TUI `Render` returns borrowed slices.
  - Chord v1 (`chord/host`) is removed, and Chord sessions are renamed to sign-ins.
  - `pig --version` now prints Pi's version.
- **v0.9.0** ([notes](https://github.com/Pi-in-Go/PiG/releases/tag/v0.9.0)):
  - Install telemetry is removed across the SDKs.
  - `chord/sync` writer epochs are removed.
  - Chord v1 `variants` are removed.
  - Tagged unions arrive in `chord/nextnode` and `durable`; for example, `harness.CompactionDecision.Decline` becomes `Kind == CompactionDecline`.
  - `SubmitIn` is renamed `Admit`.
- **v0.9.5** ([CHANGELOG.md:13-16](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/CHANGELOG.md#L13-L16)):
  - The quote: "Cut over the Go module path, repository URLs, and container image references from `github.com/MichaelKinsy/PiG` to `github.com/Pi-in-Go/PiG`". So every import path changes.
  - Proxy check: v0.9.0's go.mod still declares `module github.com/MichaelKinsy/PiG`, and v0.9.5's declares `module github.com/Pi-in-Go/PiG` ([v0.9.0.mod](https://proxy.golang.org/github.com/!michael!kinsy/!pi!g/@v/v0.9.0.mod), [v0.9.5.mod](https://proxy.golang.org/github.com/!pi-in-!go/!pi!g/@v/v0.9.5.mod)).
  - Also: "`tui.FuzzyFilter` now accepts an optional trailing `getPenalty` … function-value references must update their signature."
  - A new `pig doctor --fix` migrates Go extensions to the new SDK path.
- **Stability statements, unchanged:**
  - "PiG is a pre-stable 0.x release." ([README.md:27](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/README.md#L27))
  - "Pin an exact release or commit when you embed it. Do not assume API stability before the first public release." ([docs/site/docs/sdk.md:13](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/docs/site/docs/sdk.md#L13))
  - No 1.0 timeline was found. RELEASING.md says only that "PiG uses semantic versions".
- **Effect on sidecar's own pin.**
  - sidecar pins PiG v0.7.0 under the old path: `third_party/pig/URNETWORK.md`, `dependencies.yml:209-211` and `NOTICE:42-49`.
  - Moving to v0.9.5 means a new module path, as well as Pi 1.9.0's formats.

## 5. The blockers, one by one

### 5a. Size: holds, and it is larger

See section 1. Its consequences for sidecar's budgets are in fork-options.md.

### 5b. No js or wasip1 build: holds

- **Two functions exist only in unix and windows files.**
  - `authFileRevision` is defined only in [ai/auth_revision_unix.go:17](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/ai/auth_revision_unix.go#L17) (`//go:build unix`) and `ai/auth_revision_windows.go:36`.
  - It is called from untagged files: [ai/auth_reload.go:56, 65](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/ai/auth_reload.go#L56) and [ai/auth_store.go:302](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/ai/auth_store.go#L302).
  - `piUserAgentRelease` is likewise only in `ai/user_agent_unix.go:9` and `ai/user_agent_windows.go:13`. It is referenced at [ai/user_agent.go:35](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/ai/user_agent.go#L35).
- **Files a js build would include that import `golang.org/x/sys/unix`** (static scan under `GOOS=js`; that package has no js files). All three are `//go:build !windows`, so a js build includes them:
  - [internal/realpath/realpath_other.go:13](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/internal/realpath/realpath_other.go#L13);
  - [internal/nodefs/access_other.go:5](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/internal/nodefs/access_other.go#L5);
  - `internal/nodefs/exists_other.go:5`.
- **`syscall`.** 8 packages in the js closure import it (static). Whether each compiles on js is unknown without a build.
- **No js or wasip1 path for the agent runtime.** A repository-wide grep finds js and wasip1 build tags only under `durable/core` (`corewasm`, the TinyGo runtime) and in vendored goldmark. None are in `agent`, `ai`, `internal` or `coding`.

### 5c. The `init()` that rewrites `http.DefaultTransport`: holds

- **The code.**
  - [internal/tlsdistrust/tlsdistrust.go:156-168](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/internal/tlsdistrust/tlsdistrust.go#L156-L168): "init hardens http.DefaultTransport before any client of a program that links this package can use it."
  - It sets `TLSClientConfig` to `{MinVersion: TLS1.2, VerifyConnection: Verify}`, or else hardens the existing config.
- **Imported by:**
  - [agent/proxy.go:19](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/agent/proxy.go#L19), commented `// hardens http.DefaultClient (pig additive (D191))`;
  - [ai/http_transport.go:19](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/ai/http_transport.go#L19).
- **Package globals remain.**
  - `agent.SetDefaultStreamFn` ([agent/stream_fn.go:19](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/agent/stream_fn.go#L19)).
  - `ai.ConfigureHTTPDispatcher`, which "updates the package-global idle timeout" ([ai/http_transport.go:85-88](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/ai/http_transport.go#L85-L88)).
  - `compatRegistry` and `imageModelRegistry`.
  - 11 `init()` functions in `ai/` (measured).

### 5d. Built-in tools shell out, with no outside seam: holds

- **Shell-outs.**
  - bash runs `exec.Command(shell.Path, args...)` ([internal/codingagent/tools/bash_operations.go:153](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/internal/codingagent/tools/bash_operations.go#L153)).
  - grep runs `rg` ([grep.go:120, 310](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/internal/codingagent/tools/grep.go#L310)).
  - find runs `fd` ([find.go:116, 138](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/internal/codingagent/tools/find.go#L138)).
- **No outside seam.** The public `coding.Create{Edit,Find,Grep,Ls,PowerShell,Read,Write}ToolDefinition` constructors still take `*tools.XxxToolOptions` from `github.com/Pi-in-Go/PiG/internal/codingagent/tools` ([coding/tool_definitions.go:10, 24-56](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/coding/tool_definitions.go#L24-L56)). Go's `internal` rule keeps code outside the module from building those options.
- **Upstream Pi's own guidance.** Pi 1.5.1 says that to search a remote system, you override grep's `execute()` ([Pi v1.5.1 notes](https://github.com/earendil-works/pi/releases/tag/v1.5.1), "Breaking Changes").

### 5e. Pre-stable, with breaking changes and one dominant author: holds

See sections 3 and 4.

## 6. License

- **PiG.** MIT, "Copyright Michael Kinsy" ([LICENSE](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/LICENSE)).
- **NOTICE** ([NOTICE](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/NOTICE), 73 lines):
  - It carries Pi's MIT notice, "Copyright (c) 2025 Mario Zechner".
  - It says "PiG is not an official release of the upstream Pi project".
  - It lists about 40 embedded third-party components under MIT, BSD-3-Clause, ISC, BlueOak-1.0.0 and Apache-2.0. Two of the Apache-2.0 ones are `lovely-mermaid` and `@silvia-odwyer/photon-node`.
  - It points to `THIRD_PARTY_NOTICES.md` and a per-release SPDX SBOM.
- **Vendored `third_party/` licenses:**

  | Component | License |
  |---|---|
  | awssdk | Apache-2.0, with its own NOTICE |
  | jsonschema | Apache-2.0 |
  | goldmark | MIT |
  | collate | BSD-3-Clause, the Go Authors |
  | sqlite | BSD-style |
  | semver | MIT-style |
  | pi-packs | MIT, "Copyright (c) 2026 Earendil Inc." |

- **Upstream Pi.** MIT ([repo API](https://api.github.com/repos/earendil-works/pi)).
- **Harness² (for comparison).** Apache-2.0, authored by "Google LLC" ([pyproject.toml](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/pyproject.toml)).
- **Contributions to PiG** need a DCO `Signed-off-by` ([.github/CONTRIBUTING.md:21-29](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/.github/CONTRIBUTING.md#L21)).

## 7. Upstream Pi's release pace, which a fork would track through PiG

- **Releases since v1.5.0** ([releases API](https://api.github.com/repos/earendil-works/pi/releases)):

  | Release | Date |
  |---|---|
  | v1.5.0 | 2026-11-02 |
  | v1.5.1 | 11-09 |
  | v1.5.2 | 11-10 |
  | v1.6.0 | 11-20 |
  | v1.6.1 | 11-25 |
  | v1.7.0 | 11-27 |
  | v1.8.0 | 12-03 |
  | v1.9.0 | 12-09 |
  | v1.9.1 | 12-10 |

  - That is 8 releases in 38 days. Minor releases now come about weekly.
  - v1.0.0 shipped on 2026-10-01, so 1.0 → 1.9 took 70 days.
- **Breaking-change sections.** v1.5.1, v1.6.0, v1.6.1, v1.7.0 and v1.8.0 each open with "### Breaking Changes". Examples:
  - grep's `readFile` is no longer called for context lines (1.5.1);
  - `render()` returns `readonly string[]` (1.6.0);
  - `showCacheMissNotices` is replaced (1.6.1);
  - install telemetry is removed (1.7.0);
  - `getShellConfig()` gains `commandTransport: "env"`, and `SessionManager.open` changes its session directory (1.8.0).
- **Commits** (treeless clone, measured; [compare](https://github.com/earendil-works/pi/compare/v1.5.0...v1.9.1)):
  - v1.5.0..v1.9.1: 4,697 commits (4,428 non-merge).
  - v1.5.0..main on 2026-12-11: 4,841 (4,572 non-merge), by 41 authors. Mario Zechner wrote 3,384 of them.
  - For contrast, v1.0.0..v1.5.0 had 672.
  - Non-merge commits by month: Oct 681, Nov 2,107, Dec 1–11 2,486.
- **GitHub, 2026-12-11.** 126,754 stars, 16,430 forks, 328 open issues plus PRs.
- **How fast PiG follows** (PiG pin against Pi's release date):

  | PiG release | Pi pinned | Pi released | Lag |
  |---|---|---|---|
  | 0.8.0 (11-24) | 1.6.0 | 11-20 | about 4 days |
  | 0.9.0 (11-29) | 1.7.0 | 11-27 | 2 days |
  | 0.9.5 (12-11) | 1.9.0 | 12-09 | 2 days |

  A fork of PiG takes on this weekly port.
- **The formats sidecar reuses barely moved.**
  - PiG's RPC doc now says "The protocol is the RPC protocol of Pi 1.9.0" (it said 1.5.0 at 40b509fb). Its diff since 40b509fb is +55/−6, almost all of it PiG's own `--listen` multi-session mode (D232) ([docs/site/docs/rpc.md:3](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/docs/site/docs/rpc.md#L3)).
  - session-format.md changed +3/−1 and still says "The current upstream Session schema version is 3" ([session-format.md:29](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/docs/site/docs/session-format.md#L29)).
  - json.md changed +3/−1.
  - This is a doc-level check only. sidecar's goldens still need the re-check at M11 and M14 that `third_party/pig/URNETWORK.md` plans.

## 8. New since 40b509fb, and what it means for "fork or not"

- **PiG now asks for derivative harnesses to be built without a fork.**
  - CONTRIBUTING.md's principles say: "Keep Stock PiG product-neutral. Put product behavior in an extension or explicitly selected Piglet." ([.github/CONTRIBUTING.md:11-19](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/.github/CONTRIBUTING.md#L11-L19))
  - The Piglets doc says: "A Piglet is configuration source. It is not a Package and it is not a separate fork of PiG." It also says this boundary "lets a team define several agent applications without creating several PiG forks." ([docs/site/docs/piglets.md:5, 44](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/docs/site/docs/piglets.md))
  - D664, approved 2026-11-29, adds "strictly additive host capabilities for derivative harnesses such as `oh-my-pig`", so that "Derivative Piglets … need these inert host seams without forking PiG core" ([docs/additive-features.md:2546](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/docs/additive-features.md#L2546)).
- **PiG's "recursive child sessions" are not recursive harness improvement.** D664's "Recursive child sessions (`depth > 1`): `DefaultMaxChildSessionDepth = 8`" are nested sub-agent sessions. Harness²'s recursion edits the harness itself; these do not. sidecar already has its own sub-agents with a depth limit (DESIGN-COMPUTE §7.9).
- **Additive features need the PiG owner's approval.** "only the owner approves a changed text (`make divergence-approve ID=D<N>`)" ([docs/additive-features.md:19](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/docs/additive-features.md#L19)).
- **Only the newest release gets security fixes.** "The latest released version receives security fixes. The `main` branch is development code. Older releases can require an upgrade to receive a fix." ([.github/SECURITY.md:9](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/.github/SECURITY.md#L9))
  - sidecar's enclave pin, v0.7.0, is three releases behind.
  - No GitHub security advisories are published ([advisories API](https://api.github.com/repos/Pi-in-Go/PiG/security-advisories)).
  - The 0.8.0 CHANGELOG names 16 Go vulnerability IDs. Among them: GO-2026-6278 (gorilla/websocket), GO-2026-6865 (klauspost/compress zstd panic), GO-2026-6848 to 6858 (cgo flag injection) and GO-2026-6859 (net/http).
  - Bug-ledger entries whose text matches security keywords (credential, TLS, inject, traversal, permission and so on), fixed since 0.7.0: 66. This is a rough keyword count and an upper bound.
- **PiG still marks no untrusted text.** Nothing found changes DESIGN-COMPUTE §7.10's "since PiG marks no untrusted text, only the person's origin drives it". I found no taint or untrusted-input marking in PiG's agent loop. This is a reading of the code, not a proof.

## Unknowns

- **Builds.** I ran none, so I do not know:
  - how many more files a `GOOS=js` build would reject beyond the static list;
  - what PiG would add, incrementally, to a binary that already links sidecar. Overlap in the Go runtime, `net/http` and crypto would reduce it.
- **Dates.** The 0.9.5 CHANGELOG date (12-03) and the tag and proxy date (12-11) differ. Its GitHub release was not published when checked.
- **What the counts mean.**
  - The "commits since 40b509fb" figure depends on the definition. I give reachability, non-merge, first-parent and authored-after-11-18 counts.
  - External PR outcomes from search counts do not show which closed PRs were landed by maintainers in their own commits.
