# Installation, acceptance and distribution

<a id="r07"></a>

## R07 · Medium · Reinstalling the same Linux version can report success with the helper missing

DESIGN §17.11.1 and `build/all/build-ur.sh:117–119,157–159` put `ur-tun-helper` beside the executable. `mmm/ur.io/astro/public/app/install.sh:254–263,284–309` requires and compares only `ur` and `ur-engine` on Linux. It reuses the version directory without repairing other files. The subsequent helper install reads its sibling at `sidecar/cli/tun_helper_install_linux.go:262–268` and fails if it is missing.

**Reproduction.** The stock `TestInstallSucceeds` passes. Its Linux archive at `mmm/mmm/install_sh_test.go:368–375` omits the helper. My [fixture-only change](cases/reinstall.patch) added the helper to the locally signed archive, required it after the first install, removed just that file from the temporary target and repeated the same installation. Both sh and dash reported success with the file still missing on both simulated Linux targets (x86_64 and aarch64). No system directory was modified.

**Fix.** Check the required executable set for the selected release, including contents and executable mode, on fresh install and on reuse. Refuse a damaged immutable directory or repair it safely. Retain coverage for older manifests and active installations. Add a control where the helper is present but differs.

<a id="r08"></a>

## R08 · Medium · The T6 selector can succeed with no test results

DESIGN §§22.4 and 22.7 depend on recorded cell outcomes. In `tests/sidecar-main.sh:100–107`, validation splits on commas and shell whitespace. Lines 190–195 use comma-delimited membership on the original input. If no cell matches, the initial zero failure count becomes the exit code at line 244.

I used a new empty readable gate file and a new result file for each case and set `UR_ACCEPT_SIDECAR_GATE_READER=/bin/false` in a private environment. All selected cells should fail in this control.

| Value of `--cells` | Rows | Exit |
|---|---:|---:|
| `S5,S6` | 2 | 1 |
| `S5, S6` | 1 | 1 |
| `S5 S6` | 0 | 0 |
| `,` | 0 | 0 |
| `unknown` | 0 | 2 |

Parse once, reject empty and ambiguous selections, use the same normalized set for execution and check that every requested cell produces a result. Test both failing and passing gate readers. Specify how duplicates are handled.

<a id="r10"></a>

## R10 · Medium · The egress release recipe checks the wrong Python distribution

DESIGN-MCP §51.13 (line 428) and `factury/release/EGRESS.md:13–23,42,109–113` name `urnetwork-sdk`. The project's own registry map at `sdk/packaging/names.go:4–10` explicitly distinguishes that name and uses `urnetwork`. `sdk/python/pyproject.toml:5–17` names `urnetwork` and defines `urnetwork-egress`. Staging changes the version and leaves the project name intact (`sdk/packaging/package.go:198–211`). `sdk/egress/README.md:13` and `mmm/ur.io/react/src/data/mcpPage.js:133` use the latter package name.

Align the design and recipe with the project that the SDK builds. From a clean local wheelhouse install the documented project and version, compare its metadata with the staged artifact and run the packaged entry point. A source fallback at `sdk/egress/test-artifacts.sh:57–70` can pass even with the recipe wrong. The comparison concerns checked-in packaging inputs only. It makes no claim about live registry contents or ownership.

<a id="r11"></a>

## R11 · High for supervised use · The packed npm proxy stays running when the launcher is stopped

DESIGN-MCP §51.13 and AGENT-24 cover the npm path. I ran `sdk/egress/test-artifacts.sh` with `ONLY=npm` on Linux amd64, Node 22.23.3 and npm 10.9.9. The package tests passed. The local conformance test through `npx --no-install egress` reached shutdown after the HTTP and SOCKS5 requests and timed out 30 seconds after SIGTERM. The earlier process-level observation was a surviving Node child. The new run used a disposable PID and network namespace so processes and listeners were confined to the fixture. A supervisor reporting that its direct child has exited can leave proxy state behind.

**Control.** Changing only the launch instruction at `sdk/egress/test-artifacts.sh:44–54` to the installed `./node_modules/.bin/egress` passed all three npm conformance cases including fake-service removal. The handler in `sdk/egress/npm/egress.js:666–670` belongs to Node. The runner at `sdk/egress/conformance/main.go:127–149,264–280` signals only the launcher. An interactive foreground group signal can behave differently.

Document the direct entry point for supervised use. Ensure the fixture owns and cleans up the process group even on a deadline. Preserve a separate assertion for the launcher's behavior before forced cleanup. Verify that both listeners close, the child exits and exactly one removal reaches the fake service.

<a id="r18"></a>

## R18 · High for Linux ARM64 distribution · The consumer can require a library at its build path

`sdk/PACKAGEMANAGERS.md:142` promises relocatable targets. The two Linux builds in `sdk/cgo/Makefile:89–109` supply no ELF library name. `sdk/packaging/cnative.go:34–54` sets `IMPORTED_NO_SONAME`. That makes CMake use a search path and `-lURnetworkSdk`, but the Zig link still wrote the absolute path of the selected library into the executable's `DT_NEEDED` field. Moving the installation can therefore leave the loader looking for the original build directory.

**Evidence.** On Linux amd64 with Zig 0.15.2 and CMake 3.31.10, `go test -count=1 -run '^TestLinuxProgramAsksForTheLibraryByName$' .` in `sdk/packaging` failed both the archive and vcpkg subtests at `cnative_test.go:123–162`. They cross-link to `aarch64-linux-gnu.2.35`. I checked the link command and the executable's dynamic section in an independent small CMake consumer. Native GCC 13.3 recorded the bare name. Zig for ARM64 recorded the absolute path. This comparison changes both target and toolchain.

A second control held the ARM64 target and linker fixed. With a tiny Go 1.27.5 C-shared library and the SDK's Linux build flags, the same absolute dependency appeared. Adding `-extldflags=-Wl,-soname,libURnetworkSdk.so` to the Go linker flags gave the library a `DT_SONAME` and the consumer a bare `DT_NEEDED`. I did not inspect a published release or execute an ARM64 program.

**Fix and test.** Emit a stable SONAME on both Linux architectures. Check the real packaged library plus consumers built through both installation routes. Inspect dynamic dependencies, move the tree and start a consumer on the target without the original directory. Keep the existing C fixture representative of the packaged library.

<a id="r21"></a>

## R21 · High release dependency · Server and build select different source sets

DESIGN §4.8 requires one commit set. The server lock describes the canonical service build (`server/local/source-graph/lock.yml:1–11`). `build/README.md:175–205` anticipates differences until an owner re-pin. This is a tracked integration hold. Branch progress alone does not qualify the release.

I ran `TestSidecarPinsEqualBuildSubmodules` against an isolated Git snapshot with the exact build commit at `refs/heads/sidecar`. The comparison at `server/local/source-graph/build_pins_test.go:40–67` failed for ten of twelve common siblings. The adjacent control for a moved gitlink passed. Even the two matching entries point behind the source tips under review. The service build and the release builder can therefore use different dependency revisions. The nightly builder also has a separate selection rule. No test here establishes which code is running in any deployed service.

| Sibling | Server lock | Build gitlink | Agrees |
|---|---|---|---|
| connect | `e1d64ffbdfd0` | `8ad0f7284809` | No |
| quic-go | `1b15d05629cd` | `2b436dd40dbc` | No |
| sidecar | `627a269cd74e` | `627a269cd74e` | Yes |
| operator-core | `007253ea9029` | `007253ea9029` | Yes |
| glog | `6c0b43c96301` | `d7cc9172ec9b` | No |
| sdk | `27e5dc3aca4f` | `88336656818f` | No |
| proxy | `09b5aa9279c7` | `690f3d5fe7b6` | No |
| goidenticons | `6fad29428ad9` | `0d4dacb94773` | No |
| userwireguard | `a195364e1a82` | `48420fc0eae6` | No |
| warp | `84ac5d3b47d3` | `a149db06d9be` | No |
| sn | `601d9c02044e` | `ba464a218e8f` | No |
| gvisor | `3fa0507dfd4b` | `ea2498a59c73` | No |

Use the owner re-pin workflow with one clean candidate set. Check the lock and links again, build the service commands, release artifacts and examples from that set, and record its immutable SHAs with the runtime evidence. The review did not modify the pins.

<a id="r45"></a>

## R45 · Medium upgrade risk · Six template packages change without a version change

**Contract.** `sidecar/DESIGN-COMPUTE.md:19966–19982` (§41.22) requires a new template version for every file change. The installed version keeps working until the person reviews a diff and approves an update.

I checked both manifests and all twelve archives. Every archive hash, embedded template ID and version, and member digest matched its own manifest. Comparing the two snapshots shows that **all six use 1.0 in both sets**. Each has changed checks and installation instructions. The packages also change 13 existing payload files and add 13. This comparison excludes the inner `agentx.json` files.

| Template | Previous SHA-256 prefix | Current prefix | Changed | Added |
|---|---|---|---:|---:|
| ci-gate | `62c07a1` | `d774edb` | 2 | 0 |
| dead-code | `88b7e6e` | `c028b03` | 2 | 3 |
| evals | `a0b33cc` | `3d0b666` | 3 | 2 |
| guardrails | `f037804` | `4fcbaee` | 2 | 3 |
| mutation | `11750ad` | `d64e622` | 2 | 4 |
| properties | `5a7bce7` | `577c07c` | 2 | 1 |

Compare `sidecar/programtemplates/manifest.json:1` and its sibling archives at `160ad8e79664` and `ea684bb9f7c8` with `ecd9dbb83495` and `944dbe5ba4b1`. These are branch snapshots. I have no evidence that anyone installed the earlier set from a published release.

**Consequence for an existing installation.** `program_template_release.go:111–147,183–221` requires the current content to match or the bundled version to be newer for an intact prior definition when the ID still exists. Equal version numbers fail the newer check. A changed 1.0 can fail the recurring-run check at `program_template_recurring.go:65–71` while the page at `program_list.go:1039` receives no update offer. The ordinary offer test in `program_template_import_test.go:86–112` explicitly expects no offer for equal versions. Preserve the content and approval checks.

**Local upgrade exercise.** I ran the [snapshot comparison](cases/template-revision_test.go.txt) in the current Go package alongside `TestProgramTemplateUpdateOffer` and `TestProgramTemplatePinsInArchive`. For this case “current” means the first survey. Put the older `programtemplates/` directory under `/cases/oldpack/` or adjust that one fixture path. For five templates the old definition matched before replacing the bundle, kept its original selection, then failed the install check and received no offer. The Guardrails detail page also showed no update. The initial fixture set the model for the first agent only. Evals has two agents, so its initial mismatch is excluded from those five observations.

**Read cost.** Each call to `releaseTemplate` at `program_template_release.go:52–86` reads the entire set, checks the files and decodes the archives before searching for an ID. For a single Guardrails lookup the 30-iteration sample measured 2,295,914 bytes and 21,362 allocations per operation. Elapsed time was 129 ms per lookup under contention. Measure allocations on the release hardware before caching. Cache a validated immutable index per bundle and return an independent copy for each selection if this cost matters. A shared mutable definition would be wrong since lines 119–130 apply choices to it.

**Repair.** Have the release builder compare the previous distributed manifest by ID with the new one and require a higher version when the content changes. For any 1.0 already distributed, bump the version, retain the old installation and show the diff for fresh approval. Test each earlier installed definition on a later build, including a personal edit, a declined update and one approval followed by retry.

<a id="r50"></a>

## R50 · Medium test failure · The C++ answer check no longer sees generated definitions

The SDK generator run reported 100 passes, six skips and one failure. `sdk/cgo/gen/answer_shape_test.go:118–150` requires at least one callback and one direct call returning a JSON value and an error. Both matchers look for a literal `inline`. The generator writes `URNETWORK_SDK_INLINE` at `sdk/cgo/gen/hpp.go:615–622`. Its expansion depends on how the header is built. The test reads unprocessed source and stops at line 133 before checking direct calls.

In the checked-in `sdk/cgo/include/urnetwork_sdk.hpp`, the first matcher found zero callbacks and the second found zero eligible direct calls. Matching the definition marker exposed **340** callback bodies under the test's filter and **71** direct calls. All 71 use `parseResult`. Of the callbacks, 338 use `parseAnswer`. The other two at lines 136052 and 136065 carry a string named `answer_json`, consistent with `sdk/sidecar_support_message.go:52–53`. Treating the suffix as a type check will overcount by two.

A [test-only change to the two matchers](cases/answer-shape.patch) passed on newly generated output. Keep the nonempty assertions. Derive the expected typed callbacks from the generator's type information and assert that every expected name was checked. Exercise the malformed-answer contract in the compiled wrapper too. A matcher pass alone does not execute the calls.

<a id="r51"></a>

## R51 · Low · A local performance runner is checked into the tests branch

`tests/runner/perf/perf` is a new **9,078,306-byte** executable at `aabf8556fb37` relative to `c9e9188229a7`. It entered with `dcc065e`. Its Mach-O header and Go build metadata identify a Darwin ARM64 build of `urnetwork/tests/runner/perf` with Go 1.27.5 and `vcs.modified=true`. The recorded revision alone cannot reproduce its build inputs. `tests/TEST-PERF.md:62–63` already builds the runner into the preparation directory. I found no requirement there to use this checked-in copy. In a clean Linux snapshot of the module with its dependencies cached, `go build -mod=readonly -o <scratch-output> .` succeeded and produced an x86-64 ELF executable. That confirms a source build on one host. It does not reproduce the committed macOS binary or exercise a performance workload.

Remove that output from the branch and ignore the local output path, or publish a reproducibly built tool per target with its provenance if distribution is intended. Keep the documented build from source in the performance checks. This is a repository size and reproducibility issue. I did not execute the committed Mach-O.

The separate `sdk/cgo/cgo` executable is also Darwin ARM64, 43,827,458 bytes with `vcs.modified=true`. It is identical across all seven SDK snapshots and present at the comparison base. The older `warp/grafana/grafana` binary appears only on an ancestor. Do not generalize the cleanup to deliberately embedded objects such as `gvisor/runsc/checkpointgofer/checkpointgofer.go:20`.

<a id="r58"></a>

## R58 · Low · The recorded SN dependency patch no longer reproduces the import

**Scope.** `sn/scripts/check-release-source-freeze.sh:69–71` lists the local RPC module among the release inputs. Its `third_party/go-substrate-rpc-client/UPSTREAM.md:14–20,24–33` describes how to reproduce the original 212 files by reversing the recorded patch. This is a reproducibility check for a sibling dependency. I found no evidence this difference changes RPC behavior.

**Failure.** In a disposable copy, `git apply --check --reverse UPSTREAM.patch` fails on `go.mod:3`. The module now requests Go 1.27.5. The hunk at `UPSTREAM.patch:752–758` still treats `go 1.21` as unchanged context. The local files are intended to differ from upstream. The problem is the missing record of this change.

**Control.** The [one-hunk correction](cases/sn-source.patch) records the version change inside the patch. On the reviewed SN snapshot, check it with `git apply --check --unidiff-zero` from the SN root followed by the path to the example. The hunk ends at the change to preserve the next line, a single space in the nested patch. In another scratch copy, reversing the corrected patch passed every entry in `UPSTREAM.sha256`. Applying it forward again reproduced the entire local directory, including the module manifests. Keep the current Go requirement. Add a round trip in the import check alongside the existing module checks and correct the note describing the unchanged versions.
