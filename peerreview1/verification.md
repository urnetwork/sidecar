# Verification of the Sidecar fixes

Use the [fix register](../PEERREVIEW1.md) for the change and test results for each finding. The original review and its trials describe the earlier source sets. Test counts here come from overlapping selections and should not be added together.

## Source selection

The [candidate table](candidate.tsv) gives full Git object IDs for 23 repositories. The release build is `build e125dd2fde79`, the server lock is at `server 37729e9d9832`, and the pinned Sidecar implementation is `sidecar 97c58261224d`. The `sidecar` branch also contains this review. The build selects the code and tests at `97c58261224d`. Nightly builds select their sources separately.

The release script updated the server lock and the build submodules. A second run changed no file or commit. The server test compared all 12 shared revisions and rejected a deliberately moved gitlink. The 19 selected build links include the server and native clients. Web and OpenWrt retain the builder's existing revisions. The lock retains the existing main-line revision of quic-go. The table also covers the site, packaging recipe and tests repositories.

I compared all 98,342 files in the 20 repositories selected by `build e125dd2fde79` with their Git trees, including executable modes. No file was missing, changed or extra. The comparison excluded Git metadata and checked all 21 gitlinks in the build tree.

### Branch history

The [history table](integration-commits.tsv) records the 106 fix commits and 17 merges across 15 repositories. Five repositories already had a local `sidecar` branch. Ten received one from the upstream branch. The [fix register](fixes.tsv) records 131 links between findings and 114 distinct commits, including eight earlier commits. Each row of the [candidate table](candidate.tsv) has the full implementation ID.

The first fix follows `first_fix_parent`. The `integration_merge`, `followup_merge` and `pull_merge` columns pair 16 merges with their incoming second parents. The `tracking_source` column records the upstream tip pulled before publication. The last two columns identify Sidecar’s merge of the outbox test into the published review and the review commit it followed. All pushes preserved the existing history. I read back and verified all 15 remote tips. The other 14 branches point directly to the candidate revisions.

Five tracking branches advanced between source selections. Their 22 commits touched 26 paths across Sidecar, the SDK, Android, Apple and the site. I kept the newer changes and reran the affected checks. The SDK conflict involved [R50](release.md#r50). The incoming SDK test looked for `URNETWORK_SDK_INLINE` on callbacks and direct calls. The typed check already uses that marker through `hppInline` and tests the generated functions against their expected types. The merge kept the typed check. Its Git tree matches `sdk b96856067ece` byte for byte.

The final pull brought in 12 more Sidecar commits touching 68 paths. Merge `ac846392e6a3` reconciled eight conflicts. It preserves the route decisions for the network’s own addresses, the system tool paths and the signature checks. Build 4 introduced the network ranges. Build 5 adds `tunnel_dns`. A build 4 helper can carry device traffic, a build 5 helper must confirm its resolver before carrying default traffic, and a helper below build 4 is refused when opening the tunnel.

The server branch had a worktree registration for a missing directory. I fast-forwarded it in a temporary worktree, preserving the existing checkout and its registration. After the last pull, `server aadc6c758bd7` moved the hosted payment test and `server e09b55857efc` synchronized the MCP catalog. The lock stayed identical through both changes. The release script advanced only the server link in each corresponding build.

The Sidecar outbox test correction in `97c58261224d` changes only two test files. Merge `75e3fe935797` joined it to the published review. Its first parent is the previous report and its second parent is the commit the server and build select. This keeps the 57 review files out of the pinned implementation. The release script updated the Sidecar revision in the server lock and the Sidecar and server links in the build.

Tests used isolated source copies, synthetic accounts and disposable service fixtures. No payments, deployments, signing or package publication took place.

## Before rollout

Use the [candidate revisions](candidate.tsv) for these checks. The build and server lock identify the implementation. The review follows the implementation on the Sidecar branch.

* **Server.** Apply migration `1099` before enabling the affected handlers. Validate payment and recovery with the intended facilitator before handling real purchases. These local tests used a simulator.
* **Compute.** Run the two [enclave tests](compute-verification.tsv) for IC-14.3 and IC-23.5 in their native environment. Keep the remaining milestone requirements in the matrix, including the 71 rows with partial evidence.
* **Desktop networking.** Test each installed [tunnel helper](clients.md#r05) with its matching service. Check split and default routing, both address families, resolver changes, teardown and restoration. Obtain the five native Linux [discovery receipts](integration.md#r57) with the same source pins.
* **Clients.** Exercise both send choices and cancellation in the native Android, Apple and Windows interfaces. Check the macOS signature verifier on macOS. Run `TestHookConformanceLive` with its pinned external harness. Have native speakers review the changed translations.
* **Distribution.** Use the direct installed entry point for a supervised [npm proxy](release.md#r11). Verify the exact release wheel and the installed [Linux library](release.md#r18) in each advertised package. Run both consumers on native arm64 hardware. Run `TestUpdatePublishedRelease` on the signed release. Signing and publication remain separate release steps.

## Release builds and dependencies

At `build e125dd2fde79`, all 24 top-level tests in `server/local/source-graph` passed (46 including subtests), with no skips. The suite built the 16 service entry points twice, once from the lock and once with `sidecar_pending`. It built the four Sidecar packages used by the server and checked all Linux server packages with their test sources using `go vet -buildtag`. That check selects the build-tag analyzer only. The suite also verified the Go toolchain in all 12 locked modules and ran both upload observation clock regressions in the selected validator.

The three commands `ur`, `ur-engine` and `ur-tun-helper` built for Linux, Windows and macOS on amd64 and arm64. The 18 outputs passed the target, architecture, trim-path, CGO and release hygiene checks. Each binary identified `sidecar 97c58261224d` as its source and reported a clean tree. A second check matched all 18 file sizes and SHA-256 digests. The CLI and engine used the selected gVisor and SCTP replacements. The Linux amd64 CLI printed its help. Native installation, tunnel operation and signing still need release checks.

The published revision passed the comparison of 12 shared pins, the negative control for a moved gitlink and the source check for the compute invariants. All 20 selected release workflow tests passed at that revision.

## What changed on the seven blocking paths

| Finding | Behavior after the fix | Evidence |
|---|---|---|
| [R01](accounting.md#r01) | Keys on the same network reserve the same spending allowance before settlement. The database releases its lock before the external call. | Two concurrent requests competed for the last available allowance. Only one settled. Recovery and shared spending each passed seven additional runs. |
| [R02](accounting.md#r02) | Posted usage follows the initiating key through retries and replacements. The admission date determines the day and month. | Database fixtures exercised usage, settlement, refunds and a month boundary. |
| [R03](accounting.md#r03) | A request funded inline gets one further admission check. The transport decides the response before its first write. | The enclave fixture failed without the funding hook and passed with it. Local payment fixtures covered retries and lost replies. |
| [R04](clients.md#r04) | Ordinary approval covers one message. Granting a session requires an explicit selection on a matching request. | Daemon, shell, MCP, SDK and app checks covered recipient changes, changes to drafts, cancellation and the two choices. Native app coverage varies by platform below. |
| [R13](shell.md#r13) | A failed member read stops extraction. The original stays in place after that error. | The four archive regressions failed before the fixes and passed after them. Restoring onto the input archive itself is deliberately refused, including with explicit name restoration ([R14](shell.md#r14)). |
| [R19](clients.md#r19) | The extension passes the account snapshot as the options argument when looking up subscription details. | The failing two-read test now passes. All 890 tests, type checking and both browser builds passed. The packaging check compared the two WebAssembly assets byte for byte. |
| [R30](performance.md#r30) | The journal draws another entry ID when a candidate collides with a reserved one. | The test deliberately returned the parent ID first. The append redrew before writing. All 63 selected session checks passed. |

**Deployment order.** Apply the additive server migration `1099` before enabling the handlers that admit agent work and purchases. The schema checks ran with an isolated PostgreSQL instance. Payment tests used a simulated facilitator. If an external payment reply is lost, the hold continues to consume the original allowance until a definitive outcome arrives. A missing receipt alone does not justify releasing funds.

### Hosted payment refusals

The [R03](accounting.md#r03) regression test at `server ec59542031f9` imported the Sidecar ledger from `server/mcp`. That failed `TestServerMcpImportsNoSidecar`, which checks the boundary in D-MCP-7. The test now lives in `server/computehost`, where the application joins these two packages. It uses the public MCP routes and the normal application standing check. The production packages and the import rule are unchanged.

With a pending launch and a paused ledger, the original client and key reached admission once. The handler stopped before launch and returned a single HTTP 402 response without a payment header. The regular client received the paused reason and an empty list of offers. The curated client received only the plan or balance message and its reason. Both the default and `sidecar_pending` builds passed. Both import rules passed 25 repetitions each. All 14 checks covering the changed Sidecar MCP files passed after the pull.

### Mail behavior and the hosted catalog

[The first-send change](clients.md#r04) and [the time zone change](clients.md#r09) updated the generated Sidecar catalog. The server embedded an older copy. The full default server MCP suite caught this in `TestCatalogEmbedded`. I ran `server/mcp/catalog_sync.sh` and compared all 90 tools. Only three entries changed. The `mail_send` description now explains first-send approval, and the input schema omits `uses`. The `mail_list` and `mail_read` results include `time_zone`. A second sync left the files unchanged.

At `server 37729e9d9832`, the full MCP suite passed all 116 tests by default and all 117 with `sidecar_pending`. With the reviewed `config/main/sidecar.yml` present, the compute host passed 29 tests by default. Its two pending-only tests ran in the pending build, which passed all 32.

The old client outbox test expected approved addresses to bypass the first decision. It failed 25 of 25 repetitions because the run correctly waited. The updated test checks that the first message makes no outbox object before approval, that approval queues both recipients including Bcc in one object, and that a new draft after an outside read waits for a fresh decision marked as tainted. Six related tests passed 25 times each. Production behavior stayed unchanged.

A direct launch of the MCP test executable in the isolated namespace also left `TestHookMethodThroughDaemon` without a non-shell parent. The unchanged binary passed ten times with a parent process. The full package run under `go test` passed 992 tests and three fuzz seed suites. Only `TestHookConformanceLive` skipped. It requires a pinned external harness and its launch command.

### Extension packaging

The original [R19](clients.md#r19) fix restored the subscription call. During verification the Firefox build also produced two different manifests. Vite packaged the extension before the Firefox script finished the manifest in the output directory. A new test reproduced the difference in resource matches. Vite now prepares the Firefox manifest before checking it and writing the ZIP. The build keeps each resource’s existing match list and checks the background entry.

I rebuilt the JavaScript SDK at `882890be4290` and used its assets for the extension at `57050b115506`. The SDK examples type-checked and its local package contained 193 entries. Both extension TypeScript checks, lint on the changed code and all 890 tests in 72 files passed. Rollup reported that the SDK entry point has both named and default exports. Both release ZIPs contained the same manifests as their output folders, down to the last byte. Every file in each ZIP matched its counterpart in the output directory. Neither ZIP had an extra or missing file. The copies of `sdk.wasm` and `wasm_exec.js` also matched the selected SDK build. Chrome had 54 files and Firefox 53, with 28 locales in each. These are local unsigned builds. In fresh offline profiles, Chromium loaded the ZIP contents and started the service worker. Firefox 146.0.1 installed the ZIP as a temporary add-on. Both signed-out popups displayed three controls. During an earlier run Firefox lost the driver connection on teardown. Closing the popup before uninstalling the add-on let the whole run finish successfully.

## API checks and the original lock timeout

[The initial API run](integration.md#r49) mixed unlinked routes with tests for linked handlers. The follow-up used independent PostgreSQL 18 and Redis fixtures for the default build and the build with `sidecar_pending`. Both passed all 11 selected API tests and three projection tests, including the database-backed result. The no-database case still requires the documented temporary-failure response. A route that is unavailable provides no evidence of the caller's identity.

The selected tests in both configurations had no failures or skips. Counts include named subtests. The root checks include the expected migration version and the mapping of versions to migrations. The pending build also checked that the Sidecar migration adds to the existing schema. Repetitions of the spending and month-boundary tests are separate.

| Service package | Default | `sidecar_pending` |
| --- | ---: | ---: |
| API | 11 | 11 |
| Handlers | 3 | 3 |
| Controller | 48 | 54 |
| Model | 4 | 9 |
| Root | 2 | 3 |
| **Total** | **68** | **80** |

I reran the full API package on the release pins with fresh databases. Every listed top-level test passed, with no skips. The default build passed 461 tests (473 including subtests), covering all 460 names from the original run. The pending build passed 564 tests (576 including subtests). Both builds passed all six original failures. These totals overlap the selected API checks above.

On the earlier integration, a separate `go test -race` build with `sidecar_pending` passed 67 distinct top-level tests across the controller (45), model (6), MCP (14) and compute host (2) packages. The two model runs each passed four cases and shared two of them. They covered operation and enclave usage, caps, byte accounting, the date range and a change of month. The controller checks included recovery after settlement and contention for a shared allowance.

After the test move and catalog sync, I reran the 19 selected MCP and three compute host tests on the release pins. The same 22 tests passed by default, with `sidecar_pending` and with the race detector plus `sidecar_pending`. The selection includes `TestCatalogEmbedded` and `TestHostedInlineCredit`.

The original `55P03` did not recur in eight loaded repetitions of `TestGenerateSeedphrasesSentTogetherMakeOne` with the unmodified test binary. A temporary measurement added PostgreSQL's `waitstart` and `clock_timestamp()` to the test's lock observation. All 12 measured repetitions passed. Each repetition ran one pair with distinct idempotency keys and one pair with neither key present.

| Event in the [24 observed pairs](lock-arrivals.tsv) | Earliest | Latest |
|---|---:|---:|
| First writer began waiting | 2.764 ms | 81.393 ms |
| Last writer began waiting | 125.101 ms | 402.274 ms |
| Both waits observed together | 126.701 ms | 403.698 ms |
| Elapsed from the first wait to that observation | 121.537 ms | 375.588 ms |

The first three rows use the lock holder's initial database timestamp as zero. The last row measures how long the first writer had waited when both were seen. The original timeout's cause remains unknown. The two-second application lock limit and retry policy are unchanged. The measurement code was confined to the test copy.

## Compute evidence

The [R44 execution ledger](compute-verification.tsv) links every named test to its package, declaration, source commit and build tags. The 44 invariants have 178 rows, which reference packages 186 times. The 420 test references reduce to 394 distinct package and test pairs. The difference comes from tests that cover several requirements.

| Build tags | Distinct tests passed | Still need a native run |
|---|---:|---:|
| Default | 370 | 0 |
| `sidecar_pending` | 18 | 0 |
| `sidecar_testhooks` | 2 | 0 |
| `sidecar_pending,sidecar_testhooks` | 2 | 0 |
| `ur_enclave` | 0 | 2 |
| **Total** | **392** | **2** |

All 392 portable checks passed at the release pins, `sidecar 97c58261224d` and `server 37729e9d9832`. I verified the location of each of the 394 test declarations in Git. A comparison with the preceding run at `sidecar 4695e1093bfb` and `server e09b55857efc` found all 223 test files unchanged. Only the source revisions changed in the ledger. Both runs include the CLI updates to the doctor and update tests from the last pull.

The Grafana group used promtool 3.5.0. The two enclave checks in IC-14.3 and IC-23.5 require a native environment. The matrix retains its milestone rules. In particular, 71 rows still specify additional evidence for acceptance.

## Runtime and performance

At `sidecar 97c58261224d`, all 103 selected configuration, time zone, daemon and source checks passed. The interrupted setup case passed 50 more times. The file, journal, memory and recovery selection passed 143 tests. Only the Windows missing-volume case skipped on Linux. The page stack tool passed all 11 tests.

Before the outbox test correction, all 316 selected root mail checks, 175 storage and recovery checks, 163 CLI checks, 47 MCP checks and 310 SDK checks passed. Two SDK tests exercised the Go app page response and its immediate estimate another 150 times each. They passed every run.

* **Shared time and recovery.** At the published pins, 15 selected Sidecar tests passed three times each with the Go race detector. They exercised journal recovery, cost and size accounting, collision handling, the revocation timer, truncation of files and support logs, memory after device removal, mail time, interrupted setup and agreement between two devices on a network time zone. [R09](clients.md#r09) changes user-facing dates and times. Signed timestamps and quota days retain UTC.
* **Shell limits.** On the earlier candidate, five gzip checks passed on both attempts. One full package run at reduced scheduling priority failed in `TestRunawayScriptsEnd`. The `seq inf` case reached its one-second limit before producing 1 MiB. The unchanged suite passed all 47 tests at normal priority in 29.69 s. No limit or assertion was relaxed.
* **Replay.** The [ten timing comparisons](replay-verification.tsv) cover four record and device counts and both memory modes. The 100,000-record case with 200 devices took 66.41 s and measured 1,090 MiB peak in ordinary mode, versus 101.91 s and 95.49 MiB in small mode. Timing excludes heap sampling. Compare the reported and derived time per record to verify the denominator. These shared-host timings establish the accounting method and the observed trade-off. They are unsuitable as release performance thresholds.
* **Design checks.** The independently parsed documents matched 12,371 local references across 21 designs after integration. The design build also confirmed the compute registers and the schedule from the selected server. The 11 historical references resolve at `c944dea07540`. Negative checks also changed links, decision IDs and question IDs in isolated copies. The design build rejected those changes.

## Desktop and distribution checks

* **[Supervised npm proxy](release.md#r11).** Launch the installed `./node_modules/.bin/egress` directly under supervision. The fixture checked that both listeners closed and recorded one removal. A separate control still reproduced the failure when only the `npx` process received the signal. The fixture removed the entire test group and verified exit. The interactive version check passed.
* **[Native linkage](release.md#r18).** The CMake archive and vcpkg consumers linked the Linux library by its shared-object name and called its ABI after the original library directory was hidden. Both checks passed again with the rebuilt SDK at `b96856067ece`. The four consumer binaries listed only `libURnetworkSdk.so` and `libc.so.6` as needed libraries. amd64 ran natively and arm64 ran under QEMU. The wheel test used an isolated local wheelhouse, checked the installed console script and rejected a missing wheel or wrong version. No registry release or package signing took place.
* **[Linux UI timing](changes.md#r52).** The mapped-window stall ended in 10.00012 s and the next draw succeeded. Full preview runs exposed a callback after shutdown and an attempt to inspect a GTK-managed row after disposal. The two new queue regressions failed before the fix. The nine queue cases passed 100 runs afterward. Both row ownership cases passed 100 times after the managed case had failed. Under Xvfb with AT-SPI, the developer preview passed 215 checks in 93.62 s, then 215 in 86.62 s with the rebuilt SDK. A third run with the amd64 SDK passed the same 215 checks in 82.18 s under the 120-second limit. All three runs completed without a GTK critical assertion. Existing size and child-finalization warnings also appeared in the earlier build.
* **Other clients.** The portable Android, Apple and Windows checks passed on Linux. Native Compose, Apple UI, Windows UI and macOS signing checks still require their platform runtimes. The catalog tests verify keys and generated files. Native speakers still need to review the localized wording.

### Generated C++ bindings

The [R50 check](release.md#r50) matched 339 typed callback answers and 71 direct calls. The six compiled tests exercised replies, malformed results, exception handling, string ownership and header compilation. In the first run the final test reached the four-hour suite limit after six compiler invocations. Each had accepted the header and rejected the invalid example.

The test found four GCC names under both `/usr/bin` and `/bin`. All eight paths referred to the same GCC 13.3 executable. I ran the unchanged test binary with `/usr/bin` listed once and the same timeout. All six tests passed, including the positive and negative checks with each of the four names.

### Linux arm64 consumers

On the integrated SDK, the installed archive and vcpkg consumers both passed on amd64. On arm64, the first packaging run stopped with an internal QEMU error during the vcpkg call. The unchanged retry passed. I compared the two executables and the SDK shared library by SHA-256 before repeating each consumer in 12 fresh processes per environment.

| Environment | Archive | vcpkg |
|---|---:|---:|
| QEMU 8.2.2, user mode | 11 of 12 | 12 of 12 |
| QEMU 10.2.1, user mode | 12 of 12 | 12 of 12 |
| Full arm64 guest running Linux 6.8 | 12 of 12 | 12 of 12 |

The fifth archive invocation in the first group reported `QEMU internal SIGSEGV`. The cause remains unresolved. Check both installed consumers on native Linux arm64 before release.

### Tunnel and update checks after the last pull

The [R05 change](clients.md#r05) landed alongside new routes for the network’s own address ranges. The tests check which traffic can use each helper version. They also check the selected system programs, verification of an update before installation and rollback.

| Selection | Passed | Where it ran |
|---|---:|---|
| Tunnel, system tools, doctor and updates | 246 of 247 | 230 on the host and 16 in a Linux guest |
| Bridge routing and egress | 53 | Linux, including the policy comparison with a reference implementation |
| Tunnel protocol | 25 | Linux |
| Linux helper | 45 | Linux guest, including both kernel cases skipped on the host |
| Windows helper | 34 | Windows model on Linux |
| macOS helper | 20 | Simulated network and resolver operations on Linux |

On the first CLI run, three tests refused the system tools. The user namespace reported the owner of the host’s root-owned programs as UID 65534. I confirmed this with `stat`. The tests passed under an ordinary account in a guest whose system files belonged to UID 0. The ownership requirement stayed in place. The guest also supplied a parent process for one test and ran the twelve tests that need their own kernel networking environment. Only `TestUpdatePublishedRelease` remains. It checks an actual release against its signing keys.

The first full helper run in the guest lacked a loopback route. After I brought up loopback, supplied the sources for the import check and ran the account test as a second user, every Linux helper test passed. The native trial programs also compiled for all six combinations of OS and architecture.

A network-isolated Linux VM exercised kernel routes with a simulated resolver bus. A separate VM used systemd-resolved and answered 24 A and AAAA queries across split and default routes, server and address-family changes, teardown and reattachment. A third guest combined the helper’s route update with systemd-resolved on two virtual Ethernet links. All eight changes succeeded and the same 24 queries returned the expected answers. This included two private IPv4 resolvers and one private IPv6 resolver. The host resolver answered again after both detachments. The lab used only synthetic domains and a private test network. A complete installed helper and service pairing still needs native qualification on each advertised OS.

### Site and app checks after integration

On the merged site at `b2d419fc41b1`, 118 cases passed in eight selections. These covered the account page (65), keyboard navigation and layout on Products (14), storage and message catalogs (15), tab icons (10), mail flows (6), mail wording (3), team links (4) and the browser key screen (1). The first account run used a stale copy of the MCP page in the test cache. With both files from the candidate, all 65 cases and the comparison between the page and `mcp.md` passed.

The [R29](clients.md#r29) keyboard test passed on both runs. Another Products test that scrolls the stack with animations enabled timed out on the lower-priority run. All 14 Products cases passed at normal scheduling priority, including the animated scroll. No deadline changed.

The merged Android source passed 368 top-level checks (494 including subtests). The merged Apple source passed 21. These are the portable tests run on Linux.

### Linux transcript and approval cards

The Linux [mail choice](clients.md#r04) test shares its executable with the transcript. While checking it alongside [R52](changes.md#r52), the full thread suite exceeded its 90-second deadline before reaching the mail card. An optimized diagnostic run with a longer outer timeout passed all 198 checks in 227.76 seconds. The limit in Meson stayed at 90 seconds.

Most of the time went into measuring text. In a sample from the 5,000-row fixture, nested horizontal boxes repeatedly asked how wide a message would be at a series of heights. The new test puts a wrapping block in a prompt and then an answer, with the message menu present. For a row measured at 520 and 280 pixels, the old layout tried 110 different widths on the prompt and 43 on the answer. The new grid tried two each. A reused row keeps its message before its menu.

Under Xvfb with AT-SPI, the updated executable passed all 206 checks in 53.06, 58.51 and 62.92 seconds, with no GTK warnings or critical messages. It still created 205 widgets for the 5,000 rows. I timed the first frame check in four paired runs of that 5,000-row fixture. I alternated which build went first. Both versions used the same test code, SDK, display configuration and accessibility bus. Each run made 205 widgets and drew rows 613 times. Elapsed time runs from entering the fixture through the first frame check. The width count is the repeatable regression check. Elapsed times depend on the machine.

| Pair | First build run | Before (s) | After (s) |
|---|---|---:|---:|
| 1 | Before | 25.497 | 4.487 |
| 2 | After | 28.285 | 4.629 |
| 3 | Before | 26.163 | 4.358 |
| 4 | After | 25.125 | 5.067 |
| **Median** | | **25.830** | **4.558** |

A separate comparison exercised short and long text, both reading directions and normal and double text size. An initial diagnostic incorrectly required a 1,624-pixel passage to fit a 640-pixel window at double size. A short message did fit. For the longer passage, the comparison checked that scrolling reached the first line and returned to the last. Before and after the change, all 46 checks passed and the eight sets of positions and scrolling measurements matched. This included the two mail decisions in all four combinations of text size and reading direction.

### Linux controller headers

Clang 18 rejected two controller templates in `Screen.hpp` when that header came before the generated C++ bindings. A build that preloaded the bindings had hidden this dependency. The new compile test includes the screen header by itself in a separate translation unit in the thread test target. On the earlier source, the test produced four Clang errors, two in each template. GCC 13 accepted it. Both compilers accepted the updated source. The controller now waits for a concrete type before compiling the call and still looks up the current sign-in each time the worker opens a controller.

### Linux builds and display tests

I built the GUI and the linked display tests from `linux 45f95932e32c` with the rebuilt amd64 SDK. The release configuration disabled the developer shell. The developer build enabled it. I checked the two builds against Meson’s normal compiler commands and ran the display tests on Xvfb with AT-SPI.

The two GUI builds used the SDK’s declarations option. I compiled the generated function bodies once into a local archive and enabled removal of unused sections at link time. The 440 release and 450 developer compiler commands otherwise matched their header-only counterparts. Neither GUI build preloaded a header. I also compiled six objects in each normal header-only configuration. All 14 distinct compiler warnings pointed to lines present before this review. The separate unit binary passed 3,526 checks and three decimal-comma checks, with no skips.

| Meson test | Configuration | Checks passed per run | Elapsed seconds | Limit in seconds |
|---|---|---:|---:|---:|
| `sidecar-thread` | Release | 206 | 70.10, 52.64 | 90 |
| `sidecar-thread` | Developer | 206 | 88.37, 57.63 | 90 |
| `compute-bar` | Developer | 215 | 83.52, 77.12 | 120 |
| `sidecar-pages` | Developer | 128 | 40.00 | 90 |
| `sidecar-press` | Developer | 283 | 23.57 | 300 |
| `sidecar-parts` | Developer | 112 | 13.78 | 60 |
| `sidecar-sheet` | Developer | 61 | 16.55 | 90 |
| `sidecar-go-apps` | Developer | 111 | 37.15 | 120 |
| `app-inset` | Developer | 62 | 37.74 | 90 |

The first file-picker run failed when it tried to select `/etc/hostname`. The isolated filesystem omitted that file. The same binary passed after I mounted a read-only file containing the guest hostname. The transcript used most of its 90 seconds on the first developer run. It ran again under a lighter build load. All four transcript runs finished without a GTK warning or critical message. The compute preview logged 36 warnings per run and the interaction test logged 17. Neither logged a critical message.

**Remaining GTK diagnostics.** Meson reported a pass for `app-inset`. My additional check for GTK critical messages failed. At double text size, GTK reported inconsistent minimum heights four times and warned that widgets could overlap. The same four messages appeared on the original Linux source at `7e189ac4541b`. Both builds logged 58 warnings. The original also triggered five invalid-widget assertions during cleanup. These did not recur on the candidate.

To compile the old controller templates with Clang, I supplied the bindings in a precompiled header. I then rebuilt the candidate with that same header and SDK. All 442 compiler commands matched and Ninja rebuilt 340 objects. The candidate again passed the 62 layout checks and reproduced the same four height reports.

## Linux service discovery

For [R57](integration.md#r57), the published discovery manifests select CLI `6a882c139744`. Both manifests passed. Deliberately changing the package or a fixture stopped the check. All five profiles passed the build and decoder stage. This stage produces no native runtime evidence.

All five profiles passed together in each of two isolated QEMU guests. One used the ordinary guest clock and the other advanced time by instruction count. Both used the same test executable with SHA-256 `d6082c3ab4d611c493b40c587fa1c79dddba19a76a0f56b3bfadc2ba2870caa3`. Each run verified all recorded digests. The peer-loss check finished in 145.34 seconds on the ordinary clock, just under its 150-second limit.

| Profile | Go test limit | Real time | Virtual time |
|---|---:|---:|---:|
| `packets` | 120 s | 21.46 s | 7.23 s |
| `reflector-poll` | 150 s | 136.31 s | 127.31 s |
| `watch-lifecycle` | 150 s | 37.76 s | 10.63 s |
| `watch-peer-loss` | 150 s | 145.34 s | 120.62 s |
| `watch-partition` | 220 s | 193.70 s | 174.21 s |

### Earlier discovery trials

The earlier CLI at `1dc18fbd13db` passed under both clocks. The runtime trials used separate network namespaces inside Linux guests with no external network interface. The same CLI test binary ran all five profiles. It was built separately from the pinned archives with the launcher's Go flags. Its SHA-256 was `f16db7ebb5786fa8e4e15fba488482c62d26fcd28156a19c198ec8afb76c5ca7`. The guests used the project's private fixture, test selectors, decoder, deadlines and evidence checks. Each passing run verified every recorded digest. Times below come from the Go test output in the guest.

| Profile | Go test limit | Real time | Virtual time |
|---|---:|---:|---:|
| `packets` | 120 s | 34.46 s | 6.13 s |
| `reflector-poll` | 150 s | 146.32 s | 126.31 s |
| `watch-lifecycle` | 150 s | 50.54 s | 8.83 s |
| `watch-peer-loss` | 150 s | 136.31 s | 118.36 s |
| `watch-partition` | 220 s | 202.56 s | 171.52 s |

For this earlier source, the real-time column combines passing trials on the guest’s ordinary clock. The virtual-time column comes from one complete five-profile run with QEMU advancing guest time by instruction count. Some earlier emulated runs exceeded their deadlines. Two reached the outer peer-loss deadline 89 and 104 seconds after resolving both address families. The test allows 125 seconds for disappearance alone. On a real-time retry with a lower host load, withdrawal came 112 seconds after resolution. The viewer stopped seeing the service after the advertiser exited and continued seeing an independent peer. The test passed under both clocks without changing a timeout. The five native runs and their receipts are still required for the published discovery pins.

## Change checks

Each of the 15 clones received its own repository’s `.githooks/commit-msg` in the vacant `.git/hooks/commit-msg` path, as specified in `connect/CODESTYLE.md`. All 15 installed copies matched the selected source. All 106 fix commits passed the message hooks and `git diff --check`. The Go pass followed `connect/CODESTYLE.md`, including the declaration comments, named struct fields and treatment of generated sources. All 306 touched Go files present in the candidate were clean under `gofmt -l`. The former test path in the server MCP package was removed. The application logic for deciding which send options a request offers lives in the SDK. The clients display the permitted options and send the chosen scope and version.

The non-Go syntax pass covered 170 files. The four CSS alerts correspond to the range comparisons for [R33](clients.md#r33). Chromium exercised both sides and the exact boundaries in ten passing cases.

## Rechecking the candidate

I reran all nine Go commands below at the candidate revisions with verbose output. Every selected test ran and passed. Both input checks in `make check-mdns` passed as well. Use the commits in the [candidate table](candidate.tsv), sibling repositories with their usual names and the project's pinned toolchain and dependencies. The examples use Go 1.27.5. Keep each repository's module replacements in effect. The build repository needs its `sidecar` ref at the selected commit for the gitlink test.

From `server`, the first command checks the build comparison, the moved-link control and the compute source mapping. The remaining commands need the project's isolated test environment, with disposable PostgreSQL and Redis and the local payment fixture. The spending tests exercise contention and lost replies. The compute host test checks both kinds of payment refusal through the public MCP routes. Keep the Sidecar checkout beside the server so that the catalog comparison runs.

```bash
go test -mod=readonly -count=1 -run '^(TestSidecarPinsEqualBuildSubmodules.*|TestReleaseSourceGraphComputeInvariantSources)$' ./local/source-graph
(
    set -e
    . ./test-env.sh
    go test -mod=readonly -count=1 -run '^TestX402Agent(SharedSpend|SpendRecovery)$' ./controller
    go test -mod=readonly -count=1 -tags sidecar_pending -run '^TestX402Agent(SharedSpend|SpendRecovery)$' ./controller
    go test -mod=readonly -count=1 -tags sidecar_pending -run '^Test(AgentComputeOperationUsage|AgentComputeEnclaveUsage|AgentSpendCrossesMonth|ApiKeyUsageRange)$' ./model
    go test -mod=readonly -count=1 -run '^TestHostedInlineCredit$' ./computehost
    go test -mod=readonly -count=1 -run '^TestCatalogEmbedded$' ./mcp
)
```

From `sidecar`, check the first-send choice, retry timing, entry IDs, journal recovery, network time, interrupted archive reads, the generated catalog and the server MCP import rules. On Linux, the last command checks the two discovery manifests without entering a network namespace.

```bash
go test -mod=readonly -count=1 -run '^Test(AgentMailFirstDecision|RevokeWakesTheRecordForItsNextLook|HarnessRedrawsAnEntryIdBeforeWriting|IndexJournalInterruptedCommit|TwoDevicesGiveANetworkOneTimeZone|AFirstSetUpKeepsItsTimeZone)$' .
go test -mod=readonly -count=1 -run '^TestG(un)?zip' ./bash
go test -mod=readonly -count=1 -run '^Test(McpCatalogDocumentIsCurrent|CatalogKeepsUsesOutOfMail|ServerMcp(MayImportTheHostGuardInTestsAlone|ImportsNoSidecar))$' ./mcp
make check-mdns
```

From `extension`, after installing the locked packages, use `npm run test:types`, `npm test -- --maxWorkers=2`, `npm run build` and `npm run build:firefox`. For a local build, let the repository build or check its sibling SDK. For the release check, compare both WebAssembly assets and the final manifests in the ZIPs with the outputs from the same candidate.

In a configured Linux app build with the pinned SDK, a display and the accessibility bus, run `meson test -C "$builddir" --print-errorlogs sidecar-thread`. With the developer shell enabled, also run `meson test -C "$builddir" --print-errorlogs compute-bar`. Check that both run on the display. An exit code of 77 means the display test was skipped.
