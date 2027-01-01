# Execution evidence and limitations

The [test and build ledger](trials.tsv) records finished runs of the isolated trial runner. It includes failed setup attempts, interrupted suites, comparisons and follow-up runs. The [file ledger](coverage.jsonl) is separate. Additional offline source inspections, document generation, size calculations, static checks and measurements are described with the findings. A test declaration and a program source file can both be in scope without having run on every target.

Results through **2027-01-01 at 07:55 UTC** cover 391 commands. The four result columns are mutually exclusive.

| Mode | Commands | Exit zero | Other nonzero | Timed out by runner | Interrupted |
|---|---:|---:|---:|---:|---:|
| branch | 324 | 218 | 92 | 9 | 5 |
| probe | 27 | 12 | 12 | 2 | 1 |
| control | 39 | 35 | 4 | 0 | 0 |
| comparison | 1 | 0 | 1 | 0 | 0 |
| **All** | 391 | 265 | 109 | 11 | 6 |

## Reading the ledger

- `trial` is a local label. `working_module` gives the starting directory, including the repository. A command can test more than one package or a sibling. `survey` uses the [first](scope.md) or [second](changes.md) source set, a design commit, or the indicated comparison. The first snapshot is still the basis of most tests. A later completion time does not imply a newer source revision.
- In `branch` runs the check concerns the branch implementation. These runs can select tests, use a prebuilt test binary, set build tags, change timing or provide local dependencies. `control` marks a changed comparison such as a revised expectation, component, fixture or test harness. `probe` marks a review experiment. `comparison` identifies an earlier source tree. A corrected control supplies evidence for the recommendation. Its pass does not approve the original branch.
- `exit` is the process result. Zero may only mean a build succeeded. For example, [R08](release.md#r08) shows a selector reporting success with no cases. Code 124 records a timeout. Codes 130 and 143 here reflect interrupted commands. A nonzero result can include many completed tests. In [R11](release.md#r11), three initial Node checks passed before the launch script failed at shutdown.
- Go columns count explicit top-level `Test…` results, with repetitions. Subtests, package outcomes, benchmarks, examples and fuzz seed runners are excluded. A timeout can occur after the last completed event. JS columns use the final complete TAP or Vitest summary when available. Other output formats have no inferred counts. Blank means no such counts collected. Zero is a recorded count.
- The note column links failures to a finding or describes the reason and comparison. The command totals include repeats and controls. Do not sum them as distinct tests, infer a success rate for the implementation, or count a split rerun as one uninterrupted package pass.

## What the fixtures established

Tests ran on a shared Linux host with network isolation. Service fixtures used local resources, including private PostgreSQL and Redis instances. Browser tests used local builds, stub data and loopback servers. Compiler, browser and test processes competed for CPU and memory. Some large builds waited for memory before starting. Limits could also expire during setup. The timestamps describe completion, with no throughput claim.

| Area | Evidence | Remaining boundary |
|---|---|---|
| Linux | The first snapshot's C++ unit binary linked from 426 inputs and reported 3,513 passes. All three locale skips passed with a decimal-comma locale supplied separately. | The SDK installer fixture separately passed three repeats with a temporary directory at `/var/tmp`. The UI timing model at [R52](changes.md#r52) is separate from these unit results. |
| Android | All 368 root Go checks passed with their companion Go files. An initial test-only file selection omitted the driver definitions. | Native builds, background behavior and physical-device work remain separate. |
| Apple | A reduced Go selection passed 451, skipped 11 and failed 59. Of the failures, 13 plist and script checks passed across two portable-tool reruns. The other 46 referred to Apple SDK, Swift, Xcode or native requirements. | Two host-only test files were omitted from the reduced selection. The portable checks cannot establish signing, simulator or extension behavior. |
| Windows | The build tree checks passed 34 with the SDK scripts present. The archive rerun passed six with unzip installed in the fixture. | These are packaging checks. The cross-platform contract run timed out with 1,083 completed passes and 20 skips. |
| Browser extension | Six menu tests initially failed on the document fixture. A clean copy passed 884 and skipped two. Both TypeScript checks independently found [R19](clients.md#r19). | ESLint also reported three errors in two utilities unchanged from the comparison base and one unused directive in the popup. |
| Go and JavaScript tooling | Supplying Git metadata brought the Grafana selection from 282 passes and 15 failures to 297 passes. A writable directory let all 16 tuning cases pass. The isolated SDK JS unit selection passed 883, localization passed 287 and the Astro non-browser selection passed 180. | A separate generator run had 14 failures with the same Go subprocess timeout. The unit count alone cannot verify generation. |
| Server migration profiles | In `server-controller-04`, 1,610 checks passed, 25 skipped and the setup in `sn_controller_test.go:326` failed. Its pending-build rerun passed. `server-controller-05` hit four home-log failures in the ordinary build. All four passed with the pending migrations. | The later source moves the five tests into the tagged suite. See the [change review](changes.md#findings-changed-at-source). |
| SDK network fixture | The initial process and three individual retries hit time limits in the extender cases. With a test-only IPv4 interface in the enumeration fixture all three passed. Disabling the fixture with the same binary returned all three to failures. Three controller registration checks also passed with IPv4 explicitly selected. | The SDK hosted-client test also passed with the interface fixture. The isolated host has loopback only. No physical network was selected. Keep the default behavior in the dual-stack gate. |
| Timing | Two priority tests passed at normal priority after failing in the low-priority worker. The peer transit test missed a deadline once and passed ten focused repeats. | Timing sensitivity limits what the mixed results prove. The [performance review](performance.md) gives sample sizes and separates timed work from setup. |

## CLI help inventory

All **740** help files under `sidecar/urhelp/texts` were covered by the successful embedded-book check at `urhelp/urhelp_test.go:226–235`. There are 738 command texts plus `_options.txt` and `_ur.txt`. The command coverage, help data and example parsing checks at `cli/help_test.go:101–116,247` and `cli/help_texts_test.go:35–42` passed. The first help-export case skipped because no output path had been requested. I set a scratch destination, reran both usage tests and compared the export with the filenames. All 102 unique command roots have a text and every command text belongs to a listed root. The export has 794 usage lines including agent commands. Parsing an example does not execute its operation.

## Web cases with mixed results

The separate site at `mmm/sidecar.ur.io` passed all **340** checks. I ran all 19 unit files together (194 passes) and all 14 browser files in four Chromium batches (33, 51, 21 and 41 passes). No skips, cancellations or failures appeared in those summaries. These checks use local fixtures. The results below concern other pages.

**Other controls.** The database preflight in the first model batch timed out once. The same case passed with a fresh database. The page worker in `sc-10` passed on the host target with Go builds limited to one package at a time. Two app checks using the SDK runtime passed against a shared development server. The review runner stopped two later builds before they reached the Go compiler. I retired further uncompleted first-survey jobs when work switched to fixing and qualifying the current source. Completed observations below concern the reviewed snapshots. The [fix register](../PEERREVIEW1.md) records results on the revised sources.

**Partial React run.** The `web-browser` job had 96 files on its list and expired at three hours. The 299 result lines before expiry include 176 successes, 38 skips, 53 file-level timeouts at 180 seconds, 25 other test failures, six hook failures and one uncaught exception. A file timeout can follow several completed tests in that file. These are log records, so the ledger leaves suite counts blank. Missing browser engines, a display, local build output and time limits affected this run. The repeated app cases use a shared local Vite server and longer waits.

The documentation guide keyboard case saw zero blocks in a grouped run and in isolation. Another run with an explicit wait passed, but **all nine blocks were already present before the added wait**. Record initial rendering and the first focus event together before attributing the difference to the wait. The grant-column case separately hit a navigation timeout and later passed.

Two checks for the name sheet exceeded the eight-second wait. With a longer limit, the two observed opens took approximately 13.54 seconds and 0.36 seconds. The account menu tap also passed with additional time. The local WebKit fixture could not bind port 443 in the original run. A longer UI wait cannot resolve that permission error.

Keep setup failures separate from reproducible behavior such as [R29](clients.md#r29) and [R53](clients.md#r53). When rerunning, record the page, browser engine, asset version, whether a dev server was already warm and the user-visible end condition.
