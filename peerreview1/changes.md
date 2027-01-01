# Changes seen during review

The [first inventory](scope.md) pins the sources for the detailed findings, tables and original test runs. I checked all 30 sibling repositories again at **05:56 UTC on January 1, 2027**, including local heads, remote-tracking branches and the heads then advertised by origin. I left the checkouts and branch pointers in place. This section gives the changes to apply to that inventory and the release decision. An earlier run can establish the original problem even if a later test fixes it.

## Branch changes

| Repository and branch | First | Second | Difference from that branch at the first survey |
|---|---|---|---|
| Android, origin/sidecar | `7ca8786d0d43` | `99e2639c5382` | One test call site |
| Connect, origin/sidecar | `633ecd8a92be` | `4d8d0943378e` | Same tree |
| Linux, origin/sidecar | `f354c06fde98` | `58597c3476c5` | One UI test file, see [R52](#r52) |
| Server, origin/sidecar | `1019af9f83db` | `74c2e75d3039` | 319 modified files and 22 additions, including 272 changes under `sidecare2e/` |
| Sidecar, origin/sidecar | `ecd9dbb83495` | `c55134a3b99e` | 18 paths, including three designs and INTEGRATION |
| Sidecar, local-only/m6-sidecar | `944dbe5ba4b1` | `b4dac6fb6f08` | 16 paths, one different from the new integration tip |

Proxy's cached tracking name caught up with the commit previously recorded as `live/sidecar`, `cf65d5ca9b76`. Its integration source stayed the same. The second survey has 72 names at 62 distinct commits, with 267,269 entries across its 26 integration trees. It has 665,109 entries across all 62 trees, or 304,911 distinct file versions under the first survey's counting rule.

The two surveys together cover **69 repository commits and 305,251 distinct path, mode and object combinations** in 733,410 tree entries. I checked the six additional trees against the original records and verified object IDs for the changes. Three versions on the updated Sidecar branch already appeared on the former local M6 branch. There are **359 additional versions**. These comprise 340 Go files, seven other language files, seven documents, four structured files and the text schedule. All Go changes parsed. I also compared the revised integration source snapshots with their Git trees, including the executable bits. Use the [lookup script](coverage.py.txt) with `--survey first` or `--survey latest` to select one observation. Its default includes both.

## Release implications

The spending and usage paths in [R01–R03](accounting.md), [first-message approval](clients.md#r04), [archive truncation](shell.md#r13), [extension types](clients.md#r19) and [journal entry IDs](performance.md#r30) still need the checks and fixes in the original review. The new files leave those implementations in place. New test results on a separate path do not lift these holds.

- **[R21](release.md#r21) remains open.** The new server lock changes Connect, SDK, Proxy and SN to `7073f78a2d75`, `8d81a17c5785`, `7b231849cbaa` and `81a3db9d849a`. I compared its twelve common entries to build `4d2eaeb81e6f` again. Ten still differ. A concrete example follows in [the compatibility check](#pin-example).
- **[R27](integration.md#r27) remains open.** Regenerating the latest plan still changes the counts, suite and WASM tables. This version gives 41 nightly and **291** full entries for `sidecare2e`. The published table has 40 and 288. The generated counts remain 620 cases, 295 P0s, 710 planned and 703 scheduled primary variants. The generated WASM table still adds WASM-15. The two new checks in `server/sidecare2e/scheduled-tests.txt:134` are in the same full-stack entry.
- **Recheck the latest fixtures before carrying failures forward.** [R23](clients.md#r23), [R25](clients.md#r25), [R36](integration.md#r36), [R43](integration.md#r43) and [R48](integration.md#r48) describe the first survey. The subsequent changes are detailed below.

<a id="pin-example"></a>

### What changes if only one pin is updated

Server `74c2e75d3039` writes `DohNamedTlsConnectMultiple` and `DohDialTlsConnectMultiple` at `server/proxy/proxy_device.go:1897,1899`. Both are in the new server lock's Connect revision `7073f78a2d75` and the branch at `connect/tun.go:232,240`. I also read `v2026/tun.go` directly at the build gitlink `8ad0f7284809`. Its `TunSettings` at line 179 has the timeout fields and lacks both multipliers. Substituting just the newer server into that source set would leave those two assignments without matching fields.

The build's **own** server gitlink `ea2811bc27d6` does not have these assignments in `v2026/proxy/proxy_device.go`. Its `v2026/local/source-graph/lock.yml` lists ten common pins which all differ in raw commit IDs from the build gitlinks. Release packaging moves modules under version directories, so a raw ID comparison does not establish which differences change behavior. Keep the compatibility check on the selected, consistently prepared source set.

## Revised design requirements

I parsed the three additional designs and compared the headings, local references and numbered identifiers to their predecessors. The only new local link points to `od-222` in DESIGN.md, where the anchor is present. No heading was removed. The updated [document inventory](design-versions.tsv) includes both second-survey tips, which have identical design inputs. All 299 build inputs match between these two tips. The native check regenerated `DESIGN.md` and `DESIGN-DEFER.md` from the newer inputs and matched both. The [register counts](registers.tsv) still support [R37](integration.md#r37).

**Personal plans and harnesses.** `DESIGN-COMPUTE.md:22695–22696` and `DESIGN-UI.md:1811` now use the control label “Not private” and say that turning it off stops the two routes. This is the inverse label for TEE-only mode. At `mmm/ur.io/react/src/config/readerDisclosure.js:7–11` a shared flag controls inclusion of the two rows. The app's English text at `react/src/i18n/app/en.json:345–350` agrees with `astro/src/config/whereWordsGo.js:14–15`. Both cases in `react/tests/bot-readers.test.mjs:15–46` passed within the first web run, including the state in which both rows are withheld. The web source is unchanged between surveys.

Keep the disclosure and delivery checks separate. The eleven MCP cases at `sidecar/mcp/read_floor_test.go:69–441` and six CLI cases in `sidecar/cli/cmd_install_who_reads_test.go:51–160` passed on the first tree. This evidence covers local fixtures. It cannot show that a real plan provider received no data. Retain the delivery checks whenever one of these rows changes.

**Windows distribution.** `DESIGN.md:348,1650,5131` clarifies that decision 1722 supersedes 222. The Windows archive is to include the pinned Wintun DLL and its license. The release script at `build/all/build-ur-windows.sh:38,76–77` includes both. All four cases in `sidecar/cli/tun_wintun_test.go:25–127` passed. With `unzip` in the isolated environment, all six Windows packaging tests at `build/all/ur_windows_release_test.go:182–292` passed. Without it, three of six failed during unpacking, which also made some negative results ambiguous. The tests use a local substitute for the signed ZIP and a simulated Windows signing step. Verify signing, installation and actual driver operation separately.

<a id="findings-changed-at-source"></a>

## Findings changed at source

- **R23 and R25.** The new billing assertion at `sidecar/acl_compute_billed_test.go:82` uses “where models may run”. The Cursor test at `mcp/harness_install_gateway_test.go:349` and Gemini checks at `mcp/harness_install_gemini_test.go:409,420` use the current explanations and preserve the error type check. The previous wording findings concern assertions.
- **R43.** The updated `search_tools.go` and `support_client.go` revise the two repeated names and supply the five missing comments. After a 19-second run expired, I ran the same scanner against the complete newer source snapshot with a longer deadline. Both the full declaration scan and its planted control passed. I used the first survey’s test executable. The scanner in `style_test.go` was unchanged.
- **R36 and R48.** The new price test at `server/api/compute_tier_prices_test.go:98` supplies the ledger-link result. The overrun test now iterates the profile's list at `controller/compute_notice_test.go:48`. The release list has Community and hosted Pro. The pending list includes all four plans. That split matches the schema available in each case.

**Another profile correction.** On the earlier server branch, `controller/sn_controller_test.go:281–326` ran in the ordinary build even though its setup required the wallet migration. It stopped at the expected refusal at `model/wallet_auth_double_key.go:64–65` on all five attempts. The identical test passed in a fresh database with `sidecar_pending`. The migration at `db_migrations_sidecar_pending.go:3023` supplies the marker checked at `db_migrations_sidecar.go:72–75,95,329–330`. The newer `controller/sn_wallet_double_key_db_test.go:1,19` has the tag that `test.sh:150–158` uses for test discovery. Keep the default readiness check and the linked test. Treat the old failure as an issue with test selection.

The final ordinary controller batch also hit four home-log cases at `tls_certs_install_test.go:894,1000,1063,1116` in the first survey. Setup required identity records unavailable to that build. A fresh first-survey database with the pending build passed all four cases in `controller-home-pending`. The newer `controller/tls_certs_home_db_test.go:1,28,134,197,250` selects the pending build for those four tests.

The later server source also splits the readiness assertions and handles an unavailable local-log read. See [R49](integration.md#r49) for the old results and what to verify in the two builds.

The local M6 difference is `sidecar/mcp/tools_search_delivery_test.go`. It uses display-form document IDs, `Repo` and `RefId` where the default fixture uses internal forms. The producing code at `sidecar/search_tools.go:760–783` distinguishes the two representations. Preserve the internal form for index comparisons and compare delivered metadata in its public form.

The new Android call at `app/app/src/testPlayDebug/java/com/bringyour/network/ui/press/ScreenPressComputeTest.kt:72` now supplies the note key and two-argument button callback required at `app/app/src/main/java/com/bringyour/network/ui/upgrade/PlanPicker.kt:38–51`. Empty text is sufficient for the existing error-dialog case. A trial offer needs a separate check for the note and button.

<a id="r52"></a>

## R52 · Medium test reliability · A Linux wait can exhaust the entire test deadline

In Linux `58597c3476c5`, `app/tests/ComputeBarTest.cpp:55–68` describes a ten-second maximum. The loop allows 100 iterations. Each waits 100 ms and then calls `DrawFrames(4)`. As long as a mapped window exists, `app/tests/DrawnFrames.hpp:11–30` grants that call up to ten **additional** seconds for frames. One stalled condition can exceed Meson's 120-second timeout for the entire compute-bar test at `app/meson.build:496`. Several conditions use the helper, starting at line 992 of the test.

I compiled the [C++17 timing model](cases/frame-budget.cpp.txt) with warnings as errors. It uses the two functions from the new test and simulated timers, with an immediately true control and a condition that stays false. With frame draws costing 0, 64, 1,200 and 10,000 ms per call, the latter path requested 10, 16.4, 130 and 1,010 seconds respectively. These are simulated budgets. I did not observe a GTK run taking those times. A parser alert at line 85 is on the same template declaration as line 64 of the previous source.

Give the helper one monotonic deadline. Pass the remaining time into both waits and collect the last observation for the failure message. Exercise immediate success, a late frame, a closed window and a mapped window with no frames. On the last case the assertion should fail within its own deadline so the suite can report which step stopped.
