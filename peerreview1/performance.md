# Performance evidence and long-run correctness

The most useful differences here are in work done, memory allocated and the ability to complete the requested operation. Runs used Linux amd64, Go 1.27.5 and two Go processors on a shared host. Load varied substantially. Times are elapsed observations from this host. They cannot establish a mobile percentile or a production service level. B/op counts allocation traffic. A live-heap sample, a peak, process RSS and a downloaded artifact answer different questions.

<a id="r30"></a>

## R30 · High for long sessions · A repeated entry ID can stop a valid append

**Contract.** DESIGN-COMPUTE §§24.4–24.6, 53.3. An entry's key must identify one position in its run, with a parent that remains resolvable. The recording rule deliberately refuses duplicate keys.

**Production path.** `sidecar/harness_pi_entry.go:64–69` draws four random bytes and returns eight hex characters. The everyday message and tool-result path at `harness_agent.go:1241–1256` takes one draw. `session_node.go:190` uses the entry ID as the node key. A repeat returns `ErrSessionNodeRefused` at `session_journal.go:633–642`. The error propagates through `harness_run_forget.go:184–194` and `harness_agent.go:1181–1233`. The previous entry survives, and the new message does not advance the leaf. I found no redraw on that path.

**Scale.** With independent uniform draws from 2³² labels in one run, the chance of at least one repeated label is about 0.29% at 5,000 entries, 1.16% at 10,000 and 25.25% at 50,000. These are estimates for a single namespace before deduplication. A turn can add several entries. The relevant count is the number of keys kept in the run, including earlier branches. This is not a measured fraction of failed user sessions.

**Benchmark symptom.** `harness_record_render_test.go:467–500` uses the same generator but stores a node by simple map assignment. A second occurrence replaces the earlier node and can make a parent walk return to itself. The 50,000-node compacted benchmark reported “the session tree loops” on both the incremental and released paths at line 564. The uncompacted before, incremental and released cases also reported loops at lines 555 and 564. Separate released iterations succeeded for both variants. The fixture can produce this failure on a linear input. The native journal has a different failure mode, as described above. Do not infer that the production store overwrote history from the benchmark.

**Fix and test.** Reserve a fresh key against both installed and pending keys before constructing a new local entry. Include keys needed for inherited references. Compare the explicit check in `harness_context_edit.go:221–230`. Keep eight-character compatibility, do not change incoming recorded IDs and never replay a model or tool action to retry ID generation. Preserve rejection of genuinely duplicated journal entries. Test a generator that returns an existing key and then a fresh key, with one append and the original parent chain on reopen. Use a deterministic unique sequence in the benchmark. The [journal case](cases/review_session_test.go.txt) and [two fixture changes](cases/benchmark-controls.patch) separate these checks.

<a id="r31"></a>

## R31 · Medium · The format-2 walk cannot measure its 100-version target

`sidecar/evs_verify_format2_test.go:716–735` constructs 100 statements with index epochs and creates an `EvsClient` literal without its format-2 reader. `MaxFormat` is 2 by default (`evs_settings.go:807`), but `evs_verify.go:161–170,462–470,505–513` also needs the reader installed at `evs_client.go:409–411`. In the benchmark the first walk returned zero statements and `ErrEvsFormatUnsupported`. This is the expected result for a format-1-only client.

Use normal client setup or install the native reader in this benchmark. Keep a separate format-1 refusal test. Recheck that all 100 versions are accepted and the head matches before measuring §11.15's 20 ms mobile target. Keep the format-2 omission on forwarding builds. The [benchmark controls](cases/benchmark-controls.patch) include the missing initialization.

## What the passing measurements show

| Operation | Local result | Interpretation |
|---|---|---|
| ACL reachability, dialing, EVS access, inbound and route checks | 0 B/op and 0 allocations/op in both runs | The read path is cheap in the supplied benchmark. Rebuilding `NewAclState` allocated about 3.58 MB and 45,075 objects, so count installations separately. See `sidecar/acl_bench_test.go:122–158` and `acl_engine_test.go:399–425`. |
| Bridge compilation | About 52–56 kB/op with six added devices, 6.20 MB/op with 1,000 and 30.95 MB/op with 5,000 in the comparison fixture | The two 1,000-device samples each measured one iteration, 379 and 453 ms. The owner device is additional. See the setup caveat below. |
| Burner home, 5,000 logins and 100 displayed matches | Reusing the book gave 212 allocations and about 26 kB per letter. Replacing the book gave 35,232 allocations and about 1.94 MB per update. | `sdk/sidecar_burner_home_view_controller.go:1026–1059,1119–1144` reuses the sorted lower-case search data only while book identity and mode hold. Even with that reuse, it scans all logins for a count. Profile frequent book replacement on a phone before adding more caching. |
| Stream a text delta after 100, 5,000 or 50,000 entries | 4,989–5,119 B/op and 82–85 allocations/op across six runs | No growth proportional to total session length was visible in these samples. |
| Read the latest view event with 100 or 4,096 events held | 120 B/op and three allocations/op on both runs at each size | This measures the single-event read at the newest cursor only. |
| Pause a subscriber for a 1 MiB answer | 0 lost bytes and about 1.2 MB held in both runs. Each run allocated about 254 MB in total. | Keep a slow subscriber test. Cumulative allocation matters under concurrent streams even if most memory is reclaimed. |
| Two virtual-shell parsers | Ignored gzip comments and calculator comments both exhibited quadratic allocation growth. | See the controlled input-size comparisons and suggested linear implementations in [R16](shell.md#r16) and [R22](shell.md#r22). |

The Burner allocation test failed once inside a large SDK process, with 31.0 vs 492.6 allocations per update. It passed four of four isolated runs with 31.0 at **both** 100 and 5,000 logins, 3,804–3,807 B per update. `sdk/sidecar_view_harness_test.go:350–394` samples process-wide counters. The failure remains unexplained. The isolated result applies to zero or one match, while the table reports the full 100-row page from `sidecar_burner_logins_test.go:311–366`. The table used three runs of 100 iterations per variant.

<a id="r40"></a>

## R40 · Medium measurement risk · The bridge fixture retains thousands of earlier network states

`sidecar/DESIGN-DETAILS.md:3302–3303,3383` calls for measuring a compile at 5,000 devices, with a separate target for a representative phone. I stopped the original 5,000-device benchmark while it was still building the input, above 11 GB process RSS. The benchmark begins its timer **after** building the network and getting its views (`sidecar/bridge_compile_bench_test.go:17–45,57–59`). For each ledger entry the test network holds another historical state at `config_state_test.go:285–294`. This particular view only needs the log's current state and head (`bridge_compile_test.go:130–161`).

I ran a [paired fixture](cases/bridge-history_test.go.txt) with `-run '^$' -bench '^BenchmarkReviewCompileStates$' -benchmem -benchtime=5x`. The comparison clears only the test history after binding each new device. Both versions keep the test network live through the last compile. The table shows the **whole Go heap** after a forced collection just before timing, plus the result size from the last call.

| Added devices | History entries kept | Heap with history | Heap with history cleared | Targets in each result |
|---:|---:|---:|---:|---:|
| 250 | 752 | 96.51 MiB | 47.70 MiB | 249 |
| 500 | 1,502 | 253.0 MiB | 65.85 MiB | 499 |
| 1,000 | 3,002 | 831.5 MiB | 105.3 MiB | 999 |

The excess heap grew from 48.81 to 187.15 to 726.2 MiB, nearly quadrupling at each doubling. At 1,000 devices compilation itself allocated about 6.20 MB and 47,218 objects per operation in both variants. These were separate fixture instances. Matching counts alone do not establish byte-identical policies. The large setup RSS cannot be attributed to a single policy compile.

**5,000-device comparison.** With the history cleared, setup ended at 675.7 MiB of Go heap and the last compile returned 4,999 targets. Across five compilations the mean was 30,946,489 B/op, 235,356 allocations/op and 1.878 s/op. The original setup did not finish, so there is no paired speed comparison at this size. The five-iteration timing on this shared Linux host leaves the 200 ms reference-phone estimate unverified. Retaining less history helped this fixture reach its timing loop.

**Repair and check.** Give this benchmark a builder that only retains the current state. Leave tests of historical folds unchanged. Compile a single small ledger both ways and compare all normalized targets, rules and denials. Record setup, compile allocations and peak memory separately. Rerun the design's large cells on each reference device before claiming the time budget.

## Browser payloads

The stripped and packed `sidecar_http` check reported **66,865,539 bytes**, above the 41,943,040-byte goal but under the acknowledged 74,965,628-byte failure threshold. The named page-main check completed at **191,812,147 bytes** against 200,000,000, with 100,000 data segments. The packer itself targets that segment ceiling. The page-main byte headroom is 8,187,853 bytes. See `sidecar/check/size_gate_test.go:38–85`, `check/settings_test.go:265–273` and `sdk/js/cmd/packwasm/main.go:83`. Measure the individual auxiliary programs, actual transfer bytes, worker startup and working memory independently. The page-main and HTTP measurements are for separate builds.

### How close the other builds are to their limits

I also built three version-stamped programs with the SDK make targets. Each packed module passed `WebAssembly.validate` and a gzip round trip. Here, packed means the WASM bytes before transport compression. The gzip column uses Node’s default `gzipSync` as in `mmm/sidecar.ur.io/stage.mjs:65–78`. I checked the staged load and kept sizes against the actual whole program using a local host-list fixture.

| Program | Packed bytes | Gzip bytes | Data segments | Limit in bytes | Remaining bytes |
|---|---:|---:|---:|---:|---:|
| Page main | 191,812,199 | 47,052,715 | 100,000 | 200,000,000 | 8,187,801 |
| Storage | 40,619,238 | 10,504,123 | 41,219 | 42,996,908 | 2,377,670 |
| Whole | 198,891,829 | 48,776,734 | 100,000 | 200,000,000 | 1,108,171 |

The whole program has **0.55%** headroom. It replaces the main during the storage transition at `mmm/sidecar.ur.io/v1/worker.js:998–1006`. Storage is an auxiliary program, with the tighter allowance of the recorded baseline plus 10% rounded up. See owner decision 1492 at `sidecar/DESIGN.md:1512`, `check/settings_test.go:271–300`, `check/size_page_test.go:135–157` and `sidecartest/pagesize/pagesize.go:92–94`. Do not add the two alternative mains to estimate a normal page load. Verify the exact release build and its cold and cached starts. These local sizes do not establish download times or browser working sets.

The page make target produced the module but reported a permissions error copying the runtime script to the staging directory. The script present in that directory was byte-identical to Go 1.27.5's copy. Copying the runtime into a separate staging directory passed the SDK’s own pairing check at `sdk/js/Makefile:211–221`. That check alone leaves the full target and combined staging to be verified.

## What the many-agent tests measure

`sidecar/INTEGRATION.md:22823–22831` specifies a shared log sync for MANY-1. `state_network_log_test.go:555–615,774` starts 200 writers, checks how a sync covers the waiting batch, and separately checks recovery and appends during a checkpoint. All three log cases passed in the focused run, along with the three MANY-3 recorder tests and both MANY-14 allowance tests. The writer count here cannot substantiate a full-agent throughput claim.

The full desktop case is MANY-13 at `INTEGRATION.md:22943–22951`. `harness_many_test.go:23–69` explicitly skips unless given a duration. The ten-minute case runs 200 agents in separate runs, with a scripted model and local record. `harness_many_export_test.go:458–463,539–595` pools waits across tools and agents for the p95 gate of **under 100 ms**. It also compares per-agent call and text counts and caps the maximum observed text lag at **1 second**. Preserve all of those checks. Report each tool's distribution too, so the aggregate cannot conceal a slow infrequent operation. A shared build host cannot establish the isolated desktop target.

<a id="r34"></a>

## R34 · Low · A pasted conversion amount allocates quadratically on the UI path

**Inherited.** `sdk/bittensor_convert_screen.go` is the same blob (`6c6ccbc37265`) at the SDK integration tip and merge base. A normal short entry is inexpensive. A long entry with leading zeros is valid and gets expensive even when its value is tiny.

Android `ui/wallet/BittensorConvertScreen.kt:225–233` passes the text after each edit to `BittensorConvertViewModel.kt:82–85` on the main thread. The shared input at `ui/components/URTextInput.kt:64,114` forwards it unchanged. `sdk/bittensor_convert_view_controller.go:330–336,409–416,429–436` parses synchronously under the state lock. The typing pause delays the later estimate. The parser at `bittensor_convert_screen.go:273–302` grows a string one digit at a time, then trims leading zeros and checks lengths.

I compiled the unchanged functions at lines 267–314 as a small Go package with the original parser test at `bittensor_convert_view_controller_test.go:907–943`. With three Go processors, three iterations and two runs, 2,048, 4,096 and 8,192 ASCII digits ending in one allocated 2.23, 8.96 and 35.80 MB per parse. The alternative in the [comparison case](cases/amount_comparison_test.go.txt) allocated zero bytes per parse and matched the original on the existing examples, every string of length zero to four over eleven selected characters, and extra boundaries. These are cumulative allocations in the parser alone.

Accumulate the value and count digits in one pass. Ignore leading integer zeros and reject too many significant whole or fractional digits immediately. Preserve both accepted digit families and separators. Re-run in the SDK with `go test -run '^(TestBittensorConvertParseAmount|TestReviewAmountParity)$' -bench '^BenchmarkReview(Linear)?Amount$' -benchmem -benchtime=3x -count=2 .` after copying the test into a scratch checkout without the `.txt` suffix. Include a paste followed immediately by an edit on Android.

<a id="r35"></a>

## R35 · Medium · Search journal appends repeatedly enumerate the whole backlog

The shared Git publication at `sidecar/evs_git_publish.go:922–933` has already sent the push when it calls `noteGitPublished`. That notification runs the journal callback synchronously. In `sidecar/repo_index.go:72–81,220–242,284–304`, the host holds its state lock while committing the new journal unit. An indexing error leaves the Git push valid. The next companion push is separate, but the journal cost is still on this return path.

* `sidecar/evs_index_journal.go:227–237,352–388` writes one unit, then takes a listing and sums every stored size under the journal lock. Starting empty, **N** commits with no drain or stripping visit **N(N+1)/2** returned entries. At 1,000 units that is 500,500 entries before counting any other work.
* `sidecar/state_store.go:187–206` and `keys_keychain.go:606–631` settle pending writes, list the backend and copy the results. `state_backend_os.go:268–317` walks the directory, calls `Info` for each matching file and sorts the entries. Even fast metadata calls accumulate. Unrelated publications using this host can queue behind this one.
* Above the budget the loop sorts sequence numbers, opens and decodes older units, strips eligible rows and lists the store again after each rewrite. An already stripped unit remains on disk for recovery. `settings.go:1578–1579` and DESIGN-DETAILS lines 172–173, 897 specify five minutes between normal companion publications and a 64 MiB journal setting. Stripping reduces retained data. It cannot remove the metadata needed to republish.

Maintain a recoverable total and the oldest unstripped position for each journal. Reconcile once on open, invalidate after uncertain writes and account for the sealed size on replacement and removal. Keep the journal's publication order while narrowing the scope of the host lock. Test normal drain, restart, erasure, sent units, stripped replay and an interrupted size update. Check the number of directory entries visited and the other repo's commit latency at a growing backlog.

<a id="r39"></a>

## R39 · Medium · The replay benchmark includes part of a second replay in its standard metrics

`sidecar/config_records_replay_cost_test.go:85–125` runs the timed replay, stops the timer and records µs/record, then does a second replay with forced collections to measure live heap. The callback at 92–93 always defers `StartTimer`, even on the initially stopped pass. After the first sample the live measurement restarts the benchmark clock. Go 1.27.5 `src/testing/benchmark.go:138–163` also accumulates allocated bytes and allocation counts across these intervals. The contamination per operation depends on the iteration count.

With one iteration, the 10,000-record and 2,000-device ordinary run reported 4,644 µs per record. That implies about 46.44 seconds for the timed pass. The default ns/op instead represented 99.91 seconds. In the small configuration the comparable pair was 98.23 and 219.95 seconds. Ordinary rounding cannot account for those differences. The custom metric is recorded before the extra pass.

[Keep the timer stopped during the live-heap pass](cases/replay-timer.patch), or put the heap sample in a separate measurement. Assert that the elapsed time is unchanged across that pass. Recheck consistency of ns/op, the custom metric and the requested record count with one and several iterations. Do not derive throughput or allocation budgets from the original standard counters.

### What the samples do show

| Requested records | Standing devices | Sampled peak above initial heap, ordinary / small (MiB) | Sampled live maximum, ordinary / small (MiB) |
|---:|---:|---:|---:|
| 1,000 | 200 | 22.98 / 12.00 | 0.458 / 0.458 |
| 10,000 | 200 | 249.4 / 78.75 | 34.03 / 34.03 |
| 10,000 | 2,000 | 484.9 / 118.2 | 32.07 / 32.07 |

These are sampled differences in HeapAlloc, with the first sample at a replay step. The live pass forces collections every eight steps. See `config_records_replay.go:37,245–256`. The small setting uses one Go processor and a soft memory target 10 MiB above the initial runtime observation. It still reached an extra 118.2 MiB at a sample. That target cannot promise 10 MiB of working space. Measure a cold start and concurrent foreground work on the actual phone, including wall time, peak resident memory and time until usable.

<a id="r46"></a>

## R46 · Medium qualification failure · The 50-app run left a sidecar listed after stop

**Evidence.** `sidecar/DESIGN-COMPUTE.md:26039,29604` and CO-200 require per-run cleanup. The hosted fixture in `sidecar/cli/daemon_go_apps_fifty_test.go:194–268,315–365` started 50 real engine runs in 55m52s on this shared host. The first ten returned from main and cleared their checks. In the next group, the first app reported the requested stopped state. After the fixture's 20-minute wait, the caught-up configuration log still showed its sidecar admitted with no revocation time. The test failed after about 82 minutes. It stops checking that app at the first remaining resource, so this result says nothing about whether a listener or client was still active. It also leaves the other three shutdown modes unqualified at this scale.

**A difference in the contracts.** At `sidecar/go_app_run.go:83–85,114` the default leave timeout is two seconds. `go_app_join.go:12–13,38,547–617` attempts revocation, logs any error, erases the keys and attempts client removal with a separate timeout. Admission is time limited. The single-run, device-storage and deliberately slow-log tests at `cli/daemon_go_apps_join_test.go:534,539,666–688` passed. The last specifically allows an unrevoked row on a delayed log if the API client was removed. The 50-app test instead always expects the row to be gone or revoked at `cli/daemon_go_apps_fifty_test.go:317–323`. That fixture has no recorded leave result to distinguish slow service from a lost operation.

**Separate expiration check.** The pending server profile passed `server/model/network_client_ephemeral_child_test.go:123–170` using a private database. Its 50 app clients stayed active through the pre-expiry check. A reaper pass at a simulated 36 minutes after the last lease update left zero of those active, preserving the unrelated and parent clients. This verifies the lease fixture. It does not establish what happened to the log entry in the 20-minute test.

**Action.** Record the leave result and duration for each resource. Verify client removal, listener closure, storage lease cleanup and expiration independently even if the log is delayed. Repeat with a bounded delay and with the normal service, vary the number of simultaneous stops and verify the server reaper at `server/model/network_client_ephemeral_child_test.go:123`. Require either acknowledged revocation or the documented bounded cleanup path before treating the scale check as passed.

The separate 50-run simulation at `sidecar/go_app_many_test.go:76` and the 50-file engine test in `sidecar/goappengine/engine_test.go` both passed. They do not exercise the same hosted cleanup and admission path.

<a id="git-heap"></a>

## Streaming and storage working sets

The root suites ran the heap probes in `sidecar/evs_heap_probe_test.go:58,130–171`. These are sampled increases in live Go heap over the fixture baseline. A short transient can fall between samples. Cumulative allocation, memory held outside the Go heap and the process's peak resident set answer different questions.

| Operation and source under `sidecar/` | Observed growth in bytes |
|---|---:|
| Normal fetch, `git_fetch_working_set_test.go:117–153` | 1,268,680 |
| Lazy fetch, same file at 162–205 | 1,130,912 |
| Write 41,947,361 bytes at the tip with up to four concurrent uploads, `evs_git_write_at_tip_working_set_test.go:101–138` | 2,974,536 |
| Read and stream back a 60 MiB head, `evs_config_head_working_set_test.go:181` | 1,272,400 |
| Read a 33,654,432-byte head, `evs_read_working_set_test.go:320` | 1,206,968 |
| Upload 50,335,969 bytes across 12 segments, `evs_upload_working_set_test.go:397` | 1,696,352 |
| Queue then deliver 12,583,233 bytes, `evs_queue_probe_test.go:41,56` | 1,051,512 then 1,420,096 |
| Forward 65,536 community log entries, `bridge_forward_community_test.go:1572` | 1,631,600 |

The 33,654,432-byte head read allocated 16,809,432 bytes in total during that run. The lower live heap shows reuse and reclamation. At `evs_moved_working_set_test.go:55–79`, folding a history in 472 log calls used 1,598,056 additional live bytes. The positive control retained 60,000 statements at once and grew by 251,109,448 bytes. This illustrates the memory benefit and the need to measure the round trips separately.

The part-size test at `evs_epoch_map_working_set_test.go:468` processed 42,000 paths under two different limits. Fourteen smaller parts used 2,168,792 bytes of growth and two large ones used 14,509,400 bytes. Both stayed below their respective 4 and 16 MiB limits. Setting a shared threshold without the part size would misclassify this case.

<a id="r47"></a>

## R47 · Medium qualification failure · The 10,000-write case stopped before checking the watcher

WASM-15 is P0 for M13a at `sidecar/INTEGRATION.md:24345–24353`, following CO-199, CO-210 and DESIGN-COMPUTE §58.5.1. It asks for ordinary changes within five seconds and for every final value after a burst. All 12 cases in `sidecar/go_app_watch_test.go` passed, including the five named in the schedule. The daemon case exercises an additional path.

In `sidecar/cli/daemon_go_apps_watch_test.go:289–301` the create, rewrite and nested-create plus removal took 599 ms, 1.048 s and 1.198 s overall on this host. With the fixture's time factor set to five, the concurrent write phase logged **29 min 57 s** and the test then stopped with `503 EVS_REFUSAL_UNAVAILABLE` and `evs: path absent`. This is a failed end-to-end check. It gives no measurement of the time the watcher needed to catch up.

At lines 305–333 a 10,000-file batch runs alongside 20 writers doing two writes each. A further batch changes or removes 1,000 paths. The code combines all their errors. `daemon_go_apps_join_test.go:373–379` stops on a nonempty result, before the final content assertion at `daemon_go_apps_watch_test.go:341`. A failure of the first batch can also affect later removals.

Label each writer's result and record the committed version before doing dependent updates. Time storage acknowledgement and watcher convergence independently. Recheck with the same competing writers at smaller sizes and the full size, then verify every path against the last committed version. Keep the full qualification open until the 10,000-file case passes on the release configuration.

<a id="r55"></a>

## R55 · Medium · The replay benchmark skips its 500-entry checkpoints

`sidecar/config_records_replay_cost_test.go:16–18,41–65` describes a base every 500 entries and at the end. The loop checks for a count ending in 499 before adding a pair of entries. Once a fold advances the count to 500, the loop sees only even counts. It can no longer see 499 modulo 500. The last pair reaches the requested even total, then the final fold adds one more entry. This logic is unchanged in the second survey.

The [counting model](cases/replay-layout.py.txt) follows the fixture’s increments. The initial base contributes one entry, each of 20 members contributes two and each additional standing device contributes one. See `config_state_test.go:217,263–268,275–295,313–326,390–393,446–457` and `config_admit_test.go:20–25`. The worker loop adds admission plus either removal or a tick. The table is a calculation from the source.

| Requested entries | Standing devices | Last periodic base | Final base | Gap to final base |
|---:|---:|---:|---:|---:|
| 1,000 | 200 | 500 | 1,001 | 501 |
| 10,000 | 200 | 500 | 10,001 | 9,501 |
| 10,000 | 2,000 | 2,500 | 10,001 | 7,501 |
| 100,000 | 200 | 500 | 100,001 | 99,501 |

The benchmark measures a different workload from the stated one. The error is in checkpoint spacing. At `config_records_replay_net_test.go:50–60` the reader applies entries through the fold, excluding the final base. For the four requested sizes the number it replays still matches the divisor at line 120. This is independent of [R39](#r39). The first run yielded all six smaller samples before I stopped the 100,000-entry case under host memory pressure. I have no completed timing for that case.

Document that the requested record count excludes the last base. Schedule folds per entry and test the boundaries immediately before, at and after each checkpoint. Where a pair must stay together, reserve room for it or specify the allowed deviation. Assert the actual entry numbers, gap lengths and final replay count separately from elapsed time. Keep a sparse-checkpoint workload if useful and name it explicitly. The [fixture comparison](cases/replay-layout_test.go.txt) records the original expected discrepancy for 1,000 entries. Replace its expectations with the intended layout when correcting the generator.
