# Design cases, schedule and evidence

The [case index](case-index.tsv) covers all 798 distinct case IDs in `sidecar/INTEGRATION.md` §10.10 at the reviewed revision. For each ID it gives the priority, heading line, server primary test if any, planned and scheduled variants, further scheduled tests and their variants, live-leg flag, and source locations. A dash means the field does not apply or no entry for that field was found. A live-leg flag comes from the TSV inventory. A dash in that column does not rule out device work in the plan.

This is a **source and schedule cross-check**. Execution results are separate. I parsed the headings and priority lines, associated the literal Go test names and the three suffixed NOTICE-7 deletion checks, and joined them with `server/sidecare2e/user-tests.tsv`, `scheduled-tests.txt` and current Go declarations. The join uses the longest matching primary name with a capitalized suffix for additional tests, following `server/sidecare2e/run.py:61–140`. I excluded testdata declarations from the evidence, required the primary declarations to be in the actual server package, and kept multiple source locations for companion tests. Names alone cannot establish that the assertions are sufficient or that the test runs on a given build.

<a id="r27"></a>

## R27 · Medium · The integration totals and generated schedule are stale

| Measure | Recorded in INTEGRATION | From the two reviewed trees |
|---|---:|---:|
| Cases in the server inventory | 619 | 620 |
| P0 in that inventory | 294 | 295 |
| Primary variants planned | 709 | 710 |
| Primary variants scheduled | 702 | 703 |
| Distinct additional tests scheduled | 643 | 643 |
| Server `sidecare2e` suite, nightly / full | 40 / 288 | 41 / 290 |
| Cases with a live leg in the inventory | 53 | 53 |

Rebuilding the tables with `server/sidecare2e/schedule_tables.py:83–115` in a temporary file changed exactly the counts, suite and WASM sections. `server/sidecare2e/user-tests.tsv:45`, `scheduled-tests.txt:225` and `user_wasm15_test.go:80` include WASM-15. The plan defines it at line 24347 but omits it from the summary at lines 25654–25660. This leaves a P0 hosted check for app folder changes invisible in that table. Require regeneration against the same server revision as the candidate. Check the generated text for drift and update the prose at line 401 and the opening of DESIGN-E2E-COVERAGE. Retain the dated build 1029 results as history.

**What is scheduled.** All 620 primary names resolved. The current schedule contains 1,379 unique user test and variant pairs including 676 pairs for additional tests. 615 primary tests have at least one variant scheduled. STORE-4 uses a further erasure test for one variant. SITE-2, TIER-12, TMPL-16 and SCOPE-15 each have other coverage. HIMP-13 has an explicit hold with a separate closed-trial check. See `scheduled-tests.txt:601,678,808,908–909,1324–1325,1406`. Do not equate a missing primary variant with an unexplained omission, or a scheduled variant with a successful run.

**What the server count leaves out.** The detailed plan has 417 P0, 360 P1 and 21 P2 cases. Of these, 178 are outside the server inventory, including 122 P0s. Of the 178, 173 name at least one matching Go test. Most are package or feature-specific checks. The following five need a different kind of evidence.

| Case | Review |
|---|---|
| SITE-8 | `mmm/ur.io/react/tests/privacy-heading.test.mjs` checks the localized privacy headings. Keep the six-language rendering check. |
| SITE-9 | `products-stack.test.mjs` and `products-stack.browser.test.mjs` cover the layers and connections. Confirm the breakpoint and interaction behavior with browser results. |
| SITE-10 | I independently recounted newline bytes at the eight commits in `mmm/ur.io/react/src/data/repoLines.json` dated 2026-12-25. All eight counts matched. I also verified all 32 stored commit deltas against first-parent diffs, including one baseline per repository. Three changes per repository are replayed. This validates the committed snapshot, independently of whether a refresh can reach its public sources. |
| TUNE-9 | `sidecar/tuning/search.go:174` and `sidecartest/conformance/harnessbench/setting.go:142` both use `bench/paired.Resample`. Compare identical rounds, thresholds, draws and percentile settings for the verdict. |
| GITH-17 | The design at line 24167 explicitly records the missing phone test. Require clone, commit and push with the app's harness on a physical Android device and iPhone. |

## Reference maintenance

Across the 21 current DESIGN files I checked 12,375 relative links against the recorded trees. 12,363 resolved under the Markdown heading and explicit-anchor rules used. The other 12 are a missing historical test path in DESIGN-E2E-COVERAGE at line 797, an old GPLAN anchor in DESIGN-SECOND-PASS at line 143 and ten links in DESIGN-REVIEW-RESPONSE to earlier headings of DESIGN §§7.10, 10.6 and 10.9. The old Google AI plan was withdrawn under decision 1599. For historical claims, link to the reviewed revision. For current guidance, use the current section or successor test after verifying it describes the same behavior.

<a id="r32"></a>

## R32 · Low · Twelve design links no longer lead to their evidence

Of 12,375 parsed local reference occurrences in the 21 current design documents, 12,363 matched the target path and any requested anchor at the integrated tip. I checked the 12 exceptions against the current headings, tests and decisions.

| Source under `sidecar/` | Disposition |
|---|---|
| `DESIGN-REVIEW-RESPONSE.md:1892,1898,1908,1966,1994,2090,2099,2143,2171` | Ten links, two on line 1908. Their MLS-era fragments resolve on the eight older sidecar tips and fail on the two latest trees. Keep the original assessment dated. Link the updated topics at `DESIGN.md:9925,12450,12830` (§§7.10, 10.6 and 10.9) or point explicitly at a historical revision when explaining the old mechanism. |
| `DESIGN-E2E-COVERAGE.md:797` | The historical delivery row points to `sidecartest/gkmschedule/key_delivery_v0_test.go`, removed in `6314af6b40`. Compare the new assertions in `key_delivery_test.go:80,161` with the exact historical coverage before crediting the replacement. |
| `DESIGN-SECOND-PASS.md:143` | The `gplan-1` link leads to an absent integration gate. The anchor in the history file does not restore the target in the integration file. Mark this account as superseded by owner decision 1599, `DESIGN-COMPUTE.md:22476–22478` and `INTEGRATION.md:24537–24538`. Leave the ten withdrawn cases retired. |

Add a relative-link and fragment check to design regeneration. Resolve each against the same commit as its source. Separate historical references from the active acceptance inventory. This check covered local references only.

<a id="r36"></a>

## R36 · Medium test failure · The plans price test lacks its ledger prerequisite

**First survey.** The [newer source](changes.md) changes this check.

In the default server build 48 of 49 selected API checks passed. `TestComputeTiersPlansAtProYmlsPrices` received 503 at `server/api/compute_tier_prices_test.go:118`. I repeated the five price and ledger checks together. The same test failed while the other four passed, including the test that explicitly requires 503 without the linked ledger.

The anonymous feed still goes through `server/api/sidecar_handler_mount.go:128,271–297`. The MG-C1 test at `server/db_migrations_sidecar.go:72–75,88,257–261` uses linked migrations. The marker is in the pending build at `server/db_migrations_sidecar_pending.go:1,2759–2774`. The test sets the return value of the downstream price reader only. The preceding cache test at lines 57–68 supplies the linked state explicitly. The refusal case at `sidecar_handler_mount_test.go:305–326` supplies the opposite state and checks the retry answer.

A temporary test-only edit set the linked state for the price test. All five focused cases passed, including the separate unavailable response.

Keep the readiness rule. Set up the price test's own ledger fixture using the cache test's existing helper, or run its price assertions in the linked profile and keep an explicit refusal test in the default one. Require both variants in CI. A 503 here gives no evidence about the price calculations, or about availability on a deployed profile.

<a id="r37"></a>

## R37 · Low · The compute registers and a plan decision reference are stale

I counted unique leading decision and question IDs in Appendices A and B of [all 18 main and compute document versions](registers.tsv), excluding the later QD implementation log. Each of the nine versions of DESIGN.md agrees with its register totals. At the integrated revision the counts are 619 and 261. In DESIGN-COMPUTE the declarations at 27091 and 27874 say 788 and 723. The tables at 27095–27870 and 27878–28584 have **776 decisions and 707 questions**, with no duplicate ID in either. The versions at `e05822d1c012` and `e0c2a5a89abc` also have different stated and actual totals. Generate the headings from the rows and compare both the count and the expected IDs at build time.

There is also a valid link to the wrong subject. DESIGN-COMPUTE lines 22478 and 28432 and DESIGN-SECOND-PASS line 141 refer the Google plan withdrawal to decision 1599. Q-GPLAN-1 explicitly marks the old answer as replaced. The owner entry in `DESIGN.md:1567` and `design/source/owner/DECISIONS.md:9345–9347` is about Grok. Decision 1707 carries the updated site direction and repeats the mistaken attribution. Correct the source record and cross-references without reintroducing the retired plan. The implementation at `sidecar/plan_models.go:166`, `sidecar/plan_views.go:92` and `sdk/sidecar_plans.go:266–291` agrees on ChatGPT and Grok. The SDK list, fake-host connection and Grok notice tests passed.

<a id="r43"></a>

## R43 · Low · Seven declarations fail the source comment check

**First survey.** The [newer source](changes.md) changes this check.

The Sidecar root suite reported seven findings in `TestEveryRootDeclarationHasADocComment`. Its AST check at `sidecar/style_test.go:21–57` applies `CODESTYLE.md:72–73`. The type and four methods at `sidecar/support_client.go:71,73,77,88,92` lack declaration comments. The two comments at `sidecar/search_tools.go:882,906` begin by repeating the method name. These are source-check failures with no apparent runtime effect.

The same test failed on a separate run against the unmodified source. I changed only those comments in a scratch copy, then ran the same binary against that copy. It passed. Describe the distinction between a retryable busy result and the error shown to the caller. Explain the ID conversion once for the group and once for a hit. Keep the test enabled.

The first root scan also reported 22 positional struct literals, all in the table at `sidecar/acl_save.go:688–709`. The separate rule at `style_test.go:205–217` requires field names. The second survey supplies `key` and `part` on every row. Both the scanner and its planted-example check passed against the newer source. This concerns the table's source form, with no observed change to the policy data.

<a id="r44"></a>

## R44 · Medium · A passing compute matrix leaves every row pending

The current list has **44** compute invariants at `sidecar/DESIGN-COMPUTE.md:593–638`. The introduction in `DESIGN.md:3619` stops at IC-24 and covers IC-25 separately at 3595. D-CTRUST-1 in the compute design at 1212 and 27098 still says IC-25. QD-1443 at 1224 explains why the list itself controls. Correct those summaries and the row at 29170. In the source, the matrix does include all 44 IDs.

All five matrix checks at `sidecar/compute_invariants_test.go:2146–2272` passed. The existence check logged **178 pending rows**. The order starts with M10 at 103–116 and the accepted milestone is still M10 at 150–152. Lines 1966–2011 treat later rows as pending, and record sibling rows without reading the other repository. The test is doing what the current gate asks. Its success establishes neither the complete mapping nor execution of those checks.

I compared every row to the source at the integrated tips and to the completed local trials. The [per-row results](compute-checks.tsv) give the line in the requirement, the owning matrix row, package, declared test, first source match and outcome. A row can link to several tests. The same test can support several rows.

- 104 rows have all the named tests at their stated locations. Six have some and eight have none of their named tests there. Another 60 have no test names.
- There are 268 test mentions and 251 distinct package and test pairs. **26 pairs are absent at the given location.** Four exact names occur in a different package. The two Engy checks at matrix line 950 are in `sidecar/computeservice/provider_engy_test.go:162,345`. The Saygm check at 958 is in `sidecar/infer_provider_saygm_test.go:68`. The Limited Use MCP check at 1108 is in `sidecar/mcp/tools_connections_mark_test.go:74`. All four passed under their actual packages.
- The other 22 names have no exact match in the integration source index. An absent name is a traceability problem. Some underlying behaviors have other tests. An unnamed row may be work that is expressly awaiting its gate.

Reconcile each name with its actual assertion and owner. Add a check for the pinned siblings and retain separate columns for source presence, execution and milestone acceptance. Test this by moving a named fixture to another package, then restoring the mapping. Raise the milestone only with the corresponding acceptance evidence.

### Follow-up on all 74 incomplete rows

The [related checks](compute-related.tsv) cover the 60 unnamed, eight missing and six partially mapped rows. They list 182 links to 172 distinct package and test pairs. Only the four explicitly identified moves match a missing name. Each other entry points to a related test, with a review note describing what to check or what remains outside its scope. A passing related test does not turn the corresponding row into a completed milestone. A row can discuss several missing assertions and a single test can cover a narrower condition.

<a id="r48"></a>

## R48 · Medium test failure · Notice routing assumes pending plan migrations

**First survey.** The [newer source](changes.md) changes this check.

`server/controller/compute_notice_test.go:31–75` runs in the default build. It sets up four plans and expects verified role lookup only for a compute plan and Team. The default controller run and a separate fresh database both failed. In each run, all five fixture attempts returned a missing verified state for ordinary Pro at line 73 and the Team update at line 67 hit SQLSTATE 42703. **The same test passed with `-tags sidecar_pending`**. Five separate store transition checks in `compute_plan_stores_test.go` passed in that profile too.

Two prerequisites explain the result.

1. `HintOverrun` at `server/controller/compute_notice.go:270–284` uses `ReadNetworkKeepsOwnStorage` before deciding whether to read roles. In `server/model/network_storage_plan_model.go:142–149,211–215,340–344,450–472` an unlinked profile has no hosting record and treats every paid tier as hosted. The compute fixture setter at lines 108–117 also returns before setting a tier without MG-C1. That build cannot distinguish both Pro cases as the test assumes.
2. `server/db_migrations_sidecar_pending.go:1,2270–2273` adds the column used to set Team. It is available to the tagged run. Retrying SQL on the same schema cannot provide it.

Move this four-plan test into its own tagged file so the pending test discovery in `server/test.sh:150–158` runs it. Keep the other notice tests in their appropriate profiles. Add a default-build case for the documented unlinked behavior without writing the pending column. Preserve the verified role requirement and verify the permitted recipients after loading a real test projection. The current empty projection tests the decision to consult roles only.

<a id="r49"></a>

## R49 · First survey · Four API tests conflate different service states

In the original default build at `server 1019af9f83db`, the package reported **454 passing tests and six failures**. Four failures concern service readiness. [R36](#r36) covers the separate price fixture. A sixth case ended with SQLSTATE `55P03` while waiting for a database lock. The lock case passed **five of five** isolated repeats. Its harness at `api/route_idempotency_group_b_model_db_test.go:56–64,94–123,213–229` holds a lock until both writes are waiting. The one-minute test deadline does not extend the two-second transaction lock limit at `server/db.go:92–108,1192–1194`. Record the arrival times at the lock in a loaded run. The cause of that particular timeout is unresolved.

| Original assertion | Observed | Distinct routes |
|---|---|---:|
| `api/agent_key_route_db_test.go:167` | Ten 503 responses where the check expected 403 | 2 |
| `api/agent_key_spec_test.go:225` | 115 responses of 503 where the check expected 403 | 23 |
| `api/revoked_key_route_test.go:132–135` | 78 responses of 503 where the check expected 401, with 70 related body differences | 39 |

A separate run of just these four tests against a fresh database repeated all four failures, including the same 203 unexpected statuses. The first two checks repeated assertions. The three sets overlap. All **203** status mismatches in these checks match the 39 methods and routes in the subsequent release-only list at `server 74c2e75d3039`, `api/unlinked_routes_release_test.go:9–53`. Opening a feature switch does not add its migrations. For example, `api/sidecar_handler_mount.go:22,128,256–276` deliberately reports an unavailable ledger before evaluating the caller. Do not count a 503 as evidence that a particular identity was accepted or rejected.

The updated test helper at `api/agent_key_spec_test.go:155–189,210–214` checks the retry header and public response, and checks the sign-in decision separately. The revoked-key sweep accounts for the whole list at `api/revoked_key_route_test.go:127–151`. The pending build has an empty list at `api/unlinked_routes_pending_test.go:7`. Keep both profiles in the gate. Each route leaving the unlinked set should receive the ordinary identity assertions in a linked process with the intended test schema.

The fourth failure was different. Two checks at `api/route_internal_gate_test.go:70` returned **500** where the fixture expects 503. This run recorded an absent `transfer_balance` relation. The subsequent `model/network_log_local.go:81–94` converts a failed plan read to an error. Check for the intended temporary failure in the no-database fixture and a real projection result in the dedicated database fixture. Avoid relaxing the assertion to accept every server error.

<a id="r54"></a>

## R54 · Medium test reliability · A wake-up check can run before its callback

`TestRevokeWakesTheRecordForItsNextLook` failed at `sidecar/identity_revoke_answer_test.go:448` on the first 30-second retry in the root suite. It passed all **64 isolated repeats**. This timer test uses a manual clock. The 30 seconds are a simulated delay.

The retry is scheduled by a goroutine at `identity_revoke_answer.go:469–481`. The fake clock announces the delay on `set` at `identity_revoke_answer_test.go:388–396`, before returning to the caller. At that point the test can advance the clock and call `fire()`. If registration is still in progress, `ClockAfterFuncAtAsync` at `clock_at.go:69–81` dispatches the callback on its own goroutine. The immediate, nonblocking read of `writer.wake` can then miss a signal still on its way. `wakeRecord` itself takes a lock before signaling at `identity_revoke_answer.go:441–449`.

I isolated the clock functions, fake clock and `recordWriter.signal` from the two snapshots. They are identical. In **100 repetitions** of the [controlled ordering test](cases/timer-order_test.go.txt), I paused registration after the announcement and let the callback signal only after the immediate observation. All 100 immediate reads missed it and all 100 received it by callback completion. Letting registration finish before firing produced 100 immediate signals. A further 100 repetitions with Go's race detector also passed the ordering checks. This shows a permitted ordering that explains the failure. The original run did not trace the order. There is no evidence here of a lost production retry.

Keep the check for a premature wake-up. After firing, wait for the expected signal with a bounded test deadline, or acknowledge that registration is complete before advancing the fake clock. Preserve the checks for 0, 30 and 60 seconds and add a case in which the callback completes asynchronously.

<a id="r57"></a>

## R57 · Medium qualification blocker · Every Linux mDNS profile stops while checking its inputs

**Expected.** `sidecar/DESIGN-E2E-COVERAGE.md:571,815` refers to the Linux native TUN and watch tests. The procedure in `sidecartest/mdns/README.md:15–33` combines the CLI at a pinned commit with test sources supplied by the checkout. Earlier successful runs are useful history. They do not establish the behavior of the new candidate.

**Observed.** `sidecartest/mdns/run.sh:3,6–30,67–77` copies the files, then runs `sha256sum -c` with exit on error. The ordinary packet and reflector-poll modes both fail on lines 1–4 of `SHA256SUMS` (packet, browse, multicast, reflector). All three watch modes fail on lines 1–3 of `watch.sha256` (daemon configuration, lifecycle, dial). This happens before the checkout, build, or privileged networking phase. From the Sidecar root the two independent checks are

```sh
sha256sum --check sidecartest/mdns/SHA256SUMS
sha256sum --check sidecartest/mdns/watch.sha256
```

I ran only the launcher's input stage through line 77 in scratch for all five modes. All five failed. With the fixtures from `e05822d1c012` restored under the same manifests, all five passed the input stage. I compared every manifest entry at the following tips, counting mismatches per list.

| Sidecar commits | Packet inputs | Watch inputs |
|---|---:|---:|
| `ecd9dbb83495`, `944dbe5ba4b1`, `ea684bb9f7c8`, `c55134a3b99e`, `b4dac6fb6f08` | 4 of 6 | 3 of 6 |
| `160ad8e79664`, `e0c2a5a89abc` | 1 of 6 | 2 of 6 |
| `e05822d1c012`, `160701370dba`, `edf35a32344c` | 0 of 6 | 0 of 6 |
| `7801cddc81a9`, `04f215d6c317` | 0 of 6 | No watch list |

**Why replacing the checksums alone fails.** Lines 87–116 install the supplied tests into the pinned CLI before compilation. At both `source-pins.txt:1` (`c5a14e7fb3a1`) and `watch-source-pins.txt:1` (`1ec1ee20f151`), `cli/bridge_discovery_app.go:8` declares `package main`. All seven changed tests now declare `package cli`. Pairing that source file with just the packet test or just the lifecycle test reproduced the mixed-package diagnostic from `go list`. The corresponding earlier pairs were both package `main`.

**Repair and check.** Decide which result is needed. To reproduce the archived run, carry the exact historical test inputs separately. To qualify the candidate, update both source lists, check the file presence and replacement assumptions at lines 102–111 and compile the revised test set before recording new checksums. Keep both the manifest and package checks in ordinary CI. Require the five actual native runs and their receipts on a suitable test host. This finding concerns reproducibility. It does not establish a defect in discovery or withdrawal on a running device.
