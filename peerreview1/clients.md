# Consent, routing and account interfaces

Paths start at the sibling repository name. Numbers refer to the commits in the [scope record](scope.md).

<a id="r04"></a>

## R04 · High · The first mail from a connected harness still follows the old approval rules

**Expected behavior.** DESIGN-THIRD-PASS §18, CO-296 and CO-297 (lines 1952–2001) replace decisions 280 and 613. An ordinary connected harness needs approval for its first message of a session. A person can limit that approval to one mail. A new recipient, a new session or reading untrusted content can require approval again. The exceptions for jobs launched specifically for mail remain. The document records branch work on sending and an outstanding app card.

**Observed behavior.** The MCP registration advertises immediate delivery to members, enables multi-use approval and forwards the requested count through `McpUses` at `sidecar/mcp/tools_mail.go:1012–1035`. In `sidecar/mail_send.go:597–626` the send path can require a gate for certain messages, scheduled scopes and runs with untrusted content. An ordinary member-only send from a clean run reaches delivery immediately. The standing-recipient shortcut has the same problem. I found no check for the session's first approval in that path. The special `asksEach` flag is set on a spam report (`mail_spam_report.go:507`), and does not implement the MCP session rule. The MCP tests at `tools_mail_test.go:884–907,1013–1037` explicitly expect the previous behavior.

**Change and test.** Apply one session decision across MCP and shell sends, before either shortcut. Bind approval to the full draft displayed, including recipient classes and attachments. Retain the draft on refusal. Test the first message, one-time choice, ordinary follow-up, new recipient, untrusted read, draft change, revocation from another device and resumed session. Exercise a mail-specific launch separately.

<a id="r05"></a>

## R05 · High release dependency · Default traffic and ordinary DNS still take different routes

The draft `sidecar/TUN.md:3,51–75` explicitly leaves R-1, R-2 and R-5 for CO-293. DESIGN-THIRD-PASS §23 also marks it open. Do not present the current full-tunnel setting as covering ordinary DNS or enforcing a fixed local-route list.

The host inventory includes its resolvers. `sidecar/cli/tun_device.go:359,1215–1225,1317–1326` passes selected addresses to `SetCarved`. `cli/tun_carve.go:31–40` and `cli/tun_helper.go:390–395` retain routable addresses in `Keep`. Look at `cli/ur-tun-helper/tunnel_linux.go:228`, `tunnel_darwin.go:170,192–195` and `windows/tunnel.go:223,250–253`. Linux also assigns the link only selected DNS zones and disables its default DNS route at `resolved_linux.go:60–81`. The mock bus expects that at `resolved_linux_test.go:71–82`. A user can see default traffic on the tunnel while ordinary lookups still reach the host resolver.

Use the fixed local ranges in `sdk/tunnel_local_routes.go` and the tunnel resolver when carrying default traffic. Verify public, private and split-resolver queries on each OS, both IP families, a change of resolver, a pre-existing more specific route, reconnect, helper restart and teardown. Keep the device-only mode's split DNS. My evidence here is source and the Linux mock, without changing any host route.

<a id="r06"></a>

## R06 · Medium · Account creation omits agent policy

DESIGN-MCP §51.5 (line 271) and D-AG-3 specify Owner-created agent keys in Account. `mmm/ur.io/react/src/app/screens/ApiKeys.jsx:326` passes a name. `src/auth/api.js:1517–1518` sends only that name. The server stores policy only when `Agent` is supplied (`server/model/account_api_key_model.go:52–55,188–192,264–267`). The site's `src/data/mcpPage.js:115–122` directs users to the API for caps. Users following the account flow get ordinary API keys.

Offer separate ordinary and agent creation paths. Send policy in the creation request. Read back the cap, expiry and locations after reload, with explicit zero separate from absence as in `sdk/api_agent_key.go:35–100`. Check cancellation, revoke and usage from Account. Keep the site instructions consistent with what can actually be done there.

<a id="r09"></a>

## R09 · Medium · Mail deadlines are still entered and shown in UTC

DESIGN-THIRD-PASS §22, CO-265 and CO-295 (lines 2202–2232) cover display and zone-less input. They explicitly leave the mailbox and several CLI displays open. `sidecar/cli/cmd_mail.go:752–756` shows receive and serve cutoffs in UTC. `cli/cmd_mail_tls.go:192–207` interprets bare dates from midnight UTC and formats the end with an explicit UTC suffix. This can shift the effective calendar day at the network.

Parse bare dates in the network zone and format instants using the offset at that instant. Indicate fallback to the device zone. Keep signed times and quota days in UTC. Exercise dates near midnight and a daylight-saving transition, two devices in different zones, explicit offsets and a missing setting. Compare agent text, CLI output and mailbox grouping.

<a id="r12"></a>

## R12 · Resolved since the first pass · The storage reason now reaches all four readers

The earlier mismatch concerned decision 1744 and the `git`, `git_file` and `new_readers` reasons. The integrated pin has them in `sidecar/storage_brought.go:29–43` and `sdk/sidecar_storage_brought.go:44–59`. The readers now map the reasons.

| Reader | Source |
|---|---|
| Web | `mmm/ur.io/react/src/app/sidecar/areas/storage/broughtWords.js:26–28` |
| Android | `android/app/app/src/main/java/com/bringyour/network/ui/account/storage/StorageBrought.kt:72–79` |
| Apple | `apple/app/network/Main/Sidecar/Storage/StorageBrought.swift:91–98` |
| Linux | `linux/app/src/sidecar/storage/StorageBrought.hpp:119–136` |

The separate local M6 tip differs from its merge base in three test files only. Retain a mixed-export UI test and a generic fallback for future reason IDs. This closes the missing-mapping finding at source level.

<a id="r17"></a>

## R17 · Medium · An account rejection test races a socket close

The Linux helper checks the peer account **before** reading a hello at `sidecar/cli/ur-tun-helper/main_linux.go:109–119`. The test server closes the socket when `serve` returns. The client treats a write failure as fatal (`helper_linux_test.go:247–288`). `TestAnotherAccountIsNotHeard` at lines 727–738 nevertheless writes a hello to the peer that it expects to have already rejected it.

The stock non-root Linux helper suite, omitting real-kernel tests, passed 36 tests and failed this one with a broken pipe. In a separate 120-run selection it failed 85 times and passed 35. A test-only overlay removing line 734 passed 120 of 120. The check for the rejection reason and absence of a packet device remained. The test failure gives no evidence of unauthorized tunnel creation.

Wait for the explicit rejection without a write. Keep the assertion on the kernel and the same-account positive case. Run as a non-root account since root skips this case.

<a id="r19"></a>

## R19 · High · The extension and SDK disagree on the subscription call

`extension/src/bridge/api.ts:300–317` passes `{ token: byJwt }` as argument one. `sdk/js/src/generated/client.ts:5778–5784` now takes query parameters first and request options second. The only declared query field is `account_deletion` (`sdk/js/src/generated/openapi.ts:15296–15304`). With the recorded branches, TypeScript emits TS2353 at `api.ts:302` both for `npm run test:types` and the `tsc -b` stage of the app build.

Transpiling past the error would drop the caller's per-request choice. The client serializes only declared query fields and reads the override from options (`sdk/js/src/api_client.ts:378–412`). Without it the client uses the then-current token source (`extension/src/utils/api-client.ts:13–27`). The alert reader expects the details to match its earlier account snapshot and writes the result under that network (`extension/src/utils/data-plan-alerts-check.ts:105–119`). The call-site error does **not** place the token in the URL.

Use `subscriptionDetails(undefined, { token: byJwt })`, following the adjacent balance call at `api.ts:215`. With just this edit in an isolated copy, the app and test type checks both passed. Keep the type checks in `extension/test.sh:12–22`. The existing test at `extension/tests/data-plan-alerts.test.ts:345–348` substitutes the wrapper.

I added a [bridge regression test](cases/extension-subscription.test.ts.txt) in the scratch checkout. It uses the generated client and a local fetch stub with one synthetic account. The balance call preserved the snapshot and the details call did not. The surrounding 45 tests passed. With the proposed one-line edit, **46 of 46** passed and the test type check passed. I also repeated just the new case with the fixed file mounted over the original clean test directory. It passed with the original dependencies. Keep a separate test for switching accounts while a reply is outstanding. This exercise did not observe a live account change.

<a id="r23"></a>

## R23 · Medium test failure · A placement test expects retired wording

**First survey.** The [newer source](changes.md) changes this check.

`sidecar/acl_compute_billed_test.go:69–89` sets a custodian requirement after successive billing answers. It searches the refusal for the word `residency`. Commit `ceb495857a` reworded the refusal in `infer_tee_placement.go:145–158`. The named-company requirement still precedes the billing-region exception and the call refused the machine. A full B group and a focused rerun both failed `TestBilledOutsideFollowsTheNewestAnswer` at line 83. The other 13 focused tests passed. A test-only overlay changed the expected substring to the current wording. All 14 focused checks then passed, including the remainder of the previously failing test. This is a failure of the test contract. There is no evidence from this failure that a run was admitted incorrectly.

Assert the structured refusal reason or compare otherwise identical allowed and denied placements, as in `infer_tee_places_test.go`. Cover user wording separately. Put the 24-hour expiry check in its own test so that a wording change cannot skip it. Require both the newest-answer and expiry cases to pass.

<a id="r24"></a>

## R24 · Medium · A new installer subprocess is missing from the environment review

The full MCP run failed `TestNoKeyInAgentEnv`. The exact difference from `sidecar/mcp/harness_cloud_test.go:41–66,278–361` was one file, `cli/tun_helper_install_darwin.go`. Lines 127–145 use the system codesign tool to distinguish local builds. The display operation passes the parent environment with the C locale appended. The inventory deliberately requires review when any new reader appears.

Check which variables the diagnostic command actually needs. With only `LC_ALL=C` on that command in a temporary source copy, the unchanged source inventory test passed. This checks the source rule only. Other subprocesses can inherit the environment by default. Verify the required variables on a Mac, and record the decision in the inventory if inheritance is needed. Cover signed, ad hoc, unsigned, damaged and unavailable-verifier outcomes. I observed no disclosure from this inventory difference.

<a id="r25"></a>

## R25 · Medium · Two gateway tests contradict the current descriptor checks

**First survey.** The [newer source](changes.md) changes this check.

`sidecar/mcp/harness_install_gateway_test.go:347–350` requires the literal word `cloud`. `harness_install_gemini_test.go:409–421` requires `Q-GW-3` even in the uninstall response. The current descriptions at `hook_grok.go:52` and `hook_gemini.go:51` explain the server and model constraints in ordinary words. `TestHarnessDescriptorsKeepTheirTables` at `harnesses_test.go:243–296` verifies the current messages and passes. The install tests fail.

In a temporary test-only control, changing just the three substring expectations to match the current explanations made both tests and the registry check pass. Keep `errors.Is(err, ErrHarnessGatewayRefused)` and the assertions that no settings were written. Keep copy assertions with the table and test decision codes separately.

<a id="r26"></a>

## R26 · Medium verification gap · The paired catalog test stops before withdrawal in this environment

I ran the two test binaries together using the fresh private directory, socket and ready marker required at `sidecar/infer_models_tee_pair_test.go:23–40,163`. The CLI passed the other-network refusal, initial text, both JSON views, holder, disclosure and Direct checks. It then received a method refusal at `sidecar/cli/cmd_models_tee_pair_test.go:187–190`. The daemon reached its deadline waiting for the same barrier at line 186. The standalone tests otherwise skip without a companion.

The fixture registers `test.catalog.barrier` as a private synchronization method at lines 135–147. The normal daemon correctly refuses an unclassified method in an agent context (`daemon_method_rules.go:196–224`). This is evidence about a runner constraint. It says nothing adverse about the catalog after withdrawal. Coordinate the two fixtures through the test runner, independently of product RPC dispatch, and assert both sides finish with the withdrawn entry absent and the broker fetch count unchanged. Retain the production guard.

<a id="r29"></a>

## R29 · Medium · Keyboard focus moves into collapsed Products captions

In the public Products stack, pressing Tab from a collapsed caption moves the keyboard to its invisible source link. A reader cannot see which control has focus. The page still exposes a link that can be activated from the keyboard.

In `mmm/ur.io/react/src/components/ExplodedConnect.jsx:572–581` the frame changes the body height and the button's `aria-expanded`. The anchors at lines 1564–1577 stay in the tab order when their ancestor clips everything (`ExplodedConnect.module.css:247,254–255`). Pointer coverage and connector checks in `tests/products-stack.browser.test.mjs` do not test sequential focus. See REVIEW-HANDOFF items 20 and 35.

**Reproduction.** With reduced motion in Chromium 145, the [keyboard check](cases/product_focus.mjs.txt) focused the collapsed `dialogs` button and pressed Tab. At 1440, 360, 1024 and 320 CSS pixels the next element was an anchor inside the same body. The measured body height was zero and the expanded state was false on all four runs. The case uses the helpers above the first test in `tests/products-stack.browser.test.mjs`. Append it to a temporary copy of those helpers in the same directory and run the copy with `node --test` in the prepared React checkout.

**Control and fix.** In a temporary copy I set `capBody[k].inert` to `o <= 0.5` at the same transition as the expanded state. The same case passed at all four widths, moving to the next heading (`drawer`). A [second check](cases/product_focus_open.mjs.txt) also passed. Enter opened the panel and Tab reached its visible link. Apply the state change only when the value changes. If a resize or automatic close would hide a focused descendant, return focus to its visible heading first. Test opening, closing and resizing with focus inside a link as well as the transition between two closed headings. Preserve the static layout when the engine has not started.

<a id="r33"></a>

## R33 · Low · The web icon cutoff misses fractional screen scales

`sidecar/DESIGN-ICON.md:44–54` selects the tiny drawing below 30 physical pixels. `mmm/ur.io/react/src/app/AppTabIcons.module.css:6–13,33–38` uses inclusive maxima of 1.49 dppx at 20 CSS px and 1.87 dppx at 16 CSS px. This leaves gaps before 1.5 and 1.875. `tests/sidecar/app-tab-icons.browser.test.mjs:21–42` samples the common scales but misses both gaps.

In Chromium 145, the [stylesheet check](cases/icon-threshold.mjs.txt) found that 20 × 1.495 and 16 × 1.872 selected the small drawing and small busy mask. Both products fall just below 30. The other 18 combinations selected the expected assets. This check uses the actual CSS with a minimal element tree, setting the scale before attaching the styles for each measurement. It checks the renderer's selection. Visible differences at those two scales may be slight.

Use an exact exclusive comparison for both the resting and moving states. Using `(resolution < 1.5dppx)` and `(resolution < 1.875dppx)` in the in-memory control matched all 20 combinations. Verify both sides and equality in the full menu and the project's other supported browsers. To reproduce, copy the check into the React project's `tests/` directory as `icon-threshold.mjs` and run `node tests/icon-threshold.mjs` with the local test browser.

<a id="r38"></a>

## R38 · Low · One resampled identity icon pixel misses the frozen V2 result

`goidenticons/README.md:61–70` freezes the rendered result for each input and size. The SDK calls this renderer at `sdk/identicon.go:28–33`. The 32-pixel fixtures take the natural rendering path. The 100-pixel example exercises the resampling code at `goidenticons/goidenticons.go:319–336`.

On Linux amd64 with Go 1.27.5, `TestV2Golden` failed in two full package runs and five isolated repeats. At `colors_v2_test.go:135` the red channel at (11, 24) in `urnetwork_100.png` was 116 against 115. [Counting every pixel](cases/review_pixels_test.go.txt) in all seven fixtures found just that one channel different across 16,144 pixels. The SDK's `TestRenderIdenticonPng` passed for a different input at size 64. It checks consistent output across calls and the PNG format.

The same Go 1.27.5 executable running the unmodified comparison tree `5cba223fd3` produced the same mismatch. The only file changed on this branch was `go.mod`, updating the Go directive from 1.27.4 to 1.27.5. This does not isolate the compiler version used to produce the reference images. Preserve the fixtures. Compare natural and resampled output on the reference platform and the release platforms, then make rounding deterministic under the documented compatibility contract. I found no evidence of a visible identity change caused by the branch.

<a id="r28"></a>

## R28 · Medium test failure · An enclave flow recheck counts as a new link

`sidecar/harness_enclave_link_test.go:41–45,372–405` attaches the person's session, takes a baseline, marks the test process as an agent and expects calls to be refused. Its `dials` counter increments on every server flow check. The endpoint calls that same function as part of normal validation and can recheck an existing connection periodically at `sidecar/ssh_device_endpoint.go:103–114,173` and `sidecar/ssh_device_channels.go:93–104`.

The root run failed this assertion. **Seven of 120** focused repetitions failed with a count one or two over the baseline. A [diagnostic patch](cases/link-count.patch) kept the same checks and counted distinct connection objects as well. Of **150 repetitions**, the original assertion failed ten times, each by one. None showed an additional distinct connection during the measured calls. These failures do not establish that a denied action succeeded.

Count new links when the test server accepts a connection. Keep refusal and file-card checks separate. Exercise a known successful attachment as a positive control and force a routine recheck of its existing link during the test. The latter must leave the link count unchanged.

<a id="r53"></a>

## R53 · Medium · The Team link for machines misses the CLI section

After a saved answer, `mmm/ur.io/react/src/pages/standalone/TeamAnswer.jsx:65–67` uses `answerDestination`. The contract at `teamAnswerContract.js:7–23` maps “machines” to `ops` and then `/cli#network-title`. The CLI page from `sidecar/DESIGN-UI.md:1577` has a group named “Your network” at `mmm/ur.io/astro/src/config/cli-page.js:227–228`. The group at `astro/src/components/cli/CliParts.astro:55–56` now prefixes both the heading ID and its section label with `tools-`. The destination page exists, but the specified fragment no longer takes a reader to the promised section.

`mmm/ur.io/react/tests/team-answer.test.mjs:120–163` failed on its old heading pattern in a grouped run and again in isolation. Its second assertion at 157 also expects the old URL. Checking the actual answer and page configuration against the template, **0 of 30** answer languages referenced the heading with guides on or off. With the [minimal URL and test adjustment](cases/landing.patch), all 30 matched for both settings and all four Team answer tests passed. The local Astro server also returned HTTP 200 at `/cli`. The rendered DOM contained exactly one “Your network” heading. Its ID and the enclosing section’s `aria-labelledby` were both `tools-network-title`. The existing answer URL resolved to no element for any of the 30 languages. The adjusted URL resolved to that heading for all 30 in the same HTML. I used the WASI compiler packages from the lockfile after the native compiler stopped during startup. I did not submit an answer to a live service.

Point the operations answer at `/cli#tools-network-title`. Test by resolving the actual fragment on the rendered page, including the accessible label and heading text. Keep the no-referrer and no-credential-in-URL assertions. This correction concerns navigation after the answer is saved.

<a id="r56"></a>

## R56 · Medium test reliability · The download estimate can arrive before the first read

`sdk/sidecar_go_app_build_test.go:309–328` requires the first estimate to be negative, waits for a change and expects seven bytes. The first call returned seven in the SDK suite and again in **one of 150** isolated repeats. The other 149 passed. The reported failure was the first-read expectation.

At `sdk/sidecar_go_app_build_page.go:159–163` the getter starts a goroutine before reading the cached size. The simulated engine can send its ready event immediately at `sidecar_go_app_engine_test.go:47–53`. The setter and getter have a mutex at `sidecar_go_app_host.go:154–162,183–186`, but the relative order of those operations is unspecified. The contract at `sidecar/go_app_engine.go:159–166` permits a negative value while the size is unknown. It allows a size as soon as it is known.

[Hold the fixture's ready event](cases/page-estimate.patch) until the unknown-size check finishes. Then require notification, a seven-byte estimate, a successful build and zero remaining bytes, retaining the existing assertions. With only this test change applied, all 150 repetitions of `TestGoAppPageBuilderAnswersTheDriver` passed. Include the fast-response case separately, allowing the first call to return a known size. Do not delay the real getter to satisfy a test.
