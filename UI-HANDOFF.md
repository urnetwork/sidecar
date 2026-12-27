# UI handoff: building the apps and ur.io beside the sidecar build

Written 2026-11-30 by the build's orchestrator, at the owner's request ("go ahead"), for the developer and agents who
build DESIGN-UI.md on another machine while this machine finishes the compute draft. It says what exists, what is still
coming, what is yours, how the two machines share branches, and the rules. Where this file and DESIGN-UI.md disagree on
the design, DESIGN-UI.md wins. Where they disagree on who owns what, ask the owner.

## Contents

1. The short version
2. What is yours, and what the build keeps
3. Repos, branches and merges
4. The design as it stands
5. The sdk the screens bind
6. Compute surfaces still coming, and roughly when
7. How to start
8. Asking the build for sdk changes
9. Decisions
10. Rules that bind you
- Appendix A: the screen-by-screen sdk map
- Appendix B: the designer's handoff, 2026-11-26
- Appendix C: the designer's UI-17 handoff, 2026-11-26
- Appendix D: the owner's v1 scope update, 2026-11-26 to 27

## 1. The short version

- **The work.** Build DESIGN-UI.md: the apps' five tabs (Connect, Burner, Bot, Support, Account, with Account's Team
  and Bridge), drawn as 53 screens in `design/mocks/ui-app.html`, and ur.io's pages and web app, drawn in
  `design/mocks/ui-site.html` (the site is yours too: the owner gave you its rows on 2026-11-30, QD-1481). All 49 of its questions (Q-UI-1 to Q-UI-49) are decided.
- **The state.** DESIGN.md's milestones M0 to M10 are drafted and reviewed. The compute draft (DESIGN-COMPUTE.md) is
  about half landed on six lanes and should finish around December 3 to 5. Integration tests are with another developer
  (sidecar/INTEGRATION.md). Nothing of the UI is built: the app repos (apple, android, linux, extension) have no
  `sidecar` branch yet.
- **Your first job is design, then a plan.** DESIGN-UI.md's own "Next" asks that it grow into the full design: every
  screen's states (loading, empty, error, offline), platform differences, wide windows and foldables, accessibility,
  copy, and the sdk view controller behind each screen. Then a UI plan, then the app shells with fakes, then ur.io.
- **The sdk stays with the build.** Bind what origin's `sidecar` branch of the sdk has. Use fakes for what is still
  coming (section 6). Ask for anything else through `UI-REQUESTS.md` (section 8). Do not edit the sdk.
- **Branches.** The app repos take a `sidecar` branch that is yours alone. The sidecar repo and mmm take a `sidecar-ui`
  branch that the build merges at its checkpoints. Never push a `sidecar` branch of a repo the build pushes.
- **Rules.** The build's rules hold for you too: no production, no secrets, the guards stay on, merge and never rebase,
  no AI attribution in commits (section 10).

## 2. What is yours, and what the build keeps

| Area | Who | Notes |
|---|---|---|
| DESIGN-UI.md (growing it into the design), a UI plan, UI decisions | You | On the sidecar repo's `sidecar-ui` branch. The build does not edit DESIGN-UI.md. |
| The apps: apple (iOS, iPadOS, macOS), android, linux, extension | You | Each repo's `sidecar` branch, created by you. The build has never touched these repos. |
| ur.io's pages, header, footer and the web app (mmm/ur.io: react, SITEMAP.md, docs) and mmm/DESIGNSTYLE.md's UI rows | You (the owner, 2026-11-30, QD-1481) | The designer's handoff (Appendix B) gives the mmm rows to "the site's owner"; on 2026-11-30 the owner gave them to you. Work on mmm's `sidecar-ui` branch. |
| The sdk (Go, bound by gomobile for the apps) | The build | The compute lanes change it daily. You bind it and ask for changes (section 8). |
| sidecar, server, connect, warp, sn, minio and the rest | The build | Unchanged by the UI work. |
| DESIGN.md's rows of DESIGN-UI.md's "What this changes" table | The build | Through DESIGN.md's own track (the build's design-records lane, `dr27-design-ui-fold`; never edited by hand), then planned and built there. Until they land, use fakes. |
| DESIGN-COMPUTE.md's rows of that table | The design owner | The designer's handoff says "The design owner, next". Until DESIGN-COMPUTE.md carries them, DESIGN-UI.md governs the screens, and the sdk surfaces follow DESIGN-COMPUTE.md as it reads. |
| windows | Neither | It belongs to other people. Do not touch it unless the owner says so. |
| server/sidecare2e, the end-to-end suite | The integration developer | See INTEGRATION.md. |
| DESIGN-NAMES.md | The build, after compute | [All 31 decisions](DESIGN-NAMES.md#owner-decisions) and the [UI-22 screens](DESIGN-UI.md#network-names-and-sign-in) are ready. Identity implementation, case operations and live provider setup remain separate follow-ups. |

**The v1 launch work (the owner's v1 handoff of 2026-11-27, item 5; assigned by repo on 2026-11-30, QD-1482 and QD-1498).**
The campaigns after the mid-December merge depend on it. Each piece belongs to whoever owns its repo.

- Yours, on ur.io and in mmm:
  - ur.io/security: the trust statement (D-TRUST-4) and the canary, what our servers see (DESIGN.md Appendix G) and
    "not yet audited", the threat model, sub-processors and retention, and a Create a team button.
  - The "Tell me when Team launches" opt-in box on the Products and CLI pages. Ask the build through UI-REQUESTS.md
    for the backend its sign-ups need.
  - The site's own claims: "100% open source" in mmm/ur.io/SITEMAP.md (line 29) and mmm/ur.io/plans/PLAN16.md
    (line 26), the two copy.txt files under mmm/ads/CAMPAIGN-X, and one plain statement of how Team relates to the exit
    network. ur.io's en.json is already corrected on mmm's sidecar branch.
  - ur.io's agents.md: say that the skill's MCP `fetch` runs on URnetwork's server, which reads each page and its
    cookies, and that the tool goes at the Bot launch (mmm/outbound/PLAN.md Q-OB-23).
  - The outbound answer page's buttons. The server route that saves an answer only on a button press, with the call
    invite's own route, is the build's track outbound-answer-links.
  - After the build's claims-open-source-key lands, regenerate the apps' strings from localizations (apple's
    Localizable.xcstrings, linux/app/po/*.po). windows' Resources.resw is its own owners'.
- The build's: server's outbound stream in the re-engagement engine, its answer routes and its results (after
  server's main merge); the store key open_source_transparent's source in localizations, and the campaign strings in
  all 28 locales there; the skill's corrections and its fetch disclosure (once a ROOT/skill checkout exists); and the
  MCP `fetch` tool's retirement behind a setting the Bot launch turns off.
- The owner's: turning on `upload` in mmm/outbound/program.json, since it starts real sends.

## 3. Repos, branches and merges

### 3.1 The checkout

Clone the repos side by side under one root, as this machine has them, since the sdk's `go.mod` replaces its siblings
by relative path. Every repo is `github.com/urnetwork/<name>`.

| Repo | Branch to start from | Why you need it |
|---|---|---|
| sdk | `sidecar` | The Go package the apps bind. It replaces connect, operator-core, glog, quic-go, goidenticons, gvisor and sidecar (with sidecar's `third_party/` go-smtp, mox, go-tdx-guest, go-sev-guest) by `../<repo>`. |
| sidecar | `sidecar` | DESIGN-UI.md, the mockups, DESIGN.md and DESIGN-COMPUTE.md; and the sdk links it. |
| connect, glog, quic-go, gvisor, operator-core, goidenticons | `sidecar` where one exists, else `main` | The sdk's other siblings. |
| apple, android, linux, extension | `main`, then your own `sidecar` | The app code. |
| mmm | `sidecar` | ur.io (mmm/ur.io), DESIGNSTYLE.md, the brand fonts the mockups load, and mmm/outbound/PLAN.md §7 (the owner's v1 answers word for word). |

### 3.2 Branches

| Repo | Your branch | Who pushes it | Who merges it into `sidecar` |
|---|---|---|---|
| apple, android, linux, extension | `sidecar` | You | Nobody: it is yours, until the owner's merge to `main` |
| sidecar (DESIGN-UI.md, the plan, UI-REQUESTS.md, UI-DECISIONS.md) | `sidecar-ui` | You | The build, at its checkpoints |
| mmm (ur.io) | `sidecar-ui` | You | The build, at its checkpoints |
| sdk, server, connect and the rest | none | The build alone | Not applicable |

- **Keep up with the build** by merging `origin/sidecar` into your `sidecar-ui` branches as often as you like: merge,
  never rebase. The build pushes `sidecar` at its checkpoints, about every three hours while tip-check is green.
- **The build takes your work** by merging `origin/sidecar-ui` into `sidecar` for the sidecar repo and mmm at a
  checkpoint, under its landing lock, and pushing it with the next green. The build edits none of the files you own
  there, so these merges should not conflict. If one does, the build stops and asks.
- **Never push `sidecar`** in the sidecar repo, mmm or the sdk: the build's checkpoint push refuses to run when origin
  has commits it has not tested, and the two machines would block each other.

## 4. The design as it stands

### 4.1 Documents

| Document | What it gives you |
|---|---|
| sidecar/DESIGN-UI.md | The owner's words (UI-1 to UI-22, word for word); every screen with the design sections it follows; ur.io; "What this changes in other documents"; the 49 decided questions; "Next" |
| sidecar/design/mocks/ui-app.html, ui-site.html | The screens with sample data (network `ravenwood.ur.network`, person sam; team `acme`, block 100.88.0.0/16). Open in a browser; with an mmm checkout beside the sidecar one they load the brand fonts. |
| sidecar/design/mocks/progress-wireframes.html, progress-wireframes.md | Program progress's T25, T26, T27 and D4 with synthetic fixtures, in one page that loads nothing from outside; beside it, each screen's fixture checks, the state table, the style rules applied, the sdk it binds and the browser inspection with its captures (section 4.2) |
| mmm/DESIGNSTYLE.md | One primary button per screen, placeholders sized like their content, layout by window size class, split layouts on wide windows, the code rules for every command shown |
| sidecar/DESIGN.md | §15 (mail, vault and burners), §18 (the apps, and §18.5's list of the sdk's bound surfaces), §17 (addresses, subnets, bridges), §20 (plans and limits), §7 and §8 (teams and roles) |
| sidecar/DESIGN-COMPUTE.md | §15.4 (the compute screens), §15.3 (the sdk), §7 and §24 (harnesses and sessions), §9 (balance and spend), §21 and §22 (search and fetch), §26 (listeners), §27 (approvals and the safety check), §28 (support) |
| sidecar/CODESTYLE.md | The house style, including the test data rule (no secret, production hostname or real IP in code, tests or fixtures) |
| sidecar/INTEGRATION.md | The implementation state as of 2026-11-27, the test tiers, and the e2e suite |
| mmm/ur.io/SITEMAP.md, mmm/outbound/PLAN.md §7 | The site map, and the owner's v1 answers |
| Appendices B to D | The designer's notes and the owner's v1 scope update, which live outside the repos on this machine |

### 4.2 What the design still needs

DESIGN-UI.md "Next" item 2 is yours: each screen's states (loading, empty, error, offline), platform differences, wide
windows and foldables, accessibility, copy, and the sdk view controller behind each screen. Section 5 and Appendix A
give you the sdk side of that last column as it stands today.

Item 1, applying the "What this changes in other documents" rows, is split three ways, as the designer's handoff
(Appendix B) says: the DESIGN.md rows go through DESIGN.md's own track (the build), the DESIGN-COMPUTE.md rows are the
design owner's, and the mmm rows are yours, since the owner gave you the site on 2026-11-30 (section 2). Several of those rows are backend work that is not planned yet:
the Community, Pro and Team plans and Team billing, RBAC roles and each role's address range, per-site vault entries
with passkeys, the mail tools, the exports, "Sign in with URnetwork" as the TLS edge's default, and the guided team
setup. Design their screens against fakes and ask the build for the surfaces (section 8).

New on 2026-12-01: DESIGN-UI.md's Account › Storage (ST1 to ST17), the cloud setup wizard (CL1 to CL10) and the desktop menu bar (D1 to D3), from DESIGN.md owner decisions 816 and 817 and UI-26. [STORAGE-HANDOFF.md](STORAGE-HANDOFF.md) says which sdk calls back them (`Storage()`, `CloudSetup()`, `Listeners()`) and when they land (M8, the listeners at M13a).

New on 2026-12-04: DESIGN-UI.md's program progress (UI-27, UI-28, Q-UI-84 to Q-UI-106): a bar and a busy dot for
every program, wherever T1, T2, T5, T8 and T13 to T17 show one; a program's plan (T25), a plan in the run (T26), a
step's items (T27); and the desktop menu's Programs submenu (D4), which D1 lists after Devices and Listeners.
[PROGRESS-HANDOFF.md](PROGRESS-HANDOFF.md) says what the build does for them. Since 2026-12-16
[design/mocks/progress-wireframes.html](design/mocks/progress-wireframes.html) draws T25, T26, T27 and D4 with
fixtures, and [progress-wireframes.md](design/mocks/progress-wireframes.md) beside it gives each screen's fixture
checks, the states, the style rules and the sdk each binds; Appendix A.3 has their rows. The page predates the second
pass's entries 1, 3 and 4 (T25's First pass and Later, cuts and steps running at once; D1's Left open row): build to
DESIGN-UI.md where they differ. UI-27's screens in ui-app.html (DESIGN-UI.md's Next item 7) and every other list's
size tiers (Next item 9) are still to draw; the build's 2026-12-04 inventory of other lists' sizes is in
`.stack/scratch/program-ui-design/list-size-inventory.md`, outside the repos.

### 4.3 Platform rules already decided

- **Forwarding in the VPN component** (owner decision 197, QD-597, 2026-11-09): "On the apps, the only part of sidecar
  that i want to push into the network extension is the ip and port forwarding. I want that to be always on with the
  network extension." The extension holds the forwarding code with its own forwarding key and takes rule changes
  directly; that covers the device's overlay IP, port forwards in, routes to other devices' subnets and advertising its
  own subnet, in Apple's network extension (iOS and macOS), Android's VPN service, and the Windows and Linux app
  services. On Android, mail, sockets, search and file sync run only while the app is open, as on iOS.
- **Storage over RAM** (QD-641, 2026-11-10): the sdk, the apps and the iOS extension offload memory to fast storage;
  every cap is a RAM bound to spill under, not a limit on data.
- **Wake calls** (owner decision 789; QD-1427): Apple calls `DeviceLocal.CheckClock` from
  `NEPacketTunnelProvider.wake()` and on `NSSystemClockDidChange`; Android on `ACTION_TIME_CHANGED`,
  `ACTION_SCREEN_ON` and the idle-exit broadcast. The apps also call `sdk.Sidecar.CheckClock()` when they come to the
  foreground and at those clock changes, so an app's own tls/ and smtp/ listeners end their streams at their grant's
  end after the phone slept.
- **Form factors** (UI-7): the web app at ur.io/app is for laptops and monitors; on a phone every ur.io/app address
  shows a page that refers people to the app's store, or opens the app where it is installed. On a Mac, Windows or Linux
  computer a page first suggests the desktop app, and the person can use the web app all the same (UI-117, D-UI-114).

## 5. The sdk the screens bind

A snapshot of sdk `sidecar` at 11821a84 and sidecar at 1d2ceb83 (2026-11-29 evening). The sdk changes daily, so check
a row against origin before you bind it. Appendix A has every screen.

### 5.1 Where things stand

Of 58 rows (the 53 app screens, the web app's Burner and Bot sections, and M1 to M3): **10 exist, 20 are partial, 25
are missing and 3 are UI-only.** By tab:

| Tab | State | In short |
|---|---|---|
| Connect | Exists | C1 is the shipping `ConnectViewController`. |
| Support | Exists | `Support()` serves S1 and S2. The support service is off by default until its gate (`SupportSettings.ServiceEnabled`, G-SUP-service), so use a fake conversation meanwhile. S3 lacks the version 2 disclosure text. |
| Bot | Mostly there for this device's harness | T1, T5, T6, T10 and T11 exist (`NewHarness`, `Agents()`, `Models()`, `Compute()`, `Approvals`). T2 and T3 (remote harnesses and enclaves) are missing: `RemoteHarnesses()` does not exist yet and `Enclaves()` has no methods. T4 lacks the web-search row, T7's spend covers 7 days where the design now says 30, and T8, T9 and T12 are partial. |
| Burner | Mostly unwired | Search (B5) exists. Mail's burner calls are declared but stubbed: `CreateBurner`, `Burn`, `GetOneTimeCodes` and `GetReceiverCoverage` answer "not landed", although the core has all four. The sdk exposes no message list or message read, and no address, group or vault writes. The build has queued tracks for all of this (section 5.4). |
| Account | Exists, without the team | A1 and A2 are the shipping view controllers. A3 and A4 need team calls (queued, section 5.4). |
| Team | Missing | The server's team routes exist, but the sdk has no calls for them (queued, section 5.4). Roles as RBAC with address ranges (TM5, TM6) and the access-rule editor (TM7) are not designed into DESIGN.md yet. |
| Bridge | Partial | `GetBridgeStatus` covers this host only, and `Listeners()` has no methods yet. Nothing gives other devices' addresses and names: under I-13, `BridgeStatus` leaves them out. The network map needs a design decision before any sdk work (section 5.4). |
| ur.io web app | Read-only | ur.io's page Worker (`sidecar.wasm`) offers read-only operations (`list`, `read_view`, `search*`, `quick_burner`); no mail views, no send, no harness. |

### 5.2 The surfaces

| Name | Accessor | Files (sdk root) |
|---|---|---|
| Harness | `Sidecar.NewHarness(settingsJson)` | sidecar_harness.go, sidecar_harness_history.go, sidecar_harness_runs.go |
| Agents | `Sidecar.Agents()` | sidecar_agents.go |
| Models | `Sidecar.Models()` | sidecar_models.go |
| Compute | `Sidecar.Compute()` | sidecar_compute.go (raw routes in api_compute.go) |
| Disclosures | `Sidecar.Disclosures()`, `AckDisclosure`, `OpenDisclosure`, `NetworkDisclosures`, `AddDisclosuresListener` | sidecar_disclosures.go |
| Support | `Sidecar.Support()` | sidecar_support_conversation.go, sidecar_support_notify.go |
| Approvals | `Sidecar.GetApprovals()` | sidecar_approvals.go, sidecar_devices.go |
| Mail | `Sidecar.GetMail()` | sidecar_mail.go, sidecar_mail_burner.go, sidecar_mail_send.go |
| Search | `Sidecar.GetSearch()` | sidecar_search.go, sidecar_search_types.go |
| Directory | `Sidecar.GetDirectory()` (team networks only) | sidecar_directory.go |
| Discovery | `Sidecar.GetDiscovery()` (desktop apps over `ur daemon`) | sidecar_discovery.go |
| Bridge status | `GetBridgeStatus`, `AddBridgeStatusChangeListener`, `GetBridgeRoutes` on the VPN device, not the Sidecar | device_sidecar_channel.go |
| Not built yet | `Enclaves()`, `Listeners()`, `Calendar()`, `Connections()`, `AutoApprovals()` return types with no methods (Calendar has two); `RemoteHarnesses()` does not exist | sidecar_enclaves.go and its siblings |

### 5.3 Shape, and what the apps link

- **Already view controllers** (a state, a listener, actions): Harness, Agents, Models, Support, Disclosures,
  Approvals, Directory, Search (one handle per query), the Sidecar's own state and events, and the shipping view
  controllers (`ConnectViewController`, `PointsLeaderboardViewController`, `DevicesViewController` and the rest,
  opened through `ViewControllerManager`). `RemoteHarnesses()` and `Listeners()` are planned the same way.
- **Plain calls you wrap**: Compute (JSON answers, no listener), Mail (one callback per call; `mail_send` arrives
  through the Sidecar's event listener), the Harness's `Runs` and `Continue` family, and Discovery.
- **How the new surfaces differ from the shipping ones.** They are made once per Sidecar, not opened per screen. They
  return JSON whose schemas are the core's structs (for example `sidecar.InferModelsListing`, `ComputeSpendView`).
  Their listeners mostly say "changed, read again" and run on Go threads, so hop to the UI thread.
- **What the apps link.** The sdk repo's root package, `github.com/urnetwork/sdk`, bound by `gomobile bind` from the
  sdk/build module (`-tags sdk_mobile_bind`; gomobile pinned in sdk/build). Android gets `URnetworkSdk.aar` (package
  `com.bringyour`, API 24); Apple gets `URnetworkSdk.xcframework` (iOS 16, the simulator and macOS; Objective-C names
  take the `Sdk` prefix, as in `SdkSidecar`) and `URnetworkExtensionSdk.xcframework` with `-tags ios_extension`.
  **Every Sidecar surface file carries `!ios_extension`**, so the iOS extension framework has none of them; an iOS
  AutoFill extension (B8) needs a data path nobody plans yet. Windows and Linux link a C ABI generated in sdk/cgo
  (`URnetworkSdk.dll`, `libURnetworkSdk.so`, `urnetwork_sdk.h` and a C++17 wrapper). The macOS app runs its Sidecar in
  remote mode over `ur daemon` (`NewSidecarRemote`). The browser gets sdk.wasm (npm `@urnetwork/sdk`) and ur.io's
  page Worker, sidecar.wasm. android/build.sh rebuilds the aar; apple/app's Xcode project references both frameworks.

### 5.4 The gaps, and what happens to each

| Gap | Screens | What happens |
|---|---|---|
| Mail's burner calls stubbed; the remote backend lacks daemon methods; no address, group or vault writes | B1, B2, B6, B8, B9, B15 to B17 | Queued in the build on 2026-11-30: `sdk-mail-wiring` |
| No way to read mail: lists, a message, unread counts, flags, Not spam | B1, B3, B4, B12, B14, B20 | Queued: `sdk-mail-read`, after `sdk-mail-wiring` |
| No team calls over the server's existing team routes; the account lacks team and role | A3, A4, TM1 to TM4, TM8, TM9, B17 | Queued: `sdk-team-surface` |
| Roles as RBAC with address ranges; the access-rule editor | TM5 to TM7 | Not in DESIGN.md yet: the build's `dr27-design-ui-fold` folds them (DESIGN.md §7.5, §8, §17.4), then the build plans the backend. Ask through section 8 if you need a shape sooner. |
| Per-site cards and passkeys, address rotation, a password generator and Rotate's notes line, the mail tools | B6, B7, B13, B14, B18 to B20 | The DESIGN.md side (§15.8, §15.9, §21.8) is folded by `dr27-design-ui-fold`, then planned; the mail tools' indexer side (DESIGN-COMPUTE.md §11.10, §23) waits for the design owner |
| The spend view's 30 days (Q-UI-13), automatic compaction at 90% (Q-UI-37), the web-search row in the model catalog, version 2 of `support:urnetwork` (Q-OB-21), an agent's IP, email and TLS names, session search | T7, T11, T4, S3, T8, T9 | Small sdk and core changes once the design carries them (the spend window and the session and agent screens are DESIGN-COMPUTE.md rows, the design owner's); ask for each through section 8 when you reach the screen |
| The network map: other devices' addresses, names, roles, TLS names, forwards and subnets | BR1 to BR3 | Needs a design decision first: I-13 keeps other devices' addresses out of `BridgeStatus`. Raise it as a request; the build takes it to the owner. |
| An iOS AutoFill data path | B8 | Needs a design: the extension framework has no Sidecar surface. Raise it as a request. |
| ur.io's page leg: mail and vault views, the agents' feed, the balance | ur.io/app | Partly in the compute plan (section 6); the rest by request |

## 6. Compute surfaces still coming, and roughly when

The compute tracks that build the rest of the Bot, Burner, Bridge and ur.io surfaces, with a rough window. Each window
comes from the track's place in the plan and the pace of six lanes (about twenty tracks a day). A track that waits on
another track lands later than its window says. A pause or a usage limit moves every window. The build's
`compute-next` order is the truth; ask in section 8 if a window matters to your plan.

| Surface | Screens | Tracks | Window |
|---|---|---|---|
| Web search's network clause (`Compute.Terms`, `AcceptTerms`) | T12 | bal-m13-01 | In a lane now: Nov 30 to Dec 1 |
| Approvals' digest (`AutoApprovals`), the auto-approval list | B19, Settings › Approvals | safe-m13-10; safe-m13-16 | Dec 1 to 2; Dec 2 to 4 |
| Listeners (`Listeners()`: ports, the blocking badge) | BR1 to BR4 | lstn-m13-05, -10, -12, then lstn-m13-14 | Dec 1 to 2 by plan order; -14 waits on the other three |
| Calendar links | B18, B19 | mailcal-m13-03; mailcal-m13-10 | Dec 1 to 2; Dec 2 to 4 |
| The full member device on ur.io's page | ur.io/app | cacl-m13-02 | Dec 1 to 2 |
| Harness on more surfaces; local inference | T1, ur.io/app/bot | harn-m13-01, harn-m13-04, infer-m13-01; harn-m13-02, srch-m13-13 | Dec 1 to 2; Dec 2 to 4 |
| Enclaves: Hippius's provider; the orchestrator; the indexer role and `GrantMailbox`; `Enclaves()` | B10, B11, T2, T3, TM2 | enc-m14-10; enc-m14-04, enc-m14-24; enc-m14-28 | Dec 1 to 2; Dec 2 to 4; Dec 4 to 5 |
| Team-scope inbox for the agents' feed | T5 | skill-m13-02 | Dec 2 to 4 |
| Connected services | Settings › Connected services | conn-m13-10 | Dec 2 to 4 |
| ur.io's local models on the page | ur.io/app | fetch-m13-05 | Dec 2 to 4 |
| Remote harnesses (`RemoteHarnesses()`), Join (`Attach`), switching to an enclave | T2, T9, T10 | csurf-m14-01, harn-m14-03, harn-m14-08, harn-m14-10, ctxh-m14-01 | Dec 4 to 5 |
| Programs: `Programs()`, `ur program`, export, import, schedules, sharing (added 2026-11-30, DESIGN-COMPUTE.md §29) | T13 to T18, ur.io's shared program page | prog-m13-01 to prog-m13-19, after tls-signin-grants | Dec 6 to 9, rough |
| Connected apps (`ConnectedApps()`) and a public name's sign-in (`TlsSignIn()`) (added 2026-11-30, owner decisions 811 to 813) | A5, BR5 | tls-signin-sdk, after the sign-in tracks and server's main merge | Dec 3 to 6, rough |

The three sdk tracks of section 5.4 go first in the next free lanes as fix work, beside two design-records folds. Expect
them in the first days of December.

The owner's design changes of 2026-11-30 (DESIGN-UI.md UI-23, DESIGN-COMPUTE.md §29, owner decisions 811 to 813) add the two
rows above. The sidecar serves two pages of its own: the shared program page at programs-<h>.<net>.<root>, and
sign-in's top-up page, which links to ur.io's top-up. Both start as plain pages, and their look is yours. Ask through
UI-REQUESTS.md for the markup you want the sidecar to serve. ur.io's consent page (OauthConsent.jsx) reads the api's
new consent fields, accept_charge and the charge grant's terms, which tls-signin-issuer adds.

## 7. How to start

1. **Check out and build the bindings.** Clone as section 3.1 says and build the sdk's gomobile bindings from origin's
   `sidecar` branches (section 5 says how the repo produces them). Rebuild whenever you merge `origin/sidecar`: the sdk
   changes daily.
2. **Grow DESIGN-UI.md** on the sidecar repo's `sidecar-ui` branch (section 4.2). Name the sdk view controller behind
   each screen from Appendix A; where none exists, write the state, listener and actions the screen needs. That text
   is also your request to the build.
3. **Write the UI plan:** tracks per platform with the files each touches, which screens each builds, the view
   controller each binds, and the fakes it uses until the real surface lands. Keep tracks that share files serial.
4. **Build the shells:** the five tabs on each platform, Connect unchanged (C1), then Account, Support and Burner,
   whose sdk surfaces are the furthest along, then Bot, whose compute surfaces are still landing.
5. **Build ur.io** in mmm if the owner gives you the site: the header and footer, the Products, Services, CLI, Burner
   and Bot pages, the web app's sections and the phone views (DESIGN-UI.md's "ur.io").
6. **Swap fakes for real surfaces** as the build's tracks land; watch section 6's list and the answers in
   `UI-REQUESTS.md`.

## 8. Asking the build for sdk changes

Keep `UI-REQUESTS.md` at the top of the sidecar repo on your `sidecar-ui` branch. One entry per request:

```
## UR-<n>: <short title>
Screens: <ids>   Priority: <now | before the screen ships | later>
Wanted: <the view controller or call: its state's fields, its listener, its actions, and errors>
Why: <what the screen shows or does that the sdk cannot give today>
Today: <what exists, if anything, with file and identifier>
```

The build reads the file at each checkpoint merge of `sidecar-ui`, records each request under the owner's standing
rule, places a track for it, and writes back under the entry: the track, its status, and when it should land. Keep
cosmetic adapters (formatting, sorting for one screen) in app code; anything with logic, state that must survive the
app, or a rule from the design goes in the sdk.

## 9. Decisions

Keep your own decision log, `UI-DECISIONS.md` on the sidecar repo's `sidecar-ui` branch, numbered `UD-1`, `UD-2` and
on, so its numbers never collide with the build's `QD-` ledger. The owner said on 2026-11-16 and again on 2026-11-19,
for this build: take the recommended option without asking, record it, and queue its fix; ask the owner how that rule
applies to your session. A question about behavior the sdk or the server owns is a request to the build (section 8),
not a UI decision.

## 10. Rules that bind you

These are the build's rules from its brief, word for word, with the one change your branches need.

- "**No production, ever.** Never dial loopback ports 5432, 6432 or 6379-6427: those can be production data tunnels
  (see `server/test-env.sh`). Never run `xops/bin/by-*` scripts, `warpctl` deploys, or `bringyourctl db migrate`
  against anything but the private test stack. Do not change anything on a real host."
- "**No secrets.** Do not read values under `ROOT/vault` or `ROOT/.tests.yml`, and never print or copy them. Do not
  put a secret, production hostname or real IP in code, tests or fixtures (CODESTYLE's test data rule). Secrets live
  only in vault."
- "**Guards stay on.** Do not bypass `server/test-env.sh`'s attestation or dial guards, do not set
  `URNETWORK_TEST_REAL_VAULT`, and do not use `--no-verify`."
- **Outward actions.** The build's brief says: "No `git push`, no merge to `main`, no GitHub calls, no opening of
  accounts, no email." For you, the owner decides who pushes your branches (section 3.2). Never merge to `main`, never
  push a branch the build pushes, and open no account, store listing or payment setup without the owner.
- "**Leave no process behind.**"
- Merge, never rebase. No AI attribution in commit messages. Commit messages in the build's style: what changed and
  why, naming the screens and design sections.
- Store builds, signing, TestFlight, Play tracks, App Links hosts and Stripe are the owner's steps. Stop and ask.

## Appendix A: the screen-by-screen sdk map

A research pass over sdk `sidecar` at 11821a84 and sidecar at 1d2ceb83 (2026-11-29 evening), read only. File names are in the sdk root unless a path is given. Track status is the build's as of that evening. Re-check a row before you bind it.

Where a row says "no track found" for the mail stubs, reading mail, address, group or vault writes, or the team calls, the build has since queued `sdk-mail-wiring`, `sdk-mail-read` and `sdk-team-surface` (section 5.4).

**Status words.** **exists**: the screen's data and actions can be called today. **partial**: some of them can. **missing**: none can, or only a generic address list. **UI-only**: the screen needs no sdk data. "core has X" means the sidecar repo has X but the sdk doesn't expose it.
**Build reports used.** SKILL-M11-08 says Agents serves T5, T6 and T8. HARN-M11-10 says Harness serves T1, T5 and T8. INFER-M11-09 says Models serves T1, T4 and T10. CTXH-M11-05 and -06 say Runs and Continue serve T9 and T10. The CSRV-M12-04 and BAL-M12-11 reports say Compute (BAL-M12-19) serves T7. The support skill says Support serves S1 and S2. The CTRUST headers say Disclosures serves T3, T4, T12, S1, S3, B10, B11 and TM1.

### A.1 Connect

| Screen | Needs from the sdk | Today on sdk `sidecar` | Who builds the rest | Fakes meanwhile |
|---|---|---|---|---|
| C1 Connect | Connect state, locations and the drawer, unchanged | **exists**: connect_view_controller.go `ConnectViewController`, the shipping one | — | none |

### A.2 Burner

| Screen | Needs from the sdk | Today on sdk `sidecar` | Who builds the rest | Fakes meanwhile |
|---|---|---|---|---|
| B1 Burner home | Indexer status; search; inboxes with unread counts; groups with their people; categories (address, sites, what each holds, live code) | **partial**: `Mail.GetAliases` (addresses by Kind admin, id, group, agent, burner). `Mail.GetVaultEntries` and `GetUsedAt`, local backend only. `Search.GetIndexers`. Stubs: `Mail.GetReceiverCoverage` always answers `foreground-only`; `GetOneTimeCodes` answers MAIL_UNAVAILABLE. Missing: unread counts, group members (core has `MailConfig.GroupMembers`), enclave status | Enclave status: enc-m14-28 and enc-m14-24 (not started). Stub wiring, unread counts and members: no track found | Inbox fixture with unread counts; fake live codes |
| B2 First run | admin@ alone; "Create your address"; the no-indexer indicator; empty categories | **partial**: `Mail.GetAliases`, `GetVaultEntries`, `GetReceiverCoverage` (stub, so the indicator always shows). Creating an id is missing (core has `MailClient.CreateAlias`; the daemon has `id.create`) | no track found | Fake "create address" call |
| B3 All inboxes | Unified message list across inboxes and groups, tagged, with chips, receiver labels and a code chip | **missing**: the sdk has no message list (core has `MailClient.List` and `MailView.List` with `MailFolderAll`) | no track found. `SidecarMail.MarkSeen` only: mailcal-m13-10 (not started) | Message-list fixture shaped like `IndexEntry` |
| B4 One inbox | Folders (Inbox, Sent, Spam, Archive) and a search bound to the inbox | **exists**: `Mail.Inbox().List(json)` with `"folder"` `inbox`, `sent`, `spam` or `archive` and the inbox's address in `"addresses"` pages each folder (sdk-mail-read). Archive is the `archive` label, which the owner gave a meaning of its own in MAIL-FORMAT.md (QD-1477): the Inbox folder leaves an archived message out and the Archive folder lists it, trash and then spam keeping their precedence over it. `Mail.Inbox().Flag({"ids": [...], "archive": true})` archives (B12's Archive button) and `"archive": false` moves the message back to Inbox (its undo); each listed message's `"archived"` says it carries the label. IMAP shows the folder as `\Archive`, and a client's MOVE there and back sets and clears the label. `Search` exists for the bound search; its filter for one inbox's address is unverified (B5) | — (the Archive folder: mail-archive-label, QD-1477) | none |
| B5 Search | All inboxes or one; fuzzy; last 60 days on the device; older mail on the indexer | **exists**: `Search.Search(query, listener) *SidecarSearchHandle`, `More`, `Cancel`. `SidecarSearchQuery` carries Fuzzy, Scope (latest or all) and Remote. A filter for one inbox's address is unverified | — | none |
| B6 A category | Address with Rotate; category notes; site cards (password, code, passkey, notes); category inbox; pause and burn | **partial**: `Mail.GetVaultEntries` returns Address, Username, Password, Urls, Notes, HasTotp and State; `GetUsedAt`. `Mail.Burn` is a stub. Missing: per-site cards, passkeys, rotation, vault writes (core has `PutVaultEntry` and `DeleteVaultEntry`), pause (core has `PauseBurner`), the inbox list, codes | no track found. UI-6, UI-11 and UI-13's DESIGN.md fold is held for the UI phase | Category fixture with site cards |
| B7 Rotate a site's password | Generated password you can redraw; old one to the notes and the history; copy | **missing**: no password generator in the sdk or the core. Vault writes aren't exposed; core has `PutVaultEntry`, and protocol/mail.proto has `password_history` | no track found | Rotate faked locally |
| B13 Rotate the address | New label, old address on for 30 days or stopped now, a dated line in the notes | **missing**: no address rotation in the sdk or the core | no track found | Fake rotation result |
| B14 A category's inbox | Mail to the current and earlier addresses, grouped; reply from the current one | **missing**: core has `ListAddress` for one address only and keeps no history of earlier addresses. `Mail.Send` exists for the reply | no track found | Fixture grouped by address |
| B8 Password manager | New category (fresh address, passkey or password) or an existing one with its own login | **partial**: `Mail.CreateBurner(site, cb)` is declared but is a stub that answers MAIL_UNAVAILABLE (core `MailClient.CreateBurner` has landed). `GetVaultEntries` lists existing categories. Missing: passkeys; adding a login to an existing address (core has `PutVaultEntry`). Sidecar files are `!ios_extension`, so an iOS AutoFill extension can't call them | no track found. Autofill is app work (DESIGN §15.9) | Fake `CreateBurner` answer |
| B9 Add inbox | Address, display name, whether it shows in All inboxes, notifications | **missing**: core has `MailClient.CreateAlias` and the daemon `id.create`. No display-name or notification setting was found | no track found | Fake create |
| B15 New group | Address, name and people chosen from the network's people | **missing**: core has `MailClient.CreateGroup` and `AddGroupMember` (daemon `id.group_create`, `id.group_add`). The sdk has no list of the network's people | no track found | Fake people list |
| B16 A group | People with Add and Remove, the shared inbox, Delete | **missing**: only the address, through `Mail.GetAliases` (Kind group). Core has `MailConfig.GroupMembers`, `RemoveGroupMember` and `DeleteAddress` (mail_config_write.go), none of them exposed | no track found | Group fixture |
| B17 Add people | The network's people, or invite someone new | **missing**: server routes `/network/members` and `/network/member-invite` appear only in api_network_credential.go's route table, with no sdk method | no track found | Fake people list |
| B18 Mail tools | Unsubscribe; spam check with a chosen model; auto-report; events to the calendar | **missing**: `Calendar()` is a shell. No unsubscribe, model spam or report surface; core has naive-Bayes spam only (mail_spam.go) | Calendar links: mailcal-m13-03 (MAILCAL-M13-04) and mailcal-m13-10 (MAILCAL-M13-12), not started. Unsubscribe, model spam and report: no track found | Toggles kept in app state |
| B19 Unsubscribe and events | One Unsubscribe button; event added, who approved it, Undo | **missing**: `Calendar()` and `AutoApprovals()` are shells | `Calendar.List` and `Undo`: mailcal-m13-10. `AutoApprovals.Digest`: safe-m13-10. Both not started. Unsubscribe: no track found | Fake event card |
| B20 Spam | Why each message is spam, whether it was reported, Not spam | **missing**: no spam list or verdict in the sdk (core has `MailFolderSpam`, `MailViewEntry.Spam` and spam_score) | no track found | Spam-list fixture |
| B10 Indexer setup | Enclave offer (shape, monthly cost, reserve, disclosure, grant) or an always-on computer; Create with an approval | **partial**: Disclosures for the provider line; `Approvals.Decide` for kind 19; `Mail.SetReceiverEnabled(true)` designates the daemon, remote backend only (local refuses by design). Missing: `Enclaves().Create` with role indexer, and `GrantMailbox` | enc-m14-28 (ENC-M14-28), enc-m14-24 (ENC-M14-25/26) and enc-m14-10 (Hippius, ENC-M14-22), all not started | Fake enclave offer |
| B11 Indexer status | State, last mail, uptime, machine, cost and reserve, keeper, search grant, Stop | **partial**: `Search.GetIndexers` (name, state online/unreachable/busy). `Compute.Spend({"by":"enclave"})`. `Search.SetRemote` and `AcknowledgeIndexer`. Missing: `Enclaves().List`, `Stop`, `Keeper` and `GrantMailbox` | enc-m14-28 and enc-m14-24 (not started) | Enclave-card fixture |
| B12 A message | Receiver label, sign-in code with Copy, reply-from address, remote images off | **missing**: no way to read a message (core has `MailClient.Read`). The reply can use `Mail.Send` and `CheckSend`. The code needs `GetOneTimeCodes`, a stub | no track found. MarkSeen: mailcal-m13-10 (not started) | Message fixture |

### A.3 Bot

| Screen | Needs from the sdk | Today on sdk `sidecar` | Who builds the rest | Fakes meanwhile |
|---|---|---|---|---|
| T1 The bot | Pills (harness, model, agent count, balance, session with its context share); run terminal; tool cards; approvals in line; model badge; cost; composer | **exists**: Harness `Agents()` (with context_tokens and context_window), `AddListener` (§7.6 events: tool_execution_*, approval_pending, attestation, usage), `Prompt`, `Steer`, `FollowUp`, `Abort`, `SetModel`, `RespondUi`. Also `Models.Settings` and `Catalog`, `Agents.List`, `Compute.Balance`, `Approvals.Decide`. A remote harness pill depends on T2 | Remote harness: csurf-m14-01 (not started) | none for the local harness |
| T2 Harnesses | This device, own devices and enclaves, each with state, agents and reachability; switch, Start, create | **missing**: `RemoteHarnesses()` doesn't exist. Harness `Attach`, `Harnesses` and `Manage` don't exist. `Enclaves()` is a shell | csurf-m14-01 (CSURF-M14-01, HARN-M14-09), harn-m14-03 (HARN-M14-03/04), harn-m14-08 and enc-m14-28, all not started | Stub list from `Approvals.GetDevices()` plus a fixture shaped like List's JSON |
| T3 Create remote harness | Name, shape with hourly price, gated provider and disclosure, monthly figure, create and approve | **missing**: `Enclaves().Create` and the shapes don't exist. Disclosures and Approvals exist | enc-m14-28 and enc-m14-04 (orchestrator), not started | Fake shapes and prices |
| T4 Models | Catalog by mode with prices; local size, speed and why one can't run; TEE only; effort; disclosure lines; web-search row | **partial**: `Models.Catalog`, `Recommended`, `Pull`, `Pulls`, `Remove`, `Settings`, `SetSettings`, `AddListener`. The web-search row is missing: `InferModelsListing` leaves search endpoints out (sidecar/infer_models.go) | Web-search row: no track found | Static search row |
| T5 The agents' feed | Active agents with state and harness; updates in time order; approvals waiting; chat to all or to an @mention | **exists**: `Agents.List`, `Inbox`, `Graph`, `Broadcast`, `Send`, `AddListener` (OnThreadMessage, OnNotification, OnAgentsChanged). `Approvals.GetPending` | Team-scope inbox: skill-m13-02 (not started) | none |
| T6 @mention | Picker with each agent's state, host and task; recipient label | **exists**: `Agents.List`, `Send` | — | none |
| T8 An agent | Card: harness, model, IP, email, public TLS names, summary, threads, agents it started, runs; Message | **partial**: `Agents.Graph({"agent"})`, `List`, `Send`, and runs through Harness `Runs({"agent"})`. Missing: IP, email address and TLS names (sidecar_agents.go's header says they are "not this surface's yet") | no track found | Fixture for the reach fields |
| T9 Sessions | Every session newest first, search, which harnesses use each now; Join, Switch, Compact, New | **partial**: Harness `Runs(filterJson)`, `ContinuePlan` and `Continue` for Switch, `Compact`, `NewAgent`. Missing: text search, live harness claims, and Join (`Attach`) | Join: harn-m14-03 (not started). Search and claims: no track found | Filter Runs in the app |
| T10 Switch from another harness | Where it ran and where it will run; model offered again; taint; private mark | **exists**: Harness `ContinuePlan` and `Continue` | Enclave target: ctxh-m14-01 (not started) | none |
| T11 Compact | Context in use against the window; Compact with a focus; automatic near the limit | **exists**: Harness `Compact(agentId, instructions)`, local backend only; `Agents()` context figures; compaction_start/end events. The automatic threshold is the window less a reserve (sidecar/harness_settings.go), not Q-UI-37's 90% | 90% rule: no track found | none |
| T12 Web search | `web_search` card, disclosure summary, $0.012 charge, `search:parallel` acknowledgment | **partial**: the card comes as Harness tool events (core websearch_tool.go, websearch_render.go); `AckDisclosure` covers `search:parallel`. The network clause (`Compute.Terms` and `AcceptTerms`) isn't in the sdk yet. Whether the summary names Vercel (Q-OB-18) is unverified | bal-m13-01 (BAL-M13-03), running or queued | Fake card event |
| T7 Compute balance | Balance, auto-renew, Add credit, Redeem; last 30 days and all time by service, agent and model | **partial**: `Compute.Balance`, `Packs`, `Checkout`, `StorePurchase`, `Redeem`, `AutoRenew`, `Charges`, `Spend` (by provider, model, enclave, member or agent). `Spend` covers 7 UTC days and all time, not 30 days | 30-day window (Q-UI-13): no track found | 30-day fixture |
| T25 A program's plan (row added 2026-12-16, at sdk 75c6466e) | Goal, bar and words, time-left guess, "Reported by the program"; each step's state, agent, counts and Blocked reason, in its size tier; earlier goals with how each ended; Steer. With a deadline, First pass and Later, estimates and cuts (second pass) | **partial**: Harness `Work(agentId, runId)` with `State`, `Subscribe` and `EarlierGoals` (sidecar_harness_work.go), and `Steer`, for an in-process Harness only. Missing: each step's agent (a step has no assignee), a remote-mode view, the program's own view for T13 and T14 (`Programs()` rows carry no progress), the second pass's deadline fields | Program status: program-progress-sdk-cli (queued 2026-12-16 with the Harness work close path; the programs' half is not in it). Remote views: HARN-M14-02 and -03. Step agent and deadline fields: no track found | progress-wireframes.html's T25 fixtures |
| T26 A plan in the run | A card for each plan change, "2 done, 1 added": the whole checklist up to 12 steps, the changed steps past that, item lists as counts; the bar and dot under the session pill | **partial**: `Work(...).Subscribe` gives the latest state at most twice a second per agent; changes in between coalesce, so there is no exact change list to build each card from | Change deltas: no track found | progress-wireframes.html's 12- and 13-step fixtures |
| T27 A step's items | Title, bar, counts by state; the strip of cells, grouped past what fits, each opening its items; Failed and Blocked filters first; search by name; the list, paged as it scrolls | **partial**: `Work(...).Items` pages a step's items by state, search and cursor, with the whole step's tallies. Missing: the strip's projection, each group's counts and a cursor into it | no track found | progress-wireframes.html's 10,000-item fixture |
| D4 Programs (desktop menu) | The person's running programs and those waiting on them, Needs you first, then Working, Waiting and Idle; `<dot> <name> — <words>`; 20 rows, then "N more" to T13; a row opens T14; Loading, "No programs running", "Couldn't load your programs." | **missing**: `NetworkMenuViewController` has no Programs submenu on sdk `sidecar`, and `Programs()` has no status or `Subscribe` to fill it | program-progress-desktop-menu (its reviewed projection is on sdk `sc/program-progress-desktop-menu-recovery`), after program-progress-sdk-cli | progress-wireframes.html's D4 fixtures |

### A.4 Support

| Screen | Needs from the sdk | Today on sdk `sidecar` | Who builds the rest | Fakes meanwhile |
|---|---|---|---|---|
| S1 The conversation | Items with number, status and tier; replies; disclosure line | **exists**: `Support.Conversation`, `Send`, `Delete`, `AddListener`, `Unread`, `AddNotificationListener`, `Wake`. The service is switched off by default (core `SupportSettings.ServiceEnabled`, until gate G-SUP-service) | — | Fake conversation while it's off |
| S2 Attach | Screenshot, device logs, support bundle, previews | **exists**: `Support.Logs`, and `Send` with files and logs | — | none |
| S3 The first message | `support:urnetwork` shown whole, acknowledged once; version 2 text | **partial**: `Disclosures`, `OpenDisclosure`, `AckDisclosure`. Core tests render version 1; the version 2 text (Q-OB-21) isn't there | no track found | v2 copy in a fixture |

### A.5 Account

| Screen | Needs from the sdk | Today on sdk `sidecar` | Who builds the rest | Fakes meanwhile |
|---|---|---|---|---|
| A1 Account | Today's card and list, plus Leaderboard, Compute balance, Team and Bridge rows | **partial**: today's `NetworkUserViewController`, `SubscriptionBalanceViewController` and `AccountPreferencesViewController`; `PointsLeaderboardViewController.GetMe` (whether it gives the projected rank is unverified); `Compute.Balance`. The Team row is missing (see A4 and TM) | Team: no track found | Fake team state |
| A2 Leaderboard | Today's screen | **exists**: `PointsLeaderboardViewController`; api.go `GetLeaderboard`, `GetNetworkLeaderboardRanking` | — | none |
| A4 Create a team | What stays, first Owner, three seats through the store, Upgrade | **drafted**: `Team().CreateTeam` (`{}`) upgrades the person's own network in place, as Q-UI-45 decided (QD-1487, owner decision 934; team-create-in-place): its devices, addresses, mail and storage stay, the person is its first Owner with its user id as `member_id`, and the Api keeps the sign-in re-minted as that membership (`credential_renewed`), so no switch is needed; `Checkout` then buys the tier, a Stripe Pro subscription's unused time credited at the Team's first payment. No Team store product, and a Pro bought in a store keeps checkout's `already_subscribed` until that store's credit is built. The person keeps its own account in the team, as every member does (QD-1716): its sign-ins, email, password reset and auth codes. If the person is removed from the team, or the team is deleted, the person is given a new, empty personal network and signs in there (QD-1722). Not built yet: deleting the team, and deleting one's own account from inside a team, both refused today | sdk-team-surface, team-create-in-place | Build A4 as DESIGN-UI.md draws it, on `CreateTeam` and `Checkout` |
| A3 Account in a team network | Team name, role, network switcher | **missing**: `ByJwt` (local_state.go) carries no team or role. `/auth/network-switch` appears only in the route table | no track found | Fake team and role |

Not numbered screens, under Account › Settings: the disclosures list (Disclosures exists), Rate URnetwork (`FeedbackViewController` exists), Connected services (conn-m13-10, not started) and Approvals (safe-m13-10, not started).

### A.6 Account › Team

| Screen | Needs from the sdk | Today on sdk `sidecar` | Who builds the rest | Fakes meanwhile |
|---|---|---|---|---|
| TM1 Team | Plan and role; what's waiting; people, devices, auth keys, OAuth clients; roles, rules, signatures; IdP, domain, audit, billing | **partial**: waiting items and signatures through `Approvals.GetPending`; devices through `DevicesViewController` (`NetworkClientInfo.Roles`) and `Approvals.GetDevices`; `Sidecar.GetCarriedConfigRecords`; `NetworkDisclosures`. Everything else is missing | no track found | Team fixture |
| TM2 Add to the team | Invite with a role, IdP, approve devices, QR, MDM, auth key, OAuth client, enclaves | **partial**: device approval through `Approvals.Decide` (admission). The rest is missing; its routes appear only in the route table | Enclaves: enc-m14-28. The rest: no track found | Fake invite and key results |
| TM3 Waiting for approval | Who is waiting, how they arrived, the role, the address from the role's range; Approve, one at a time (UI-87); no Refuse until the core can refuse (UI-109) | **partial**: `Approvals.GetPending` (admissions with SafetyNumber) and `Decide`. Missing: people waiting through the IdP, and role ranges (not in DESIGN.md yet) | no track found | Fake role and range |
| TM4 New auth key | Name, role and range, uses, expiry, pre-approved, ephemeral, shown once | **missing**: `/network/auth-keys` appears only in the route table | no track found | Fake key |
| TM5 Roles | Custom and built-in roles, each with its IPv4 range and how much of it is used | **missing**: no roles or ranges anywhere (Q-UI-25 to Q-UI-28 aren't folded into DESIGN.md) | no track found | Roles fixture |
| TM6 A role | Range, holders (by hand or SCIM), what it reaches, what it manages | **missing** | no track found | Role fixture |
| TM7 Access rules | "Can this role reach that endpoint?"; rules; changes waiting for a second admin | **missing**: no ACL check or edit in the sdk (core has acl_eval.go; the CLI has `ur acl test` and `push`) | no track found | Fake check |
| TM8 Identity provider | OIDC, required sign-in, JIT, SCIM token, groups to roles | **partial**: `Sidecar.Team()`'s `State` names the providers, whether sign-in through them is required and whether SCIM is on, for a signed Owner or Admin; `AddIdp`, `SetSsoRequired`, `SetScimToken` and `ScimChanges`; `PlanRemoveIdp`, which says whose access stays open, ends at its deadline or is over, before `RemoveIdp`. Missing: groups to roles. No app has the screen yet: Android's page only says that it is coming, and Apple has no Team page | no track found | Fake IdP |
| TM9 Custom domain | Verified domain, what it's used for, DNS records | **missing**: `/network/domain-add`, `/network/domain-verify`, `/network/domain-remove` and `/network/dns` appear only in the route table | no track found | Fake domain |

### A.7 Account › Bridge

| Screen | Needs from the sdk | Today on sdk `sidecar` | Who builds the rest | Fakes meanwhile |
|---|---|---|---|---|
| BR1 By device | Block; every device's IP, private name, roles, public names, ports, forwards and subnets | **partial**: `BridgeStatus` gives the block and this host's addresses and counts; `DevicesViewController` gives device names. Other devices' IPs and names are missing (BridgeStatus leaves them out under I-13), as are roles, public names, forwards and subnets. Ports wait on `Listeners()` | Ports: lstn-m13-14, after lstn-m13-05, -10 and -12, all not started. The rest: no track found | Device-map fixture |
| BR2 A device | Address, roles, TLS names, ports, forwards, subnets and LAN devices; reachability; Open and Copy | **partial**: only this device, through `BridgeStatus`; LAN devices through `Discovery.List` (desktop only) | lstn-m13-14 (not started). The rest: no track found | Device fixture |
| BR3 By endpoint | Every endpoint by kind with reachability; Blocked filter | **missing**: `Listeners()` is a shell | lstn-m13-14, plus core lstn-m13-05, -10 and -12, all not started | Endpoint fixture |
| BR4 A blocked endpoint | Why it's blocked; the rule that would open it; Add rule or Request access | **partial**: `Directory.Request` with target socket or worker, team networks only. Missing: the blocking rule (the Listeners badge) and editing rules | Badge: lstn-m13-14 (not started). Rule edit: no track found | Fake badge |

### A.8 ur.io web app and phone views

| Screen | Needs from the sdk | Today on sdk `sidecar` | Who builds the rest | Fakes meanwhile |
|---|---|---|---|---|
| ur.io/app/burner | Three panes (inboxes and categories, list, message); indexer status; reply | **partial**: Page Worker `list` and `read_view` (raw EVS), `search*` and `quick_burner`. It is read only and signs nothing. No mail or vault views, no send | cacl-m13-02 (full member device) and fetch-m13-05 (MAILCAL-M13-13), not started. Mail views: no track found | Mock Worker replies |
| ur.io/app/bot | Run and feed side by side; pills; approvals | **missing**: no Harness on the page leg (sidecar.wasm builds with `sidecar_http`) | harn-m13-01, harn-m13-02, harn-m13-04, cacl-m13-02, harn-m14-10, infer-m13-01, safe-m13-16 and srch-m13-13, all not started. Feed and balance on the page: no track found (BAL.md keeps the compute client off the page Worker) | Reuse the app's fixtures |
| M1 Burner page on a phone | One column; Open goes to the app or its store | **UI-only** (site and app links) | — | none |
| M2 The menu | Five sections, language, Get Connected | **UI-only** | — | none |
| M3 The web app on a phone | A page sending people to the store or the app | **UI-only** | — | none |

**Count (58 rows):** exists 10, partial 20, missing 25, UI-only 3.

**DESIGN.md's M0-M10 surfaces, checked**
- **Mail (§18.5, §15.9).** `GetAliases`, `Send`, `CheckSend`, `GetSendResult` and `SetReceiverEnabled` exist. `GetVaultEntries` and `GetUsedAt` work on the local backend; the remote backend answers MAIL_UNAVAILABLE. `CreateBurner`, `Burn`, `GetOneTimeCodes` and `GetReceiverCoverage` are declared but stubbed on both backends (SDK-M8-04 put off wiring them), although the core has `MailClient.CreateBurner` (mail_burner.go:109), `Burn` (:291), `OneTimeCodes` (mail_codes.go:183) and `ReceiverCoverage` (mail_coverage.go:55).
- **The rest of §18.5.** Evs, Sockets, Approvals (with the device revocation calls), Search, Directory, Discovery, events, `SetPushToken` and `SignEdgeLogin` exist. `SidecarApprovals.CreateRecoveryCode` and `SidecarEvs.VerifiedSince` are absent; grep found neither.
- **Team.** §18.5 names no team surface. TEAM.md touched only api_dpop.go and api_network_credential.go. The second sends the §7.5-7.11 team routes with the network credential (its route table) but adds no method for them.
- **Bridge.** `GetBridgeStatus`, `AddBridgeStatusChangeListener`, `GetBridgeRoutes` and `SetBridgeLocalAddresses` exist on the Device; `SetForwardingDevice` and `ConfirmForwardingSetup` on the Sidecar; Discovery for desktops. Nothing lists every device's endpoints.
- **Account.** The shipping view controllers are unchanged.

## Appendix B: the designer's handoff, 2026-11-26

Kept outside the repos on the build's machine (.stack/briefs/ui/handoff-2026-11-26-design-ui.md); copied here whole, with one private link left out.

### The designer's handoff for DESIGN-UI.md, 2026-11-26 (verbatim, its box-drawn tables rewritten as markdown tables)

The owner pasted this on 2026-11-26 with: "Pull the latest sidecar from origin. There is a new DESIGN-UI.md . The designer
created these handoff notes:". DESIGN-UI.md and design/mocks (origin 50a7e6ba, cdd9db47) are merged into sidecar as
c366cf70. The owner then said: "The implementation needs to start working on DESIGN-UI.md after DESIGN-COMPUTE.md. Keep
the UI and end goal in mind when working through the SDK, since the UI will use common view controllers in the SDK."

---

UI direction handoff: the apps and ur.io

  2026-11-26

  Start here

  The UI direction is settled: all 47 questions are decided. It lives in DESIGN-UI.md and two mockups on the sidecar branch of the sidecar repo (commit
  50a7e6ba, pushed as cdd9db47). Build from those files; this note is the map.

  - DESIGN-UI.md: the owner's words (UI-1 to UI-16), every screen with the design sections it follows, the follow-on changes, and Q-UI-1 to Q-UI-47 with their
    decisions.
  - design/mocks/ui-app.html: 52 phone screens with sample data. Screen ids: C (Connect), B (Burner), T (Bot), S (Support), A (Account), TM (Team), BR
    (Bridge).
  - design/mocks/ui-site.html: ur.io's Products, CLI, Burner and Bot pages, the header and footer, the web app's Burner and Bot sections, and the phone views.
  - Open the mockups in a browser. With an mmm checkout beside the sidecar one they load the brand fonts; otherwise system fonts stand in. The sample data is
    made up: network ravenwood, team acme.

  Where a mockup and DESIGN-UI.md disagree, DESIGN-UI.md wins. Where either differs from DESIGN.md or DESIGN-COMPUTE.md, the section "Changes not yet in the
  design docs" says which way it goes.

  The apps: five tabs

  The tabs are Connect, Burner, Bot, Support and Account, each with an icon and a title on every platform, Android included. Leaderboard moves into Account,
  and the Feedback tab becomes Support.

  | Tab     | What it is                                                                                              | Screens                          |
  |---------|---------------------------------------------------------------------------------------------------------|----------------------------------|
  | Connect | Unchanged apart from the tab bar                                                                        | C1                               |
  | Burner  | Mail and a password manager: inboxes, groups and per-use categories, with the indexer's status on top   | B1 to B20                        |
  | Bot     | The Harness as a phone CLI, with the agents' feed, agent cards, sessions and the spend view             | T1 to T11                        |
  | Support | The chat with URnetwork support: messages, logs, screenshots and replies, each with a status            | S1 to S3                         |
  | Account | Today's list plus Leaderboard, Compute balance, Team and Bridge                                         | A1 to A4, TM1 to TM9, BR1 to BR4 |

  Burner

  - All inboxes gathers inboxes and groups. Each category's mail stays in its own inbox; search covers both.
  - A category is one address with its inbox, its own notes at the top, and a card per site. Each site card holds that site's password with its history,
    one-time code, passkey and notes.
  - Rotating a site's password puts the old one in that site's notes, dated, and in its history. Rotating the address mints a new label; the old one receives
    for 30 days, then burns. The mail stays.
  - Burner is the phone's password provider for passwords, one-time codes and passkeys at launch. A sign-up offers a new category or an existing one, and the
    site gets its own login either way.
  - Groups are shared addresses whose people come from the network's members; someone new is invited into the network first.
  - Mail tools, for inboxes and groups only: one-tap unsubscribe, spam detection with the model the person picks, automatic spam reports, and events added to
    the linked calendar.
  - With no indexer, a small indicator offers one. Owners and Admins create the indexer enclave, on Hippius. Remote images stay off, with Load images on each
    message.

  Bot

  - Pills across the top: harness, model, agent count and balance, with the session pill below. Count and balance always show whole; harness and model
    shorten.
  - Sessions are listed newest first, with search and the harnesses using each.
    - Switch moves into a session no harness has claimed.
    - Join attaches to the harness running a session in use.
    - New session starts one.
    - Compaction runs at 90% and on demand.
  - The agents' feed shows every agent's status, summaries, approvals and messages, each agent tagged with its harness, the device or client name. No mention
    sends to all agents; several mentions send one message to each.
  - An agent's card shows its harness, model, IP (its harness's, shared), email address and public TLS names, then its summary, threads and runs.
  - The balance screen shows spend for the last 30 days and all time, by service, agent and model.

  Account

  - Team covers every way in, roles, access rules, the identity provider, the custom domain and seats.
    - Ways in: email invites, identity-provider sign-in with approval, waiting devices, QR, MDM, auth keys, OAuth clients and enclaves.
    - Roles are RBAC, each with its own IPv4 range.
  - Bridge lists every device's IP, roles, public TLS names, listening ports, forwards, routed subnets and shared LAN devices, by device or by endpoint. A
    blocked endpoint names the rule that would open it.
  - In a personal network, Team is "Create a team", which upgrades the network to the Team plan in place.

  ur.io

  The header holds exactly Products, Install, CLI, Burner and Bot, beside the IP indicator, the language selector and Get Connected. Agents and Docs move to
  the footer.

  | Plan       | Price                                                                         | Includes                                                                                                   |
  |------------|-------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------|
  | Community  | Free                                                                          | Every VPN feature, 1 TB a month, encrypted, versioned storage on your own devices, Burner, Bot with local models, the CLI |
  | Pro        | $5 a month or $40 a year                                                      | Community's features with higher caps: 10 TB a month; storage on your own devices as well                    |
  | Team       | $10 a month or $80 a year for the first 3 seats; then $10 a month or $80 a year a seat | Each seat adds about Pro's caps, pooled across the team; team management, RBAC roles, the team's own sign-in and domain |
  | Enterprise | Custom services                                                               | A link to /services                                                                                        |

  - CLI page: the install box, then six features (storage, IP, port forwarding, the TLS edge, email, the model router), each linking to its docs page. No
    commands appear outside the install box. Then "Give your team the CLI" and "Read more in the docs".
  - Burner page: "as many addresses as you want", fully encrypted mail with its server on the person's device, full search, and the password manager.
  - Bot page: local models, TEE models, encrypted enclaves and every agent in view. "Agent actions in the open, only visible to you" carries one line saying
    what a team's admins see.
  - Open buttons: on a computer they go to the web app (ur.io/app/burner, ur.io/app/bot) through sign-in. On iPhone, iPad and Android they are app links that
    open the app, or the store page where it isn't installed.
  - Stores offered on a phone: the App Store on iOS; Google Play on Android, with F-Droid, the Solana dApp Store and the GitHub APK under "Other ways to
    install".
  - The web app: the apps' five sections in its sidebar. It has no phone layout; on a phone every ur.io/app address shows a page sending people to the apps.
    On a computer a page first suggests the desktop app, with "Use the web app" and "Remember my choice" (UI-117).
  - Install page: unchanged.
  - Team billing: the App Store and Google Play sell a three-seat Team subscription. Further seats are bought on ur.io through Stripe. Store and Stripe seats
    add up; if all lapse, the network falls back to Pro's caps and nothing is deleted.

  What's new against the design docs

  These decisions change data or behavior that DESIGN.md or DESIGN-COMPUTE.md describe today. DESIGN-UI.md's questions table carries each one in full.

  | Area                 | Decision                                                                                                                       | Where decided                  |
  |----------------------|--------------------------------------------------------------------------------------------------------------------------------|--------------------------------|
  | Categories           | One address with its inbox, category notes, and a card per site: password with history, one-time code, passkey, notes. VaultEntry becomes per site | UI-6, UI-11, UI-13; Q-UI-3, Q-UI-4 |
  | Address rotation     | A new label; the old address receives for 30 days, then burns; mail is kept                                                     | UI-6; Q-UI-33                  |
  | Passkeys             | At launch, one per site; on Apple's apps shown, not filled (Q-UI-10, amended 2026-12-23)                                        | UI-11; Q-UI-10                 |
  | Per-use addresses    | Unlimited on every plan, with no daily creation limit                                                                          | Q-UI-23, Q-UI-41               |
  | Groups               | Created and managed in Burner; network members only                                                                            | UI-10; Q-UI-38                 |
  | Mail tools           | Unsubscribe (RFC 8058), model spam detection, spam reports, events to the calendar; run on the indexer, or on a phone with the app open; any model the person picks, a direct one after its disclosure | UI-12; Q-UI-42 to Q-UI-44 |
  | Indexer enclave      | Hippius is the first provider                                                                                                  | Q-UI-9                         |
  | Sessions             | Session pill; switch, join, new, compact; one harness runs a session, others attach                                            | UI-8, UI-9; Q-UI-36, Q-UI-37   |
  | Agents               | Tagged with their harness; the card shows IP, email address and public TLS names                                               | UI-4; Q-UI-32                  |
  | Roles                | RBAC: several roles per person or device, written into the signed policy as groups, tags and rules; identity-provider groups can map to roles | UI-3; Q-UI-26 |
  | Addresses            | Each role has an IPv4 range, a /24 by default and up to a /20, from the network block's lower /17; a device's first role sets its address | UI-3; Q-UI-25, Q-UI-27, Q-UI-28 |
  | Bridge               | Replaces the Listeners section; rule editors add a blocked endpoint's rule, others request access                              | Q-UI-29, Q-UI-30               |
  | Spend view           | The last 30 days and all time, everywhere                                                                                      | Q-UI-13                        |
  | Plans                | Community, Pro and Team; storage on your own devices on Community and Pro; Team's first 3 seats for $10 a month or $80 a year   | Q-UI-19, UI-16                 |
  | Billing              | The stores sell a three-seat Team subscription; more seats through Stripe on ur.io                                             | Q-UI-46, Q-UI-47, UI-16        |
  | The web on phones    | Open buttons go to the app or its store; the web app refers phones to the apps                                                 | UI-7; Q-UI-34, Q-UI-35         |
  | The web on computers | ur.io/app first suggests the desktop app on Mac, Windows and Linux, and can still be used                                      | UI-117; Q-UI-131               |

  Changes not yet in the design docs

  None of the documents below has taken these decisions yet. UI work can start from DESIGN-UI.md now; code that depends on DESIGN.md's data or protocol
  changes waits for its track.

  | Document           | Changes                                                                                                                                                         | Applied by                              |
  |--------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------|-----------------------------------------|
  | DESIGN-COMPUTE.md  | Spend view to 30 days and all time (R-BAL-9, §9.13, §15.4, §20.8); the session pill and session screen (§15.4, §7.10, §24.7); the agent card (§15.4, §20.8); Bridge replacing Listeners (§15.4, §26.10); mail tools on the indexer, and events from mail (§11.10, §23); Hippius first (§11.10, §4.7) | The design owner, next |
  | DESIGN.md          | Plans, prices and storage (§20.4, §1.8); Team billing (§20); per-use address limits lifted (§20.4); categories with site cards, password history kept (§15.8); mail tools (§15.9, §21.8); roles as RBAC (§7.5, §8); role address ranges (§17.4); the apps' tabs (§18) | DESIGN.md's own track; never edited by hand |
  | mmm: the site      | Header, footer, Products, the CLI, Burner and Bot pages; the web app's sections and its phone page (Header.jsx, Footer.jsx, AppLayout.jsx); SITEMAP.md; the CLI's docs pages | The site's owner |
  | mmm/DESIGNSTYLE.md | "Split layouts": Leaderboard inside Account's list-detail, and wide layouts for Burner and Bot; "Supported form factors": the web app's phone page               | The site's owner                        |

  Rules every screen follows, and what's left

  Every screen follows mmm/DESIGNSTYLE.md and the owner directive that no URnetwork component sees plaintext.

  - One primary button per screen; placeholders sized like their content; layout by window size class, never by device; split layouts on wide windows;
    commands in the code face with a Copy button.
  - Support is the one place people write to URnetwork, and the app says so before the first message (S3).
  - Every model and enclave choice shows its provider's disclosure line; a direct model asks before its first use.
  - Outward actions follow DESIGN-COMPUTE's approvals: the device's check may approve where auto mode allows, and calendar events with other people on them
    always ask.
  - Remote images in mail stay off until the person loads them; the Harness renderer never fetches what output names.

  Still to come in DESIGN-UI.md: each screen's loading, empty, error and offline states; platform differences; tablets and foldables; accessibility; final
  copy; and the sdk view controller behind each screen.

## Appendix C: the designer's UI-17 handoff, 2026-11-26

Kept outside the repos on the build's machine (.stack/briefs/ui/handoff-2026-11-26-ui17.md); copied here whole, with one private link left out.

### The designer's UI-17 update, 2026-11-26 (verbatim)

The owner pasted this on 2026-11-26 (between 18:27 and 19:01 CST) with "Pull the latest. A handoff note:". Its commit, 8caa68aa (DESIGN-UI.md
UI-17 and design/mocks), was already in sidecar (dr23-late-fold merged it). The note's link to the updated handoff document
on claude.ai was not opened: the orchestrator works from the repository's DESIGN-UI.md and mocks.

---

  UI direction update: private web search in Bot, and "fully searchable" Burner

  The UI design is now on main as well as sidecar, both at 8caa68aa. There are two changes since the handoff note, recorded as UI-17 in DESIGN-UI.md. The
  handoff doc is updated: [a link to the designer's artifact, left out of this copy]

  1. Private web search in Bot

  The person and every agent can search the web. DESIGN-COMPUTE §21 already designs this search, so no design doc changes; build it from §21. The device calls
  Parallel's keyless gateway through URnetwork's network, and each search costs $0.012 from the compute balance.

  - T12 (new): a search during a run.
    - A web_search card lists each result's title, site, date and excerpt. A link opens only when tapped.
    - Under the results is the disclosure's one-line summary, word for word from §21.6: "Parallel and Vercel read this search, and Parallel
      may train on it; URnetwork doesn't see it". After it come Read more, linking to the full text, and the charge.
  - T4 (models): a Web search section listing search/parallel/fast at $0.012 a search, with the same line and a link to the disclosure.
  - First search: the person accepts the search:parallel disclosure before their first search. No agent can accept it for them (R-SRCH-9).
  - ur.io Bot page:
    - The hero adds "Search the web privately."
    - A fifth, full-width feature card: "Private web search".
    - "Where your words go" gets a Web search row. Its who-could-read cell says "Parallel, and Vercel, which hosts its gateway". The URnetwork row now covers
      searches too.
  - ur.io Products: Community's Bot line reads "local models free; remote models and private web search from your compute balance".
  - Copy rule: say only what the disclosure says.
    - Parallel never learns who asked, and no URnetwork server sees a search.
    - Parallel and Vercel do read each search, and Parallel may keep it and train on it.
    - The history keeps the search but not its results, so never write "results aren't kept" on its own.
  - When it ships: users get search only after gate G-SRCH-parallel passes (§21.11, §21.16). Until then the signed policy has no search line, and the Harness
    leaves web_search out of its tools. So the app shows no Web search section in T4, and T12 can't occur.

  2. Burner says "fully searchable"

  - ur.io/burner hero: "Burner is fully encrypted, fully searchable email whose mail server runs on your own device. As many addresses as you want, a fresh
    one for every site, and a password manager that keeps each one's login."
  - The web app's Burner section: "As many addresses as you want, fully encrypted and fully searchable, with the mail server on your own device and a password
    manager built in."

  Where to look: design/mocks/ui-app.html, now 53 screens with Bot as T1 to T12, and design/mocks/ui-site.html for the Bot, Products and Burner pages.

## Appendix D: the owner's v1 scope update, 2026-11-26 to 27

Kept outside the repos on the build's machine (.stack/briefs/ui/handoff-2026-11-27-v1-scope.md); copied here whole, with one private link left out.

### The owner's v1 scope update, 2026-11-26 to 27 (verbatim)

The owner pasted this on 2026-11-27 with "Pull the latest origin. The version1 scope was updated." Its sidecar commit,
e1ba264f (DESIGN-UI.md's "What this changes in other documents" table, the Bot page's TEE lines in design/mocks, and the
Team launch research under design/reports), was merged into sidecar as 39bab39f. DESIGN-COMPUTE.md and DESIGN.md do not
carry these decisions yet.

---

  Handoff: changes to the sidecar v1 scope (owner decisions, 26–27 Nov 2026)

  These came out of the outbound campaign planning. Your answers are recorded word for word in mmm/outbound/PLAN.md §7 (mmm 678f7bd2f). DESIGN-UI.md already
  carries them (sidecar e1ba264f, in the "What this changes in other documents" table). DESIGN-COMPUTE.md and DESIGN.md don't have them yet.

  1. TEE models, encrypted enclaves and web search are in v1

  The owner: "all of these are in the first release. We need to adjust the plan if that is marked otherwise."

  What DESIGN-COMPUTE says today, all of which changes:
  - §19's first compute release is M11, M13a, the listeners track and Codex on local models, and "waits on no other company."
  - TEE models were dropped from launch under CO-32 and pushed to M15.
  - Enclaves come at M14, behind G-PROV-hippius (EPC-1 to EPC-9) and the audit.
  - Web search waits for G-SRCH-parallel (§21.16).

  What this means for the build:
  - The gates move onto v1's critical path; none goes away.
    - G-SRCH-parallel: the payment-path test. The external review of searchsigner and counsel's read on payee screening (§21.11) run alongside ([owner decision 1196](DESIGN.md#od-1196)).
    - G-PROV-hippius, for user enclaves and for Burner's indexer enclave (B10).
    - A TEE provider ready at launch.
  - CO-32 still drops any provider that doesn't accept gamma at launch. TEE models in v1 need a TEE provider that takes gamma, or the owner revises CO-32.
    That needs the owner's decision.
  - Credits go on sale in v1. Q-BAL-13 sells them "only once something can spend it", and TEE models and search now do.
  - The v1 UI carries the disclosures.
    - TEE models: "proves the machine, not the code that reads your words" (C L478).
    - Search: "Parallel and Vercel read this search, and Parallel may train on it; URnetwork doesn't see it" (§21.6).
    - Enclaves: who runs them and what the check covers.
  - If any gate can't pass by the merge, raise it with the owner early. Either the date moves or the feature does.

  2. Team seats follow GitHub's model

  The owner: "When a new seat is added, it has to be paid up front. The admin has to approve the new charge. This is the github or slack model. I want to
  adopt it." Then: "GitHub: seat stays until removed."
  - The subscription includes the first three seats.
  - When someone joins and every paid seat is taken, the join waits until an admin approves one more seat. That seat is charged up front, prorated for the
    rest of the billing period.
  - A seat stays paid until an admin removes it. Removing it lowers the bill from the next renewal, with no refund.
  - Auditor, Billing admin and agents take no seat.
  - Store-billed teams, on the three-seat store subscription, buy extra seats on the web through Stripe.
  - This replaces DESIGN.md §20.9's billing by members active in the last 30 days, through DESIGN.md's own track (never edited by hand).
  - It needs UI: an admin sees and approves the charge, and Account → Team shows the paid seats.

  3. One Team price in every region

  The owner: "There is no regional pricing for teams. There is one price for all regions."
  - $10 a month or $80 a year for the first three seats, then $10 a month or $80 a year for each extra seat.
  - Team has no regional tier, unlike Pro, and store listings carry the same price in every storefront.

  4. Site copy (mmm, the ur.io build)

  The Bot page's TEE row and card are reworded in sidecar/design/mocks/ui-site.html:
  - Row: "Runs on the provider's TEE hardware, which proves the machine, not the code that reads your words. The provider is trusted not to attack it."
  - Who can read it: "Only the provider".

  The page's TEE models, enclaves and web search now match the v1 scope.

  5. Launch work the campaigns depend on (the owner assigns it; some may not be yours)

  - ur.io/security:
    - the trust statement (D-TRUST-4) and the canary;
    - the list of what our servers see (DESIGN.md Appendix G) and "not yet audited";
    - the threat model, sub-processors and retention;
    - a Create a team button.
  - Corrections to our own claims:
    - "100% open source": the store key open_source_transparent and mmm/ur.io/SITEMAP.md;
    - the skill's "distributed scraping" recipe (skill/SKILL.md:102);
    - one plain statement of how Team relates to the exit network.
  - ur.io: a "Tell me when Team launches" opt-in box on the Products and CLI pages.
  - Server: an outbound stream in the re-engagement engine. It needs role links that save only on a button press, a per-network role used only for follow-ups,
    holdouts, and the 7-day cap counted across every program.

  6. Timing

  - The sidecar product merges, likely in mid-December.
  - reengage_lapsed_1 is decided and ended in early December.
  - The campaign emails go out after the merge, each only once everything on its "send only when" list is true.

  Where to look

  - mmm/outbound/PLAN.md §7: every decision.
  - mmm/DECPLAN.html: the plan as slides.
  - DESIGN-UI.md's follow-on table: the rows for Q-OB-9 and Q-OB-10.
  - sidecar/design/reports/Team launch competitive landscape.md: the research.
