## 18. SDK, apps, and extension integration

### 18.1 Purpose and scope

This section owns `sdk/sidecar.go` and its binding gates, host services, wakes, search on devices (policy, conditions, background windows and `SidecarSearch`), remote search's requester side on app hosts (its modes, notice and states, and how apps see failover and merge), the team directory's app surface (`SidecarDirectory`, access-request approvals), the drop-history calls, the forwarding role that every app's VPN component runs (owner decision 197) with its setup, keys and seam `deviceBridge` and its posture, per-platform placement (with §5, X10), where each host keeps a Community network's local store and the storage calls that show and move it (`Storage()`, the migration bar's and wizard's seams; owner decision 816), the cloud setup wizard's calls and the keeping of its credential (`CloudSetup()`; owner decision 817), the browser sidecar and its key origin (X14), cloud hosts and their allow-list, and size budgets. §17 owns the bridge engine, §7.9 and §8 admissions and the projection, §5 the gate, pairing and alarms, §11.14 the search index, its read path and remote search's wire, eligibility, failover and merge, §16.11 the directory, §11.7 and §11.13 the drop, §16 approvals, §19 the push sender, §11.13.1 the storage service, migration and export, DESIGN-COMPUTE.md §11 the cloud adapters, images, evidence and the kept credential's mechanism, DESIGN-UI.md the storage and cloud wizard screens; app UI is out of scope (owner rule 6). DESIGN-UI.md designs it: every app's tabs are Connect, Burner, Bot, Support and Account, each with an icon and a title on every platform, and ur.io/app's sidebar takes the same five sections, with no phone layout; Leaderboard moves into Account, and the Feedback tab becomes Support, the support conversation alone, its survey moving to Account › Settings (owner decisions 907, 911). Each tab builds on seams this design or DESIGN-COMPUTE.md gives: Burner on §15's mail and vault (18.5's `SidecarMail`), Bot on DESIGN-COMPUTE.md's Harness, Support on its support skill, and Account's Team and Bridge on §7, §8 and §17.

### 18.2 Requirements

| id | requirement | source |
|---|---|---|
| R-SDK-1 | An sdk `Sidecar` struct exposes the key controls | PLAN.md:28 |
| R-SDK-2 | Apps use it directly; the extension runs it as a background web worker | PLAN.md:28 |
| R-SDK-3 | Device integration (ip addr, port forward) via abstractions the Sidecar implements | PLAN.md:31 |
| R-SDK-4 | Bindings link only the sidecar core, never `mcp/` or `cli/` | PLAN.md:7 |
| R-SDK-5 | gobind types only; exports pass mobileexports, the C ABI and js | x/mobile bind/gen.go:480-512 |
| R-SDK-6 | iOS extension within its executable ceiling, 52,428,800 B today and 56,623,104 B from M4 (owner decision 215), and a 32 MiB Go soft limit | sdk/build/check_apple_size.sh:9; apple/app/extension/TunnelMemoryBounds.swift:139,143 |
| R-SDK-7 | No server holds keys or plaintext | CONVENTIONS §0 |
| R-SDK-8 | Quick burner: "Must log in, runs a new DeviceRemote in browser" | cli/UI.md:160-164 |
| R-SDK-9 | With no connected remote, "start a local device that listens" | cli/UI.md:67 |
| R-SDK-10 | Runs in cloud-agent environments, behind a published host list | sidecar/design/market2.md:537; owner decision 49 |
| R-SDK-11 | The sdk Api owns the JWT and its refresh | sdk/device_token_manager.go:20-27 |
| R-SDK-12 | Apps approve outward actions, admit devices, act on admission alarms, veto recovery windows | §2 I-4, I-8; owner decisions 112, 126, 127, 149 |
| R-SDK-13 | Every host that searches a repo keeps its two latest buckets synced (phones' team directory aside, 18.4); desktops and indexers keep all in the background; phones fetch it at "search more" for repos no designated indexer answers, browser tabs at "search more", both also in the background on Wi-Fi while charging; each device can override | owner decisions 154, 177, 178 |
| R-SDK-14 | Once its network designates an indexer that may answer, an app host's "search more" asks it for verified hits by default instead of downloading all; with none designated, the default, the phone downloads and searches its own index; per device `on`, `own` or `off`; another member's device only after the app names that member | owner decisions 175, 177, 178 |
| R-SDK-15 | Every app shows the migration bar whenever its device holds local content outside its network's current store, on a local store and after a move to a compute plan or Team, never for queued writes alone, which show only as a quiet sync status, and the bar launches the migration wizard, which asks about each clash | owner decision 816 (the owner's words, answers 5, 6) |
| R-SDK-16 | Each device's storage settings hold the cap of any store it holds, none by default, and its cache's, 2 GiB on phones and browsers and none on desktops; the storage screen says where Community data lives and offers an encrypted export | owner decision 816 (answers 4, 9) |
| R-SDK-17 | The apps' cloud setup wizard creates an indexer or an enclave in the person's own Google Cloud project or AWS account, billed there: the clouds offered, sign-in on the device, a plan with the cloud's price estimate, create with progress and status, then start, stop, resize and delete, keeping only a least-privilege credential in the device's keychain, never on URnetwork's servers | owner decision 817 |
| R-SDK-18 | On a Community island every app pairs this device with another of the network's islands by a safety number the person compares on both, lists and unpairs its pairings, and on a device paired with the mail receiver reads that mail live through the receiver, sending and making burners through it; an unpaired device says where mail lives and offers pairing or a store indexer | owner decision 816 (answers 19, 23, 25) |

### 18.3 What exists today

- **Bindings.** gomobile binds only `github.com/urnetwork/sdk` (sdk/build/Makefile:101, :150, :160), plus an `ios_extension` binding (:155); Android output passes `mobileexports` (:118; sdk/build/cmd/mobileexports/main.go:128-137). The signed extension had 4,690,096 B of headroom on 2026-11-02 (sdk/build/APPLE_EXTENSION_MEMORY_BUDGET.md); sdk.wasm is 74,965,628 B (2026-10-31).
- **Auth.** The Api owns the token, its refresh (sdk/device_token_manager.go:20-27; sdk/api.go:364, :3672) and the network credential (:203-207), which `.auth_state` keeps beside the device client token in a 0600 file (sdk/local_state_auth.go:31-35; sdk/local_state.go:22). A confirmed 401 reaches `AddAuthLogoutEventListener` with its generation, which `IsAuthLogoutCurrent` checks (sdk/api_auth_logout_event.go:11-39), and cause `session_revoked` only for a session the server confirms revoked (sdk/api_auth_logout_cause.go:31).
- **Extension.** Its background script (extension/manifest.config.ts:35-43) keeps a network `by_jwt` in `chrome.storage.local`, written on SSO login, an external `SET_JWT` and the ur.io bridge's `SETUP` and `REFRESH_JWT` (src/background/index.ts:134, :201-206; src/bridge/background.ts:502-508, :560-565); its sdk.wasm serves only the popup (src/utils/sdk-wasm.ts:1-10).
- **connect.** In-band auth exists (connect/transport.go:2556-2600; server/connect/transport.go:1507-1552), but without `CheckOrigin` (:1597-1601) cross-origin browser upgrades fail (gorilla/websocket@v1.5.4-0.20240701034025-d67f41855da4/server.go:89-99, the version connect and server require since GO-2026-6278's bump). Proxies are SOCKS5 only (connect/net.go:333-363). `Client.Send` takes a per-frame ack callback (connect/transfer.go:4228-4235).
- **Apps, hosted devices.** The iOS app has `aps-environment` (apple/app/network/network.entitlements:5-6); no server code sends APNs or FCM. ur.io's hosted DeviceLocal (server/proxy/proxy_device.go:1302) sets `HostedIncompatible` (:1483; sdk/device_local.go:893-910); the server knows it by its `proxy_device_config` row (server/db_migrations.go:2777) or as that client's child (server/model/network_client_retired_hosted.go:2-6).

### 18.4 Roles, placement, identity

**Android app gate (QD-1707, QD-1720).** With Android’s `SidecarAppGate` closed by default, keep the existing four-tab app and Feedback as Support. Create no app Sidecar. Only debug builds show the Developer switch. In any build the SDK’s network availability answer can open the gate when AN-2 is present. Preserve all server and preview-network checks.

An open gate shows Connect, Burner, Bot, Support and Account with titles. Keep the Leaderboard under Account and the survey under Settings. Until the service is ready, say what is coming or unavailable. The app switch governs the screens and entry into setup. It never enables forwarding.

A top-level no-egress mint requires `strict_exp`. The lifetime declaration affects only the existing session exemption, never whether the client counts as a device (§7.4, §20.8, QD-1699; owner decision 1515).

Two roles (owner decisions 87, 197). The forwarding role is all of sidecar that runs in an app's VPN component (Apple's network extension on iOS and macOS, Android's VPN service, the Windows and Linux app services): the device's IP and port forwarding, that is §17's overlay address, port forwards into the device, routes to other devices' subnets and its own advertised subnet, with no sidecar-subprotocol peer. It is `sidecar/device` with the root's forwarding files (D-SDK-20, 18.10), and it is self-contained (18.6): its own forwarding keys, its sidecar's forwarding Delegation in the authorization log (§7.9), forwarding clients it refreshes itself, and its own reading of the config repo, from which it compiles its rules, so it never waits on the app. It runs whenever the VPN component runs, and no setting turns it off. The sidecar role is the full `sidecar.Sidecar` (§5) on its own Required client: a child in the device client's network (server/model/network_client_model.go:374-394), top-level in any other (owner decision 23); on app hosts it runs only while the app is open, as iOS suspends it, OS-granted windows (including a single Android fill request under §18.15) and wakes aside (18.7), on Android too (owner decision 197); one the person leaves for a moment is paused before it closes (below; owner decision 1097). A CLI host has no forwarding role: its daemon runs §17's bridge in process under its own identity key (§17.10).

| Host | Forwarding role | Sidecar role | Client (X10) | Secrets | Budget |
|---|---|---|---|---|---|
| iOS | network extension; 18.10's budget (owner decisions 215, 216, 491) | app, while open | child | keychain group `network.ur.sidecar`; forwarding's keys in the extension's own (§5.9) | 32 MiB |
| Android | VPN service | app, while open (owner decision 197) | child | AndroidKeyStore; `noBackupFilesDir`; forwarding's under its own alias and files (§5.9) | 16 MiB, added |
| Desktop apps | network extension (macOS), `urnetworkd` (Linux), app service (Windows) | the app, while it runs (owner decisions 1226, 1227; below). Where the person's own `ur daemon` of the same release runs, the app attaches to it in remote mode (owner decision 493) | child after §5.8's pairing | §5.9 | 128 MiB; 192 MiB designated for search (§5.4) |
| CLI, cloud VM | none | `ur daemon` | top-level, §20.8 (cloud: tagged, ephemeral, by ReaderWraps) | §5.9 | 128 MiB; 192 MiB designated for search (§5.4) |
| Extension, ur.io pages | none | Worker (18.8) | top-level, declared no-egress (§20.8) | non-extractable WebCrypto key and IndexedDB, in 18.8's key origin (quick burner: memory) | 64 MiB heap above wasm data |

**Phone and browser values (owner decision 815).** iOS and Android builds apply the design's phone values over `DefaultSidecarSettings()`, as sdk narrows connect's defaults for mobile: evs diffs files only up to 1 MiB, uploads 2 segments and 2 path-map parts at once and closes map parts at 1 MiB, signing a part holding it about twice, near 2.2 MiB at the peak (§11.11); search takes this section's phone values, as sidecartest's phone hosts model them; §6.6's mobile values hold, the process's reassembly at 2 MiB and its stream credit at 8 MiB among them; Argon2id runs at 19 MiB for new wraps (§5.9); `MemoryBudgetByteCount` is the Budget column's 32 MiB on iOS and 16 MiB on Android; on Community the cache of a store another device holds, `Storage.CacheByteCount`, is 2 GiB, a hosted store's mirror keeping §11.11's rules (owner decision 816); and mail's settings come through `ApplyMobileMailSettings` (§15.7). Desktop hosts keep their own values, the cache uncapped among them. Every js leg takes §6.6's mobile values, a 32 MiB `MemoryBudgetByteCount`, the phones' 2 GiB `Storage.CacheByteCount`, `Search.MemoryByteCount` at the page Worker's 8 MiB plus 256 KiB of version-table pages, `Search.DaemonSearchCount` 1, so its searches fit that 8 MiB, `Search.SyncRoundCount` 1, as on phones and in DESIGN-DETAILS.md 7.2.1, and Argon2id at 19 MiB, t=2, for new wraps, so every js default fits the Worker's heap budget in the table above and M13a's connect-in-Worker leg starts inside it; its evs values stay the desktop's, but a Worker runs one upload of each kind at a time (18.8). The Worker's main holds the heap to that budget with Go's soft memory limit, 64 MiB of what the runtime maps, which leaves the wasm's data out as the budget does: linear memory never shrinks, and the collector alone lets a heap double before its next cycle, so one save of 4 MB could leave a tab over 100 MiB of heap. The limit refuses nothing: a heap that needs more takes it, and above the budget the limit follows the heap, set after each cycle to what the heap then needs and a quarter of its live bytes more, since a limit below the live heap would start a cycle for every few bytes and, each cycle marking to its end before the program goes on (owner decision 492), leave the program hardly a turn; and §6.6's stream windows open at their minimum under pressure above half of it.

**Storage (owner decision 816; D-SDK-34).** On Community, and on Pro without a compute plan (CO-125), each device holds or reaches its network's local store as §11.13.1 says; on compute plans and Team the store stays hosted, as designed. An iOS or Android app holds its island in its own container under its `StateDir`'s `store/<network_id>/` (§5.9), in the phone's iCloud or Google backup, sealed objects only, while the person's switch is on, the default (18.7's storage hosts), its storage service running in the sidecar role, its in-process state within `Storage.MemoryByteCount`'s 4 MiB inside the Budget column (§5.4), and serving the island only while the app is open (§3.6), so the agents and tagged servers it admitted, and the devices paired with it, reach it only then; it never holds the network store but for that island while it gives it to the store indexer it named (§11.13.1). Two islands' devices may pair (§7.9's pairing; owner decision 816's answer 19), each reaching the other's listed services, bridge entries and Harness under the other's policy, never its storage, a device paired with the mail receiver reading its mail live through it (§15.4); an app pairs, and is reached, only while open, a desktop app's pairing being its daemon's, and a browser's island does not pair (D-SDK-40). A desktop app's island, or the network store where its daemon is the store indexer, is `ur daemon`'s, which the app reaches in remote mode (§5.8); a browser's island is 18.8's; and the network store may instead sit on the network's indexer enclave, on its provider's persistent volume (DESIGN-COMPUTE.md §11.10), which every app reaches over `evs/store` as it reaches a daemon. A device that does not hold its store keeps the cache, §11.4's sealed mirror extended, which `Storage.CacheByteCount` (§5.4) caps at 2 GiB on phones and every js leg and leaves uncapped on desktops, evicting clean, unpinned content least recently used first and never a queued write; a store a device holds is unbounded unless its own cap, `Storage.CapByteCount`, is set, a browser's also within its quota (18.8). Both are each device's own settings, over its host class's default as `Search.AllPolicy` is: set in the app's storage settings (`SetCap`, `SetCacheCap`, 18.5) or by `ur storage cap` and `ur storage cache`, sealed in §5.9's state and never in the config repo.

Phones mirror `mailcfg`, `vault/` and `i/` in full and head-read `m/` (§11.13) of a store they do not hold, the mirror being the cache on Community, while a phone holding its island holds all of it (owner decision 816). Of §7.9's authorization log, every sidecar, phones, page Workers and agents included, keeps what §7.9's `retain` row says, every entry from the log's retention point included on member devices running `ur daemon` (desktop and CLI hosts): api's, which a site loss resumes from (§19.10), or on Community the point of its store's holder, which sequences the log (owner decision 816). A config writer folds once the unfolded tail spans 1,024 entries or 24 h, at its next start if it was offline (§7.9's fold), so while one runs, kept tails stay within about 2,048 entries and a new device, a page Worker included, re-applies at most about 1,024. Marks: fg, foreground; VPN, whenever the app's VPN component runs (owner decision 197); awake, Firefox event page alive; outbox, D-SMTP-18; C4, §4's browser carrier.

| Feature | iOS app | Android | Desktop daemon | Extension: Chrome / Firefox |
|---|---|---|---|---|
| evs, mail read, burner logins | fg | fg | yes | yes / awake |
| Community store (owner decision 816) | its island in the app container, served fg; else the cache, 2 GiB | the same | its island, or the network store as the store indexer; else the cache, uncapped | the daemon's, through the native host; from M13a ur.io's page Worker: an island in browser storage, else the cache, 2 GiB (18.8) |
| Island pairing (owner decision 816's answer 19) | fg: pairs, and is reached by its paired devices, while open | the same | the daemon's, through the app, reached always | no: a browser island neither listens nor pairs |
| Cloud setup (owner decision 817) | fg, its credential in the keychain | fg, likewise | the desktop app's wizard, the daemon keeping the credential | no |
| Search: buckets; all | fg; Wi-Fi while charging; "search more" asks a designated indexer (fg), else downloads | fg; the same | yes; background | yes / awake; "search more" |
| Mail send | fg, outbox | fg, outbox | yes (§14) | outbox |
| Socket dial | fg | fg | yes | C4 |
| Listen: mail, sockets, TLS | fg | fg | yes | no |
| Go apps: build and run (DESIGN-COMPUTE.md §58; built, in no released app, 2026-12-26) | fg | fg | yes | no; ur.io's pages build and run them, and never listen; of a Go app's acts ur.io asks for a passkey for three, publishing its address and its daily budget (owner decision 1294) and starting it on another device (DESIGN-COMPUTE.md §58.4) |
| Approvals, admissions, alarms (18.5) | fg | fg | app or `ur approve` (for other sidecars); presence key | alarms only; on ur.io's pages from M13a, while a page is open, as an app (18.8; owner decision 794) |
| Forwarding (§17): routes and forwards out / hosting | VPN, at most 4 links at once (§17.5) / VPN | VPN / VPN | the app's VPN component, else `ur tun` / likewise; `ur bridge` | no; a page reaches a private name by a link of its own (§12.9) |

iOS suspends backgrounded apps (https://developer.apple.com/documentation/backgroundtasks), and Android's sidecar role now runs only while the app is open, whether or not the VPN runs, OS-granted windows (including a single Android fill request under §18.15) and wakes aside, as on iOS (owner decision 197), so Android 15's 6 h daily cap on `dataSync` without a VPN [R:sdk-clients] no longer bears on it; forwarding alone runs in the background, in the VPN component.

**Leaving the app for a moment (owner decision 1097).** To copy a code or pick a photo, a person leaves the app and comes back. The phone's sidecar role is then paused, not closed: it admits no work, its client's generation ends at the next item's boundary, and its instance, its unlocked keys and its open handles stay in memory, so each screen is as it was on the way back. On iPhone and iPad one thing goes on: a mail to an outside address that the person has already sent, for as long as iOS allows and at most 170 seconds (owner decision 1345). It closes fully:

- 5 minutes after the person left (`SidecarAppHostSettings.PauseKeepMillis`), inside the 10 minutes after which an idle keychain locks (§5.9; owner decision 284). A process the OS held runs no timer, so the time away is measured again on the way back;
- at once when the OS says that memory is short, when the person signs out or the sign-in is replaced, when the app's sidecar gate closes, and when the phone's credential storage is closed again. The lock screen alone ends nothing: §5.9 and 18.7 ask for the first unlock since the phone started.

**An agent that is working (owner decision 1593).** While a session or an answer of the person's runs, the phone goes on with it after they leave, and takes on nothing new. Android does so in a foreground service with a notice and Pause, up to 6 hours in one stretch, with a model on the phone too. An iPhone gives half a minute, and from iOS 26 a task with the system's own notice and Stop; a model on the iPhone itself pauses at once. It pauses by itself below 10 percent of battery without a charger, below 20 with a model on the phone, in the system's power saving, and when the phone is hot. A pause ends the turn at its next safe point and loses nothing; the session goes on in the open app without a question. A notice says how it ended, one for all of them.

A paused role runs a fill or a wake (18.7, 18.15) under that window's own grant and pauses again. A background search closes it and opens its own, without sockets and tls. After a close the instance opens again as soon as the close has answered, with no fixed wait. `SidecarAppHost` in package sdk is this lifecycle, one for Android and iOS: the app reports its shell, device, foreground, first unlock, OS windows, clock changes and low memory, and draws the host's snapshot. The host also says how long each window of the OS is used for (`SidecarAppWindowBudgetMillis`): a mail being sent at most 170 seconds (owner decision 1345), a wake 25 seconds, a search 8 minutes, and each ends 2 seconds before the OS would end it. As the person leaves, `LeaveForeground` says whether a mail needs such a window, and the host ends it as soon as the mail is out or the app is in front again.

**One host for the desktops.** `SidecarDesktopHost` in package sdk is for the Windows and Linux apps what `SidecarAppHost` is for the phones and the Mac, over the app's own daemon or an installed `ur`. The app reports its window, its server, its device and its language, and draws the host's snapshot. The host reads the sign-in itself and decides the rest: when a Sidecar opens and closes, when a Team that isn't paid for is tried again (at each return to the app, once a minute at most, and once as its plan page reads that the plan is on), which pages ask for the account's sign-in first, which device forwards, and when the app signs out. After an account or a Team was deleted in this app, or a Team was left, whichever page did it, the host erases what this computer keeps of that network and asks for the sign-out. It writes down which network goes before it erases anything, so an app that ends on the way goes on at its next start. No app has such a rule of its own.

**Every desktop app runs the sidecar inside itself (owner decisions 1218, 1226, 1227; built, in no released app, 2026-12-29).** Windows, the Linux app in all its packages (deb, rpm, Arch, AppImage, Flatpak) and both Mac apps are to link the sidecar as the phones' apps do, and start no `ur`. The owner, of Windows: "it should not launch a separate program", and then of the others: "Yes, all desktop apps". This release waits for it.
- *Mail and the Bot* run only while the app runs.
- *One switch in Settings (owner decision 1229).* The app's own switch for starting at the person's sign-in, on Windows "Launch URnetwork on system startup", starts it hidden in the tray or the menu bar, and closing the window hides it there. So there is no second switch, and "Keep running in the background" goes. The row says that mail arrives and the Bot works only while URnetwork runs.
- *On a Mac (owner decision 1231)* both apps keep their sandbox. A `ur` that the person installed on the same Mac is a device of its own. The sandbox takes nothing from the Bot, whose runs have folders of their own inside the app on every device. But Claude Code and Codex can't hand their sessions to a Mac app, and the person's own git and jj can't use it. For those they install `ur`.
- *On Linux (owner decisions 1230, 1233)* some acts need our service, which only a package or the install archive brings: the VPN, and whatever asks for the computer's password first (§15.8, §16.6). While it isn't installed, the app shows a banner that says so and opens the install wizard. An act that needs the service brings the banner to the front as a dialog. Nothing asks for a password before that: the administrator's is asked once, in the wizard, after the person presses Install, and every other prompt follows directly on the person's own press. The app installs the service of its own release and never puts an older one in the place of a newer. The release's signature gives the package's hash, and root checks it again on a copy that nobody else can change (DESIGN-UI.md has the pages; written, not built yet, 2026-12-24).
- *`ur`* stays a download of its own, for the terminal and for computers without an app. Its daemon (§5.8) is unchanged.
- *One computer, one device (owner decision 1228),* on Windows and on Linux as a package or an AppImage. The app holds the lock and serves the control socket that `ur daemon` would, so an installed `ur` talks to the app while the app runs. Where the person's own daemon of the same release already runs, the app attaches to it and starts nothing. A daemon of another release is refused, in words that say what to update. The Flatpak and both Mac apps have folders and keys of their own and are devices of their own. This was settled by reading the code and hasn't been run. A sign-out that takes the computer out of its network (owner decision 1276; built, in no released app, 2026-12-26) ends the daemon in the app, and the next sign-in starts it again. A person's own `ur daemon` goes on.
- *What still needs an installed `ur`:* git and jj on this computer, Claude Code and Codex. The pages that offer them say so.
- *Who can change the app on Linux.* The window's program is always an AppImage in the person's own folder, or a Flatpak. The deb, rpm and Arch packages and the install archive bring the service and a launcher. So other programs of the same person can replace the AppImage, as they can read the app's files and draw over its window, which owner decisions 47 and 75 accept. An approval in the app therefore doesn't rest on who owns the program. It rests on the computer's password, asked for by `ur-unlock`, which is root's and shows the system's own prompt, or on a security key. An agent that the Bot runs has no shell on the computer and can't reach the program's file; an agent in the person's own terminal can.
- *The Flatpak's key* lies in a file that only the person can read, and it isn't encrypted. Sealing it with the desktop's secret portal was planned and is dropped, because the portal can ask for a password when the app starts (owner decision 1233). A Flatpak can't use a security key, which would need access to every device of the computer.
- *Quit asks nothing (owner decision 1260; not joined yet),* also while an agent works. Only the answer being written is lost, and at the next start the session says that it stopped when the app closed, with Go on. One exception: while a cloud enclave is being made, the desktop apps ask first, since it can't be finished afterwards and may go on costing money in the person's cloud account. The Mac asks only from the moment the enclave has proved itself until it is let in. At the next start an unfinished one is shown, with Delete, on phones too. In a desktop app that runs without a `ur` of its own, the question before Quit also names a mail that is still being sent. Closing the window doesn't quit (owner decision 1319; being built, 2026-12-25).
- *Programs that the daemon in the Linux app starts* leave outside the VPN and past its kill switch, as the app's own calls do, since the VPN's service knows the app by its cgroup and each such program is born there. So none of them may reach a network. The engine for local models refuses sockets itself. The computer's git, for the local tier (§11.11) and the Bot's restore points (§16.7), is held to repositories on this computer: what a partial clone left out isn't fetched from its remote there, and the command fails as it does without a network. On Windows the VPN knows the app by its program file, so a program that it starts goes through the VPN, and git there is unchanged, as in `ur`.
- *The engine for local models (owner decision 1251)* stays a small confined program of its own on Windows x64 and Linux alone (DESIGN-COMPUTE.md §6.5).
- *Open:* which of the two paragraphs below still hold then.

Until the apps have it, they do what the next two paragraphs say. Elsewhere, where this document says that a desktop app reaches its daemon in remote mode, it describes that form too.

**The desktop apps' daemon, as built (owner decisions 493, 1098; replaced by the above).** Each desktop package puts a `ur` of its own release where only the package changes it, `/usr/lib/urnetwork/ur` on Linux, beside `URnetwork.exe`, or in the Mac app's bundle, and the app attaches to nothing but a daemon of that release, the hello's rule (§5.8). `SidecarDaemon` in package sdk is the app's hold on it, which the app only draws. It names by id why no daemon is attached and the one thing that helps, starts one as the person where none answers, first their own installed unit and never a second daemon, takes the app's presence key, and keeps one `Sidecar` while the daemon restarts. For that a starting daemon answers only once each Sidecar has taken up its keychain, waiting at most 10 s: until then an enrolled one shows itself locked, then as a new device. A daemon that the app started ends once idle, as any `ur` started does (§5.8). An older `ur` never runs an instance that a newer one ran, except from the same path, which the person's own rollback uses. Where the newer one wrote its state in a format that the older cannot read, the older refuses there too, says which release to install again, and changes nothing.

"Keep running in the background", as built, in Settings and off at first, has that daemon start at the person's sign-in to the computer and stay (owner decision 1098):

- *What it writes.* What `ur install-daemon` writes, for the app's own `ur`: the systemd user unit, without linger, or the LaunchAgent. On Windows it is a Run value of the person's that starts `URnetwork.exe`, which starts `ur` and ends with no window. The daemon writes it, asked over the control socket (`daemon.background`, and `daemon.background.set`, a confirmed call), since the sandboxed Mac app may not.
- *Turning it on or off* neither starts nor ends a daemon, so no work is cut. Once on, the daemon that the app started hands over to the unit when it ends by itself. Once off, the unit's daemon ends when idle.
- *An update of the app* keeps it, and the daemon restarts on the new release at an idle minute, as any does. *When the app is removed* the entry goes with it: its daemon takes the entry away, a unit whose program is gone starts nothing, and Windows' uninstall deletes the value.
- *A unit of the person's own `ur`* is shown as such, and neither replaced nor removed. A computer that is an indexer keeps its entry until the designation is retired (§5.8).
- *Not offered* by the App Store's app, a Flatpak or an AppImage, which carry no `ur` that stays in place, nor on a Linux with no systemd of the person's.

**Search (R-SDK-13, R-SDK-14; D-SDK-21, D-SDK-25 to D-SDK-28).** §11.14's read path, and on app hosts its remote search, run on each host by this policy:

```text
modes       how all is kept: background | wifi_charging | on_demand | never; buckets are always synced with
            the repo on any host that searches it, phones' team directory aside (directory, below)
defaults    desktop ur daemon and indexers    background: all at each roll-up and rewrite (§11.14)
            ephemeral CLI hosts (CI, cloud)   on_demand: buckets at the first search, all only for scope all
                                              (owner decision 154's per-device override: an in-memory cache
                                              would re-download all at every start)
            iOS and Android apps              wifi_charging, plus on_demand at "search more" for repos no
                                              designated indexer answers (remote, below)
            ur.io page Worker                 wifi_charging while a tab is open (browsers, below), plus on_demand
                                              at "search more"
            quick burner                      buckets in memory, at its first search; never all
            extension Worker (Later)          on_demand
override    per device, for one repo or every repo: SetPolicy (18.5), the key origin's search policy request
            (18.8) or, on a daemon, §16.10's ur search sync --policy over its default Search.AllPolicy (§5.4);
            sealed in §5.9's non-derived search state, which cache eviction keeps, never in the config repo;
            app hosts and the page Worker's main set Search.AllPolicy and Search.MemoryByteCount over
            DefaultSidecarSettings() per host class, as sdk narrows connect's defaults for mobile
            (applyMobileLowMemoryClientSettings, sdk/mobile_memory_policy.go:332)
windows     wifi_charging syncs all only while the host is on an unmetered link and charging, in an OS-granted
            window (18.7) or with a foreground app or an open tab, and there runs the merges and roll-ups
            §11.14 assigns the device: a roll-up only while it holds all within its cap, stopping at a
            window's budget, else a capable writer runs it; Low Power Mode or power saving pauses it; a window
            on cellular or unplugged fetches no all, since an iOS BGProcessingTask can require power and a
            network but not Wi-Fi, and the core gates every window itself rather than relying on each host
            (owner decision 576); a sync round other than "search more"'s asks this rule again before each
            read of all, and once it no longer allows all (the link metered, the charger unplugged or Low Power
            Mode on) the round ends its fetch there, what landed staying staged for the next round the rule
            allows to resume, as at a window's budget (owner decision 583)
conditions  hosts report unmetered, charging and low power (18.7); a condition not yet reported, or one the
            browser hides, counts as metered and not charging; ur daemon hosts report none and count as
            unmetered; the Go core reads no platform API
browsers    the key-origin frame reports what its browser exposes: unmetered when navigator.connection.type is
            wifi or ethernet (Chromium on Android and ChromeOS), charging from getBattery() (Chromium); Safari
            and Firefox expose neither and desktop browsers no network type
            (https://github.com/mdn/browser-compat-data, 2026-11-05), so their tabs fetch all only at "search
            more" (owner decision 154's per-device override of its Wi-Fi-while-charging fetch, which these
            browsers give no signal to apply), or, once the person turns on "keep in this browser", whenever
            a ur.io tab is open
metered     a "search more" whose missing all exceeds 25 MiB on a metered link waits, reporting
            waiting=metered and the byte count, until the host repeats it with AllowMetered; under 25 MiB it
            proceeds
caps        phones keep all only below 256 MiB per network and 10% of free space, else on_demand, and evict
            all shards unused for 30 days, sdk's host reading free bytes by statfs on StateDir at start and
            before each RunBackgroundSync and passing min(256 MiB, free / 10) in settings, as the core reads
            no platform API, the bytes of all already kept counting as free and a read that fails leaving
            the cap as it was; the page Worker keeps 128 MiB per person of a network; a "search more" past a
            cap searches each all shard as it lands and keeps the youngest within the cap, and every
            "search more" also searches the shards already here that its snapshot leaves out; desktops and
            indexers keep §5.9's Search.CacheByteCount (4 GiB by default; 16 GiB on a daemon designated for
            search, which evicts no all of a repo it serves while under it)
holder      a device holding its Community store, its island or the network store as the store indexer,
            holds all in it: its searches read all there and download nothing, so metered, these caps and the
            30-day eviction bind only what a device fetches of a store held elsewhere: the hosted store, or a
            Community store from its holder over evs/store (owner decision 816)
remote      app hosts only (owner decisions 175, 177, 178): at "search more" a repo goes to an online designated
            search indexer that §11.14's eligibility lets answer it, this member's own first, the first two
            asked at once and the faster answering (owner decision 391), then one other member's device at a
            time; the core splits, fails over and merges by §11.14 and reports its states and "verified by"
            labels (18.5); a repo none answers, every repo while none is designated (the default) and every repo
            in off mode take the fallback: all by sync position, under metered and caps, with possible matches;
            keystrokes never leave the device; remote-mode Sidecars and browser Workers never ask; an app host
            sets Hello feature bit 1, in Hello and HelloResult, toward each search indexer its mode (on or own)
            lets it ask, and none in off mode, a bit that marks nothing (§6.11; owner decision 609)
  setting   per device and network: on (default), own (this member's indexers only), off (the fallback only);
            kept with the notice answers in §5.9's non-derived search state, never in the config repo, never
            set through MCP; "reset notices" clears the answers
  notice    before the first request to another member's device, the app names that member (a tagged
            device: its sponsor), the device and the repos: "Search more asks <device> (<member>) to search
            <repos> for you. That device sees the words you search for there, never your own mail or notes.
            [Search] [Only my devices]"; until it is answered those repos are searched on the phone; Search
            continues, so the mode stays on; Only my devices sets own; shown once per answering member, each
            new one asked anew; never for own indexers, so never in a personal network or one with none
            designated
directory   the team directory (§16.11; owner decisions 171, 177): phones fetch its current announcements
            (cards from its format 2, announce entries before) only while a List holds the view open (18.5),
            at most 8 MiB a metered session (§5.4's Directory settings), in an order no filter or query
            changes, and search them on the device; past the cap List reports partial coverage with
            waiting=metered and the bytes left, continuing on an unmetered link or when the host repeats it
            with AllowMetered; "search more" asks a designated indexer that reads it, fetching buckets and all
            only for the fallback (remote, above), so phones keep no directory buckets synced; a directory
            view scopes it to the directory alone by the repo id SidecarDirectory binds (18.5), through the
            one search entry point (D-SDK-22; owner decision 628); phones lease
            notices for their member's targets and each own pending request's notice path (18.7); ur daemon
            hosts sync cards every 15 min while serving a harness session in the network, at each view or
            search (coalesced to 30 s), else hourly, with the moved streams 64 to a read (§11.9), reproduce
            index heads from the cards they fetch (§11.14) and keep all by Search.AllPolicy
```

```text
targets     warm, from the cache: phone app: buckets p50 <= 50 ms and p95 <= 150 ms, a cached five-year all
            p50 <= 150 ms and p95 <= 500 ms, working set <= 4 MiB a search; desktop: <= 10 ms and <= 50 ms, a
            verified page of 50 <= 200 ms, a 64 MiB decoded-shard cache; page Worker: <= 100 ms (p95 300 ms)
            and <= 300 ms (p95 1 s), <= 8 MiB, yielding every 50 ms; each working set holds the search's
            frames, lists and pending candidates beside the process's 256 KiB of version-table pages (§5.9),
            whatever the buckets hold, and a host sets DaemonSearchCount so its searches fit
            Search.MemoryByteCount; cold, a "search more" downloading all keeps §16.10's cold contract, a
            shard's hits reaching the caller within 300 ms of its landing on phones and page Workers (owner
            decision 572); §22 measures them on surrogate phones (owner decision 100) and in Safari's wasm
            engine
remote      tap to the first remote page, pre-warmed, on an indexer's warm cache of five years of mail at 100
            a day: Wi-Fi p50 <= 300 ms and p95 <= 1 s, each later page <= 250 ms and <= 800 ms; LTE p50
            <= 500 ms and p95 <= 1.5 s, later pages <= 400 ms and <= 1.2 s; cold (no contract or Hello in
            10 min) adds <= 500 ms and <= 1.5 s, a failover Search.RemoteTimeout (3 s unmetered, 5 s
            metered), the first page the faster of the two own indexers asked at once (§11.14's order row;
            owner decision 391); §22.8's remote row measures them on T3 with real relays and netem, on
            surrogates from the later of M10's and M8's exits
```

### 18.5 `sdk/sidecar.go`

**Mail status (QD-1749, QD-1750).** Below search in B1 show Outbox only while something needs attention or is on its way. A tap opens a draft, an approval in progress, a failed send or delivery in progress. Offer continued editing, a retry or the available outcomes by domain as appropriate. Say when a draft lives in memory alone. A device with sealed state keeps drafts itself (AN-74, `mail_draft.go`): one file each under the mail component’s `drafts/`, this device’s and this member’s alone, never in a repo, never an agent’s, and never sent but by the person’s next press of Send. The app has a message kept a second after the typing rests and before each send, so one that was being sent as the app closed opens as one that may have gone. A draft that answers an erased message goes with it, and only an ERASE takes it, not a message that this device cannot find. A file the person attaches is copied beside its draft at once (`mail_draft_file.go`, `draft-files/`), sealed, and goes with it: at most 50 files of 35 MB together. The message is then multipart/mixed, the approval’s digest covers each file’s name, type, size and SHA-256, and the preview names the files before the text. No harness and no paired device sends files, and ur daemon takes them in parts from the person’s own app alone. **Search (B5, Q-UI-82).** `MailClient.Find` answers one search’s best 200 messages in one reply. On a device paired with the mail receiver it is the remote call `find`: the receiver runs it on its own engine, over its member’s repos alone whatever the call names, and asks no other device. While the receiver is away it looks through what the paired device kept of its lists and messages, without spam and trash, and says so. Neither end keeps or logs what was typed, and ur daemon serves it (`mail.find`) to the person’s own app alone. Once AN-73 too supplies its capability, show Drafts in the inbox and outcomes on the copy in Sent. Outbox then keeps only work still on its way. Keep B1’s offline and B14’s current-address rules. Use the §15.10 send rule and existing `mail_send` outcome. The screen introduces no event or new storage contract.

**The list of sends (AN-73, NOTICE-12).** `SidecarMail.Inbox().Sends` gives both views of it from what the mailbox already keeps, over `MailClient.ListSends` or `ur daemon`'s `mail.sends`. A page is the Sent folder's copies, newest first, each with its outcome at every recipient domain as `or/` holds it now. A copy names its send by its own Message-ID, so nothing new is stored. With `open` it answers only the sends on their way or needing the person, for B1's row and Outbox, a send with no copy among them. Each send's state is the worst of its domains': `needs_attention` for too_large, refused, tls_refused or failed, then `on_its_way` for queued or deferred, then `sent`. A send whose record can't be read now is `unread`, and the answer says that something is untold; neither claims delivery or failure. Mail inside the network and a send past `or/`'s 30 days have no state. What a mail app wrote is listed as a draft is, since it leaves under its send's Message-ID (§15.10's step 4). While the mailbox's holder is away a page is withheld where the Sent folder is; where the cache answers that folder, a page that lacks a send whose copy still waits on this device says something is untold, and `open` tells of it. Moving a failed send's copy to Trash takes it out of the open list, since the person has seen to it; a send on its way stays, because moving a copy stops nothing. A paired device asks the receiver each time and caches no answer. Drafts (AN-74) are still kept by no device, so until they are, Outbox shows its drafts from the app's memory and says so.

**Saving an attachment (B12).** `Read` lists a message's attachments, each with its name, type, size and place, and never its bytes. `SidecarMail.Inbox().SaveAttachment(id, index, directory)` writes one of them to a new file in a folder the app or the person names, over `MailClient.SaveAttachment` or `ur daemon`'s `mail.attachment`, a Confirm method for a person outside the Harness's runs. It streams from the message's Blob to the file, so a phone never holds a large one in memory, and on a device paired with the mail receiver the receiver decodes it and streams it in the reply of `POST /mail/v1/remote/attachment`, which is never cached. A large attachment over a slow line takes minutes: the call's 30 s bound the wait for the receiver's answer and then for each further part of it, `mail.attachment` is a Long method, and a remote-mode app calls it on a session of its own, so the app's other calls go on. The sender's name is made a plain file name, "report (2).pdf" where the folder holds "report.pdf", and no file is written over. A save that fails leaves nothing behind, and a file whose encoding was broken is kept as far as it goes and answered `damaged`. On macOS and Windows the file is marked as one from outside, as a browser's download is, so the system asks before a program in it runs. An agent's tools list attachments and open none (DESIGN-COMPUTE.md §23.4).

When the corresponding screens are ready, `HarnessRuns()` supplies offers, start, list, steer, stop, answer and a listener for T4 and T19–T22. Multiple matches require a choice. Show where a prompt waits and preserve the full harness disclosure. A planned screen or controller cannot qualify an adapter.

**Planned program controller (CA-120).** For DESIGN-UI T13–T18 the SDK’s `Programs()` controller is to provide `List`, `Show`, `Run`, `Stop`, `Favorite`, `AddListener` and review and confirmation pairs for export, import, trust, share and schedule. This is a planned surface. Keep it out of the implemented API inventory until the SDK declares it.

**A device and a sidecar for each run of a Go app (DESIGN-COMPUTE.md §58.5; being built, 2026-12-25).** Beside the app's own sidecar, the sdk makes a device and a sidecar in memory for each run, and closes both when it ends. The messages of the device's and the sidecar's remotes move to a package that links no engine, since a Go app carries small remotes made from them.

**Device list (QD-1767).** Account sign-out closes Sidecar and keeps the admission. Only this device’s confirmed Sign out uses `Logout`, after the warning and offer to move the last copy in §5.6.

```go
// sdk/sidecar*.go: bound types only; no sidecar-package value crosses.
type SidecarKeyStore interface { // app-implemented, gobind-safe: a host never throws across it (D-SDK-15)
	PutSecret(name string, valueBase64 string) int32 // SidecarKeyStoreOk | SidecarKeyStoreLocked | SidecarKeyStoreFailed
	GetSecret(name string) *SidecarSecret            // never nil
	DeleteSecret(name string) int32                  // Ok (deleted or absent) | Locked | Failed
}
type SidecarSecret struct { // json in the C ABI and js
	Status      int32  // SidecarSecretPresent | SidecarSecretAbsent | SidecarSecretLocked | SidecarSecretFailed
	ValueBase64 string // set only when Present
}
type SidecarPresenceSigner interface { // app-implemented: a Secure Enclave or platform FIDO key, per §16.6's profiles; nil: another device approves
	GetAttestation() string                       // the public key, registered per §16.6, its attestation none
	SignWithPresence(messageBase64 string) string // after a presence check with UV over the message (webauthn-es256: its
	                                              // SHA-256 as the challenge), base64 of §6.9's WebAuthnEvidence: key_id
	                                              // and DER signature, with authenticator_data and client_data_json for
	                                              // webauthn-es256; "" if refused
}
type SidecarSettings struct { // json in the C ABI and js
	Instance, StateDir    string      // StateDir "" on js: IndexedDB
	Components            *StringList // "evs", "mail", "sockets", "bridge", "tls" (§5.4); an app lists no "bridge",
	                                  // since forwarding is its VPN component's, always on (18.4)
	MemoryBudgetByteCount int64
}
type Sidecar struct{ /* stateLock; local *sidecar.Sidecar or remote §5.8 client; the extension's Worker and native host serve it too */ }
func NewSidecarLocal(networkSpace *NetworkSpace, keyStore SidecarKeyStore, presenceSigner SidecarPresenceSigner, settings *SidecarSettings) (*Sidecar, error)
func NewSidecarRemote(presenceSigner SidecarPresenceSigner, settings *SidecarSettings) (*Sidecar, error) // `ur daemon` control mode (§5.8);
                                                                                                        // the macOS app's slices too (18.10's tags;
                                                                                                        // owner decision 493)
func (self *Sidecar) EnrollWithDevice(device Device, callback SidecarResultCallback) // child, admin_refused and strict_exp (§7.4);
                                                                                  // remote: §5.8's pairing; then runs forwarding's setup for its VPN component (18.6)
func (self *Sidecar) SetForwardingDevice(device Device) // at each start, once the app has its Device (a DeviceLocal in process on Android, a
	// DeviceRemote over the device RPC to the Apple extensions): hands the sidecar role its VPN component's Device with no
	// re-pairing, and the role runs forwarding's setup when it is due, then and at each interval after (18.6; owner decision 490);
	// nil: the Sidecar lets go of the component
func (self *Sidecar) Unlock(passphrase string, callback SidecarResultCallback)       // local only; "": key-store wrap, called once the store unlocks;
                                                                                  // remote: refused, the daemon unlocks (§5.9)
func (self *Sidecar) GetState() string       // locked|unenrolled|offline|online|revoked (State, below)
func (self *Sidecar) GetStateReason() string // unenrolled: expired|refused|parent_lost|session_ended|network_deleted|keystore_lost; revoked: signed;
	// offline: subprotocol_store_failed, valid on offline alone: a generation whose start failed on a damaged sealed
	// file in the network's subprotocol store, which raises one refused event as it enters that state (§5.9's Failed;
	// owner decision 616)
func (self *Sidecar) AddEventListener(listener SidecarEventListener) Sub // §5.4's SidecarEvent kinds: state,
	// approval_pending, member_added, member_removed, key_changed, refused, admission_alarm, recovery_rebind,
	// recovery_window, recovery_unseen, head_alarm (§6.4: fork, withheld, unverified or unwitnessed, with both
	// pins; rollback, with the held and offered TopicVersions, owner decision 300), access_request, access_decided {request_id, outcome} and directory_erasure {repo_id, outcome} (§16.11),
	// history_drop {repo_id, drop_id, state, not_before_ms}, admissions_near_cap (admin devices, §7.10's cleanup
	// list), mail_send {send_id} (§14.5),
	// search_alarm {mismatch or omission, indexer, repo}, index_mismatch and index_malformed (§11.14), erasure
	// {repo_id, SidecarErasure: fenced|rewriting|waiting|done|stalled, objects and bytes left, unreached_ms, next
	// try, finish}
	// (§5.4, §11.12, §11.13's wait), evs_conflict {repo_id, ref_id, path, request_id: the kept
	// change, outcome: why it wasn't saved}, evs_alarm {repo_id, ref_id, path,
	// signer, reason}, evs_gap {repo_id, ref_id, verified_since_ms}, record_alarm {repo_id, sidecar_id, reason},
	// credential_store (no path or value), ct_alarm, mail_receiver_alarm {sidecar_id, repo_id}, bridge_alarm
	// {reason} and storage {§5.4's SidecarStorageState as it now stands, raised at each change: the bar coming or
	// going, a migration's state or progress, a cap reached or cleared, the holder unreachable or back, the queue's
	// count at most once a second, an export's progress, a pairing's offer or state, a downgrade's or a lapse's
	// warning} (owner decision 816),
	// each as §5.4 lists it; each carries the repo, ref and path its kind names. A remote-mode Sidecar
	// feeds this listener from one long-poll of §5.8's events method on a second control session, so every kind
	// reaches a remote-mode app, and a gap answer sends it to GetState (owner decision 287)
func (self *Sidecar) SetPushToken(platform string, token string, callback SidecarResultCallback) // "apns"|"fcm"; "" deletes
func (self *Sidecar) SignEdgeLogin(origin string, nonceBase64 string, callback SidecarResultCallback) // §13.7 members-device; v1 (M6)
	// remote: §5.8's Confirm method tls.edge_login.sign, sent with confirmed set, the bound call being the person's act in
	// the app's UI; an unconfirmed call signs nothing (owner decision 489)
func (self *Sidecar) CheckClock() // never blocks; at the app's foreground and at a clock change, the core's check
	// ends the role's streams whose grants lapsed while the device slept (§13.17, §17.8; owner decision 803)
func (self *Sidecar) DeviceClock() (string, error) // whether this device's clock is wrong, by how much, and the text
	// (urnetwork/localizations' key) to show in place of "can't reach" or of a write that waits (DESIGN-MCP.md 51.27)
func (self *Sidecar) GetSidecarId() *Id
func (self *Sidecar) GetEvs() *SidecarEvs   // nil unless registered
func (self *Sidecar) Storage() *SidecarStorage // nil unless evs is registered: where this network's store lives, its
	// caps, its export and the migrations that move it (owner decision 816; below)
func (self *Sidecar) CloudSetup() *SidecarCloudSetup // the cloud setup wizard's (owner decision 817; below); nil on js but in ur.io's page Worker (18.10)
	// legs, the extension's and ur.io's page Worker's, as the wizard is the apps'
func (self *Sidecar) GetMail() *SidecarMail // plus §15.9's burner, vault and one-time-code methods
func (self *Sidecar) GetSockets() *SidecarSockets
func (self *Sidecar) GetApprovals() *SidecarApprovals
func (self *Sidecar) GetSearch() *SidecarSearch // nil unless evs is registered; 18.4's search policy
func (self *Sidecar) GetDirectory() *SidecarDirectory // nil outside a team network (§16.11)
func (self *Sidecar) GetDiscovery() *SidecarDiscovery // a desktop app's, through ur daemon; nil elsewhere (§17.7.1; v1, M6)
	// the DNS-SD view, beside Listeners(), the listeners list (§17.7.1's Listeners and discovery)
func (self *SidecarDiscovery) List(callback SidecarBytesCallback) // as ur bridge devices --json: this host's LAN devices,
	// shared or not, and the instances this device sees, by host, each with its address and why any is withheld
func (self *SidecarDiscovery) Share(device string, share bool, callback SidecarResultCallback) // §5.8's Confirm method
	// bridge.share, sent with confirmed set, the bound call being the person's act in the app's UI after the disclosure;
	// a share's /32 route may then wait for §16.6's approval
func (self *SidecarDiscovery) Set(setting string, value string, callback SidecarResultCallback) // ur bridge discovery's
	// switches: "own" on|off, "hide" or "unhide" an instance in the hide set Listeners() shares, an unhide going
	// as a §5.8 Confirm method sent with confirmed set, "proxy" on|off
func (self *Sidecar) Close()
func (self *SidecarEvs) CreateRepo(kind string, displayName string, private bool, callback SidecarResultCallback) // §11.12;
	// the result names its repo_id; in a team network a general or record repo is announced at creation unless
	// private, which writes the private marker instead (owner decision 181); a log statement, so on Community it
	// needs its store's holder, the log's sequencer, answering EVS_HOLDER_OFFLINE while that is unreachable
func (self *SidecarEvs) RepoName(repoId *Id) string // §11.12's display name, from the network's encrypted config;
	// empty where it gives none, and before this device has read the config
func (self *SidecarEvs) SetRepoName(repoId *Id, name string, callback SidecarResultCallback) // names the repo in the
	// config, or takes its name back with an empty one: an Owner's or Admin's device, the person's confirmed act
func (self *SidecarEvs) ReadHead(repoId *Id, path string, callback SidecarBytesCallback) // §11; tokens derived and decrypted here;
	// a versionless file replaced mid-read is read again from the new head (§11.7)
func (self *SidecarEvs) ReadVersion(repoId *Id, path string, version int64, callback SidecarBytesCallback) // an older
	// version: EVS_DROPPED from its drop's not_before unless the drop is cancelled or refused, readable with that
	// time while drop_pending (§11.9); a drop never takes the head
func (self *SidecarEvs) History(repoId *Id, path string, callback SidecarHistoryCallback) // each version's time, signer,
	// versioning and state: kept | collected | drop_pending | dropped (§11.7, §11.9)
func (self *SidecarEvs) Write(repoId *Id, path string, data []byte, versioning string, callback SidecarResultCallback) // ≤1 MiB;
	// file-mode refs only; versioning "", "on" or "off" ("" keeps the path's, a new path's from its rules: §11.7;
	// owner decision 167); a versionless path's 409 is surfaced, never retried by rebasing (§11.7);
	// EVS_GIT_REF on a git-mode ref (§11.7)
// Away from the holder (owner decision 816; D-SDK-37): on Community, while the holder of a store this device does
// not hold is unreachable, ReadHead, ReadVersion and History answer from the cache, ReadHead with this device's own
// waiting change of the path where it has one, marked queued, content the cache lacks
// answering EVS_HOLDER_OFFLINE with the holder's name, which the app shows as on <holder>, offline, reading again
// once a storage event says the holder is back; Write's push waits in the write queue (§11.11's journal), its
// result's Value queued, and lands once the holder is back, a newer version there answering PATH_CONFLICT at
// delivery, raised as evs_conflict, which the app resolves as it does a 409 online (§11.11's kept row), never
// rebased unseen; what a person wrote and the holder refuses for good is listed beside the conflicts with why, to save,
// send again or delete (owner decisions 1458 and 1466); on a holder, and on a hosted store, these calls run as above
func (self *SidecarEvs) AddRepoChangeListener(repoId *Id, listener SidecarRepoChangeListener) Sub
func (self *SidecarEvs) VerifiedSince(repoId *Id, refId *Id) int64 // ms: §5.4's evs_gap time for the ref, the newest
	// re-pin past §11.9's budget; 0 when nothing was skipped; a seam for a later view, no UI (owner rule 6)
// Drop history (§11.7, §11.13; owner decisions 173, 183): a preview, drop or cancel only by a repo admin, in an
// owner-bound repo only its owner's consented devices that are not read_only (owner decision 126), each a person's
// act in the app's UI; the Drops listing by any reader (§11.20)
func (self *SidecarEvs) DropHistoryPreview(repoId *Id, path string, follow bool, callback SidecarDropPreviewCallback)
	// the server's mandatory dry run: versions, bytes freed, shared and kept inline, dates, list_match, preview_id;
	// a head-mode device walks the path's versions itself, within 4 MiB of statements, and a longer history
	// answers EVS_DROP_TOO_LARGE, for a device that mirrors the repo (§11.7's cli row; owner decision 396)
func (self *SidecarEvs) DropHistory(repoId *Id, previewId *Id, confirmPath string, now bool, callback SidecarResultCallback)
	// confirmPath: the name the person typed, refused unless it is the previewed path; now skips the 7-day window
	// behind a second confirmation; repo admins' devices then raise history_drop with its cancel
func (self *SidecarEvs) CancelDrop(repoId *Id, dropId *Id, callback SidecarResultCallback) // any repo admin (owner-bound:
	// the owner's consented device) until 60 s before not_before
func (self *SidecarEvs) Drops(repoId *Id, callback SidecarDropsCallback) // each drop's state, not_before and listed
	// paths, up to 1,024 lineages, named as this device names them (I-13); a drop a hold defers reads done, as
	// everywhere (owner decision 184)
func (self *SidecarEvs) Erasures(repoId *Id, callback SidecarErasuresCallback) // each erasure the repo's erasure
	// sets list or this device runs, as a SidecarErasure (§5.4): any reader sees fenced, done or stalled, and the
	// eraser's device, or one that may finish it (§11.12's reconcile row), also its rekey objects and bytes left,
	// its next try and its finish by §11.13's wait row, so an app shows one message's erasure across a UTC day
	// and a restart; each with when and by which device, a file's with its path, the devices that may still hold a
	// copy and, beside every such list, the words that a copy made outside UR cannot be known (§11.12's holders row)
// Erase one file (§11.12's file row): a repo admin's act in the app's UI, by D-SDK-29's check while no lock stands
func (self *SidecarEvs) FileErasePreview(repoId *Id, path string, callback SidecarFileErasePreviewCallback)
	// changes nothing: the versions it destroys, the bytes the store deletes a day later or keeps sealed, the
	// devices that keep a copy until they sync, the path and word the person types, preview_id
func (self *SidecarEvs) EraseFile(repoId *Id, previewId *Id, confirmPath string, confirmWord string,
	callback SidecarFileErasedCallback)
	// what the person typed, as typed: refused EVS_ERASE_CONFIRM unless both are the preview's, and EVS_ERASE_STALE
	// where the file changed since, nothing erased; answers the erasure's SidecarErasure; EVS_ERASE_UNFINISHED: the
	// file is removed and its versions stand, this device going on by itself while the app runs its Sidecar, and
	// erasing the path again at once
// Storage (owner decision 816; D-SDK-33, D-SDK-34): Community's store, and Pro's without a compute plan, is
// local, held by this device (its island) or by the store indexer (the network store, §11.13.1);
// a compute plan's or Team's is hosted. A remote-mode Sidecar calls §5.8's storage method for each call below, so a desktop app shows and drives its daemon's, the
// methods that act sent with confirmed set, the bound call being the person's act in the app's UI
func (self *SidecarStorage) Status(callback SidecarStorageStatusCallback) // the storage screen's, the bar's and the
	// quiet sync status's state; the storage event announces each change; remote: storage.status
func (self *SidecarStorage) SetCap(byteCount int64, callback SidecarResultCallback) // this device's cap on any store
	// it holds, now or later: 0 none, the default; past it the holder refuses pushes that add payload as §20.7's
	// over-limit list does, maintenance, erasure, closure and config pushes passing, and deletes nothing; the
	// person's act; remote: storage.cap, confirmed
func (self *SidecarStorage) SetCacheCap(byteCount int64, callback SidecarResultCallback) // this device's cache of a
	// store another device holds, Community's alone (§11.11): 0 none, -1 the host class's default (18.4); a lower cap
	// evicts clean, unpinned content
	// at once, least recently used first, never a queued write; remote: storage.cache
// B8 opens the authenticated app separately from a foreground fill. Pair and CL1 remain separate actions.
func (self *SidecarStorage) CanSetUpMailStore(callback SidecarResultCallback) // local eligibility only
func (self *SidecarStorage) GetMailStoreReceiver(callback SidecarResultCallback)
	// Challenge the listed receiver (§15.4). Return sidecar_id, optional display name and free_bytes.
func (self *SidecarStorage) SetMailStoreReceiver(expected *Id, callback SidecarResultCallback)
	// At the person's explicit confirmation recheck sign-in, Owner role, tier, island, service, receiver,
	// pair, admission and a new challenge. Require CheckStoreDesignation before DesignateStoreHolder.
	// Preserve presence, quorum and signer checks. Approvals and migrations require their own confirmations.
	// A desktop app's daemon makes these checks for it through §15.4's mail.store.* (owner decision 1101). One older
	// than that answers unsupported.
func (self *SidecarStorage) SetStoreIndexer(sidecarId *Id, enclaveId *Id, callback SidecarResultCallback) // an
	// Owner's act in the app's UI, as ur indexer add --store is at a terminal (§7.9's store indexer), by §5.8's
	// confirmed path in remote mode; at most one set: sidecarId a ur daemon this device's store admits, a remote-mode
	// app's own included, or enclaveId the network's indexer enclave (DESIGN-COMPUTE.md §11.10), only on a provider
	// that reattaches a persistent volume to each incarnation; with no store indexer yet it files the IndexerSet with
	// store, this device's island seeding the network store as its first migration; with one, it lists the store's
	// move to that subject, and with neither set the store indexer's removal, which this device, a ur daemon, keeps
	// the store of; migrations whose Start signs the designations (§11.13.1), a removal's Notice saying what each
	// device keeps and loses; STORAGE_REFUSED for any other subject, as no app, browser,
	// ephemeral or read_only sidecar holds the network store
func (self *SidecarStorage) Export(dir string, callback SidecarResultCallback) // the store this device holds, sealed,
	// with its manifest (§11.13.1's export), into dir: a path the core opens (a daemon's host), else a folder the
	// host's SidecarStorageFolders opens; resumable, a second Export into the same folder writing only what it lacks;
	// progress as storage events, the result's Value the bytes written; remote: storage.export
func (self *SidecarStorage) GiveUpImport(callback SidecarResultCallback) // deletes the store that an earlier import
	// brought back beside this device's own, until it came into use; the person's act; remote: storage.import with
	// give_up, confirmed. No method here takes an export into use: the restore page and “Bring files back” do
func (self *SidecarStorage) ExportLeft(dir string, callback SidecarResultCallback) // writes what stays on this device
	// for a store that left it (§11.13.1's left row) into a new folder under dir, Value that folder, "" with nothing to
	// write, Message how many items could not be read and so are not there; the person's act; remote:
	// storage.left.export, confirmed
func (self *SidecarStorage) GetStoreJoin(refresh bool, callback SidecarResultCallback) // this device's join of the
	// store the network uses (§7.9's D-TEAM-37; DESIGN-UI ST7's first step), Value its JSON: the stage, each store found
	// with its holder and the safety number to compare, the network's hosted storage marked, and whose store was joined;
	// refresh looks again now; no digest and no key; remote: storage.join_status
func (self *SidecarStorage) ConfirmStoreJoin(holderId *Id, safetyNumber string, callback SidecarResultCallback) // the
	// person's yes in the app's UI, with the number they compared: the store is taken once it admits this device, and
	// another number than the one shown declines it, STORAGE_REFUSED; remote: storage.join, confirmed
func (self *SidecarStorage) DeclineStoreJoin(holderId *Id, callback SidecarResultCallback) // the person's no: nothing of
	// that store is joined while the app runs; remote: storage.join with decline, confirmed
func (self *SidecarStorage) SetFolders(folders SidecarStorageFolders) // app hosts, at each start (18.7's storage hosts)
func (self *SidecarStorage) SetBackupHost(host SidecarStorageBackupHost) // phones, at each start: SetBackup's switch
	// applied to the island's directory at once and at each change (18.7's storage hosts; QD-1563)
func (self *SidecarStorage) SetBackup(enabled bool, callback SidecarResultCallback) // a phone's switch for its island
	// in its iCloud or Google backup, sealed objects only, on by default; the person's act in the app's UI, kept in
	// §5.9's storage.state, which the app applies to its store directory at each start and change through
	// SetBackupHost's seam (18.7's storage hosts; QD-1563); answers STORAGE_REFUSED on any other host (owner
	// decision 816)
func (self *SidecarStorage) Migrations() *SidecarMigrations
func (self *SidecarMigrations) List(callback SidecarMigrationListCallback) // the bar's and the wizard's: each
	// migration whose source this device holds or whose holder it drives, pending, waiting on a clash, running or
	// paused, or failed until it is resumed, and each done in the last 7 days; remote: storage.migrations
func (self *SidecarMigrations) Start(migrationId *Id, destinationId *Id, callback SidecarResultCallback) // the
	// wizard's Move, once every clash is answered, else STORAGE_CLASH_OPEN; destinationId one of the migration's
	// Choices where it lists them (a downgrade with no store indexer, a store indexer's removal), else nil; a device
	// whose store is held elsewhere drives its holder's daemon, which moves it (§11.13.1); remote: storage.migrate,
	// confirmed
func (self *SidecarMigrations) Resolve(clashId *Id, choice string, callback SidecarResultCallback) // keep-both | merge
	// | skip, one of the clash's Choices; while the inventory's review waits, a repo's id with skip leaves it out of the
	// move and with retry takes it in again; remote: storage.migrate's resolve for the clash's migration, confirmed
func (self *SidecarMigrations) ApproveSettings(clashId *Id, itemIds *StringList, callback SidecarResultCallback)
	// the review's answer where the clash says Review: the ReviewItems to sign, an empty list for none; remote:
	// storage.migrate's approve, confirmed
func (self *SidecarMigrations) Pause(migrationId *Id, callback SidecarResultCallback)  // remote: storage.pause, confirmed
func (self *SidecarMigrations) Resume(migrationId *Id, callback SidecarResultCallback) // where it stopped, by a
	// pause, a kill or an error (failed); remote: storage.resume, confirmed
func (self *SidecarStorage) Pairings() *SidecarPairings // a Community island's pairings with other islands of its
	// network (owner decision 816's answer 19; D-SDK-40): each island admits the other device in its own config for
	// reach alone, its services, bridge entries and Harness under its own policy, never its storage, once the person
	// compares one pairing number on both devices; on a hosted or a network store each call answers STORAGE_REFUSED
	// and List none, a store indexer's designation retiring every pairing as each island moves in (§11.13.1)
func (self *SidecarPairings) Candidates(callback SidecarDeviceListCallback) // the network's other devices holding
	// islands that sockets' list shows online now (§9), which Start may name; remote: storage.pairings' candidates
func (self *SidecarPairings) List(callback SidecarPairingListCallback) // this island's pairings, whichever side
	// offered them, and those ended or retired in the last 7 days; remote: storage.pairings
func (self *SidecarPairings) Start(peerId *Id, callback SidecarPairingCallback) // offers a pairing to a candidate, or
	// accepts the one it offered, which List shows as incoming; both devices then show one pairing number made from
	// the two identity keys (§5.6's pairing row); STORAGE_PAIR_OFFLINE while the peer is not listed; remote:
	// storage.pair
func (self *SidecarPairings) Confirm(pairingId *Id, matches bool, callback SidecarResultCallback) // the person's
	// comparison on this device: matches signs this island's admission of the peer for reach alone (§7.9's pairing),
	// the pairing paired once both islands have; false cancels it on both, as STORAGE_PAIR_MISMATCH; the person's
	// act, never MCP; remote: storage.pair with confirm, confirmed
func (self *SidecarPairings) Unpair(peerId *Id, callback SidecarResultCallback) // a revocation of the peer's pairing
	// in this island's config, its SidecarRevoke{reason: unpaired}, which the pairing route hands the peer so its
	// island revokes this device in turn, ending its reach, and a receiver's remote mail to it, at once; the
	// person's act; remote: storage.unpair, confirmed
type SidecarStorageStatus struct { // json in the C ABI and js; §5.4's SidecarStorageState, in the sdk's names
	Mode               string // hosted (compute plans, Team) | network (the store indexer's) | island (this device's own)
	HolderId           *Id    // nil when hosted
	Holder             string // the holder's config device name; "" when hosted
	HolderThis         bool   // this device holds the store
	HolderReachable    bool   // the holder answers now; hosted: evs does
	HolderUnasked      bool   // nobody asked the holder since the app started: not shown as offline yet
	HolderEnclave      bool   // the network's indexer enclave holds it, on its provider's persistent volume
	                          // (DESIGN-COMPUTE.md §11.10)
	HolderProvider     string // that enclave's provider, by its catalog label; "" otherwise
	HolderEndMillis    int64  // a provider store enclave stopped for want of balance: when its grace ends, at which
	                          // the adapter deletes its volume (DESIGN-COMPUTE.md §9, §11.10); 0 none, always for a
	                          // cloud enclave
	HolderCloud        string // gcp | aws: the holder is a VM in the person's own cloud account, which the person
	                          // set up with CloudSetup (owner decision 817); "" otherwise
	HolderAccount      string // that Google Cloud project or AWS account, which the storage screen names
	Clearable          bool   // a browser holds it, which its browser may clear (18.8)
	Backup             bool   // a phone holds it and it goes into the phone's iCloud or Google backup, sealed objects
	                          // only: the person's switch, on by default (SetBackup)
	BackupRecovery     bool   // the member's recovery binding and its wraps stand, so a restored island opens with the
	                          // recovery code (§10.5's RecoveryWraps travel in it); with neither it nor a platform keychain
	                          // backup carrying the keys, a restored island is unreadable, as the storage screen says
	StoreByteCount     int64  // the store on its holder; hosted: the network's storage (§20.7)
	CapByteCount       int64  // the holder's cap, 0 none; hosted: the plan's (§20.4)
	DiskByteCount      int64  // the size of the disk holding the store: a daemon's filesystem, an enclave's
	                          // volume, a browser's quota; 0 when hosted
	DiskFreeByteCount  int64  // its free space; the holder reports both to every device of its store (§11.13.1),
	                          // and history's caps on an unbounded store read them (DESIGN-COMPUTE.md §24.10)
	Full               bool   // at the cap or the disk's reserve, refusing pushes that add payload
	CacheByteCount     int64  // this device's cache of a store it does not hold
	CacheCapByteCount  int64  // 0 none
	QueuedCount        int32  // the write queue: pushes waiting for the holder
	QueuedByteCount    int64
	LeftCount          int32  // changes made for a store that left this device, which the storage it uses now
	                          // does not hold; ExportLeft writes them out
	RefusedCount       int32  // §5.4's Refused: queued files and messages that ended refused in the last 7 days with
	                          // nobody waiting for the answer; the newest's repo, path ("": a message) and code follow
	RefusedRepo        string
	RefusedPath        string
	RefusedCode        string
	MigrationPending   bool   // the bar: local content outside the network's current store that this device holds,
	                          // or whose holder it drives
	MigrationCount     int32
	MigrationByteCount int64  // what waits to move
	PairedCount        int32  // islands paired with this one, for reach alone (§7.9's pairing); 0 on a hosted and a
	                          // network store
	PairingPending     bool   // a pairing waits for the person to compare its safety number on both devices
	Restored             string // the store an export brought back, as §5.4's Restored: "" | unfinished | words | window
	RestoredExportMillis int64  // when that export was taken
	GraceKind          string // "" | chosen (a chosen downgrade: 30 days) | lapse (a payment lapsed: 90 days),
	                          // the hosted store read-only meanwhile (§20.7); paying or upgrading at any point restores everything:
	                          // the hosted store current, read-only lifted and the deletion cancelled, GraceKind ""
	GraceEndMillis     int64  // when the hosted copies are deleted; 0 none
	GraceWarningMillis int64  // the next warning: 7 and 1 days before a chosen downgrade's end, 30, 7 and 1 days before a
	                          // lapse's; 0 when none is left
}
type SidecarStorageStatusCallback connect.ApiCallback[*SidecarStorageStatus]
type SidecarMigration struct { // json in the C ABI and js; §11.13.1's migration engine
	MigrationId     *Id
	Reason          string // designated | upgrade | downgrade | lapse | store_moved | store_removed | holder_stopped
	                       // (a store enclave's, offered before its grace ends) | holder_lost (§11.13.1) | import
	Source          string // island | network | hosted | export
	SourceName      string // its holder's config device name; the export's folder; "" when hosted
	Destination     string // hosted | network | island
	DestinationId   *Id    // the holder it moves to; nil when hosted or while Choices stand open
	DestinationName string
	Choices         *SidecarDeviceList // the indexers and devices Start may name; empty where none is asked
	State           string // pending | clash (an answer awaited) | running | paused | done | failed, as §5.4's
	Driver          bool   // this device may answer its clashes and Start it (§11.13.1's driver row)
	Repos           *SidecarMigrationRepoList
	Clashes         *SidecarMigrationClashList
	ByteCount, MovedByteCount int64
	EstimateMillis  int64  // the time left: the inventory's estimate, then the measured rate's
	Readmit         *SidecarDeviceList // sidecars admitted only in the source, to admit again under the
	                                   // destination's config
	GraceEndMillis  int64  // a downgrade's or a lapse's, as Status gives it
	Code            string // failed: a STORAGE_ or EVS_ code
	Notice          string // store_removed: what moves, what each device keeps and loses and what stays readable, a
	                       // line each, in the words ur storage migrate prints
}
type SidecarMigrationRepo struct { // json in the C ABI and js: the wizard's inventory row
	RepoId    *Id
	Name      string // display name
	Kind      string // §11.12's kind
	ByteCount int64
	ClashId   *Id    // nil: no clash
}
type SidecarMigrationClash struct { // json in the C ABI and js: a source repo that meets the destination's
	ClashId      *Id
	RepoId       *Id    // the source's
	WithRepoId   *Id    // the destination's
	Name, Kind   string
	Choices      *StringList // keep-both, merge, skip; a singleton (config, mailcfg, listeners, the mail repos):
	                         // merge, skip
	KeepBothName string // keep-both's display name, the source device's in parentheses: "notes (Pixel)"
	Choice       string // "" until answered
	Review       bool   // config's merge: waiting for a config writer to review the source's device names, tags
	                    // and rules before they are signed into the destination's config
	ReviewItems  *SidecarMigrationReviewItemList // what that review offers, each {ItemId, Kind name | tag | rule, Label}
}
type SidecarMigrationListCallback connect.ApiCallback[*SidecarMigrationList]
type SidecarPairing struct { // json in the C ABI and js; §5.8's storage.pairings row
	PairingId    *Id
	PeerId       *Id
	Peer         string // the peer's device name, as its client names it
	State        string // offered (by this device) | incoming (by the peer) | confirming | paired | ended (unpaired,
	                    // cancelled or refused by either side) | retired (by a store indexer's designation)
	Number       string // confirming: the pairing number, 60 digits in 12 groups of 5, as both devices show it
	                    // (§5.6's pairing row); "" otherwise
	Confirmed    bool   // this island has signed its admission of the peer
	FilingPending bool  // confirming: both persons confirmed, and that admission has not landed in this island's log,
	                    // so the devices are not paired yet
	NotFiled     bool   // ended: that admission was refused or lapsed before it landed, so they never paired here
	NotFiledByPeer bool // with NotFiled: the peer's island never recorded it, and this one refuses the peer meanwhile
	Receiver     bool   // the peer is the network's mail receiver, whose mail this device reads through it (§15.4)
	SinceMillis  int64
}
type SidecarPairingCallback connect.ApiCallback[*SidecarPairing]
type SidecarPairingListCallback connect.ApiCallback[*SidecarPairingList]
type SidecarDeviceListCallback connect.ApiCallback[*SidecarDeviceList]
type SidecarStorageFolders interface { // app-implemented, gobind-safe, never throwing across (D-SDK-15's rule): the
	// folder the person picked for Export or Import, which dir names in the app's own terms
	CreateFile(dir string, name string) int32 // name a path of the export's layout, its folders made as needed:
	                                          // a new file open for writing, its descriptor, which the core owns
	                                          // and closes; -1 refused; never replaces a file
	OpenFile(dir string, name string) int32   // an existing file open for reading; -1 absent
	ListFiles(dir string) *StringList         // the folder's files, as such paths
	RenameFile(dir string, from string, to string) int32 // replace to in dir, 0 done, -1 refused
	RemoveFile(dir string, name string) int32 // 0 removed or already absent, -1 refused
}
type SidecarStorageBackupHost interface { // app-implemented, gobind-safe, never throwing across: a phone's backup
	// seam for its island (QD-1563)
	ApplyBackup(storeRoot string, included bool) int32 // storeRoot, the island's directory, into the OS backup
	                                                   // where included, else out: iOS sets its exclusion and
	                                                   // Android mirrors the flag for its BackupAgent; 0 applied
}
// Cloud setup (owner decision 817; D-SDK-38, D-SDK-39): resources in the person's own Google Cloud project or AWS
// account, billed by that cloud at its list prices and never through the compute balance, a reserve or Gamma, with no
// URnetwork margin: a cloud indexer, a plain VM with a persistent disk booting URnetwork's indexer image and running
// ur daemon, or a cloud enclave, a confidential VM (AMD SEV-SNP, or Intel TDX where GCP offers it) booting the measured
// enclave image with a persistent data disk, as the network's indexer enclave or a member's agents' enclave; the cloud
// adapters, images, evidence and the kept credential's mechanism are DESIGN-COMPUTE.md §11's. It runs in the device's
// sidecar role, a remote-mode Sidecar calling §5.8's cloud methods on its daemon, which then keeps the credential;
// every call that acts on the account, Create, Resume, Start, Stop, Resize and Delete, is the person's act, confirmed
// in remote mode, as a start bills the person's account and a stop can take a store's holder off
func (self *SidecarCloudSetup) Clouds(callback SidecarBytesCallback) // JSON: the clouds offered, gcp and aws, each
	// with the kinds it may create, on every tier indexers, the indexer enclave and agents' enclaves, and on
	// Community an indexer or the indexer enclave as its store indexer too, its regions and each kind's sizes
	// there, and whether this device holds a credential or a live sign-in for it, naming the account
func (self *SidecarCloudSetup) SignIn(cloud string, callback SidecarResultCallback) // the app's act through its
	// SidecarConnectHost (18.7's cloud hosts): gcp, Google sign-in for `cloud-platform` by Open, which
	// the wizard's IAM and workload identity calls need (DESIGN-COMPUTE.md §11.3); aws, nothing before Create, whose
	// quick-create link carries the invite (DESIGN-COMPUTE.md §11.7's step 3), the person approving the stack in their
	// own console; the sign-in lives in memory for the wizard alone and reaches no URnetwork server; Value: the Google
	// Cloud project, the AWS account coming with Create's stack output
func (self *SidecarCloudSetup) Projects(callback SidecarBytesCallback) // CL2 (QD-2013). Open Google sign-in and
	// return JSON with sign_in_id, expires_ms and projects [{id, name, billing_enabled}]. Keep setup tokens in
	// the adapter. Return neither a redirect nor a credential.
func (self *SidecarCloudSetup) SignInProject(signInId *Id, project string, callback SidecarResultCallback)
	// Complete that unexpired sign-in only for a project offered on it.
func (self *SidecarCloudSetup) EnclaveOffers(spec *SidecarCloudSpec, callback SidecarBytesCallback)
	// T3 (QD-2195). The enrolled device compares only kind, exact shape and disk against its current connected
	// accounts. A row gives cloud, claimed region, shape, label, holder, disclosure and verified hourly price.
	// No account or stack identifier, provider request, timing or plan. Missing proof gives no row.
	// Order these with the current brokered offers by price. Selecting a cloud opens CL1 only. A desktop app's
	// daemon matches them for it (owner decision 1100, §5.8's cloud.enclave_offers).
func (self *SidecarCloudSetup) Regions(spec *SidecarCloudSpec, callback SidecarBytesCallback)
	// CL5 (QD-2178). An explicit read on the enrolled device after the person chooses the cloud, enclave
	// kind, size and disk, and sees that the cloud will see a connection. No plan or account ID. Each regional
	// row gives the checked hourly list price, local TCP round trip, holder, label and disclosure. Suggest the
	// cheapest within 50 ms. AWS can compare its published table before sign-in. GCP also needs a live Billing
	// Catalog match for the exact SKU and a regional endpoint. CLOUD_NOT_OFFERED for missing or stale proof. A
	// desktop app's daemon measures on this device for it (owner decision 1100, §5.8's cloud.regions), and one older
	// than that answers unsupported. No change to Clouds, Plan, Create, the personal approvals or the release checks.
func (self *SidecarCloudSetup) Plan(spec *SidecarCloudSpec, callback SidecarCloudPlanCallback) // what Create would
	// make and the cloud's list-price estimate for its shape, disk and egress; CLOUD_NOT_OFFERED for a kind, size,
	// region or confidential type the tier or the cloud lacks, CLOUD_SIGN_IN on gcp with no live sign-in
func (self *SidecarCloudSetup) Create(planId *Id, listener SidecarCloudListener) // the person's act once the app
	// showed the plan and its price, an indexer's or the indexer enclave's on an Owner's or Admin's device as §7.9's
	// designation asks, an agents' enclave on its member's: creates the resources, on gcp with the sign-in's token and
	// on aws by Open of the CloudFormation quick-create link carrying B, the nonce, the invite and this device's CA
	// certificate, the stack's "Return to the app" output naming the account (DESIGN-COMPUTE.md §11.7), and passes a
	// one-time invite (§7's enrollment) in the VM's startup metadata or user data. Only a confirmed Create or Resume may call
	// the default minter, POST /sidecar/cloud-invite (§7.8, QD-2030). Require the current identity, signer,
	// release settings and network authorization. Keep the explicit host minter for authorized deployments.
	// The bearer never appears in a daemon reply, callback, log or record. Replace an expired invite once,
	// else CLOUD_ENROLL. The daemon enrolls with it at first boot and
	// writes its sidecar_id and safety number to the VM's serial console (D-CORE-26), which Create reads, proposing the
	// admission for that sidecar alone, so an invite someone else spent admits nothing; a member device admits it, an
	// enclave only once its SEV-SNP or TDX evidence verifies against the published measurement (DESIGN-COMPUTE.md §11's
	// admission), else CLOUD_EVIDENCE, the wizard deleting the VM as any failed step does (DESIGN-COMPUTE.md §11.7's
	// step 5); then, for a cloud indexer or the indexer enclave, Create files the plan's designation, the IndexerSet
	// with its services, store on Community where the spec's Store asks and an enclave named by its id (§7.9), an
	// agents' enclave taking none, and keeps the least-privilege credential. Create consumes a one-use plan.
	// The listener hears each step. Its first callback carries the sdk-selected stack id as ResourceId.
func (self *SidecarCloudSetup) Resume(resourceId *Id, listener SidecarCloudListener) // QD-2013
	// Reattach with the same creator device and control confirmation as Create. Read progress for a running
	// create. Continue a stopped one by stack id, including after restart. Never spend the plan twice.
	// Interrupted enclave provisioning starts over (QD-1669).
func (self *SidecarCloudSetup) Status(callback SidecarCloudResourceListCallback) // each resource this device created
	// or holds a credential for, with its state and the cloud's own reason for a stop it made
func (self *SidecarCloudSetup) Start(resourceId *Id, callback SidecarResultCallback) // an enclave's is its next
	// incarnation (DESIGN-COMPUTE.md §11.7), whose steps Resume follows; one that runs is left alone
func (self *SidecarCloudSetup) Update(resourceId *Id, callback SidecarResultCallback) // cloud.update, where the
	// resource's UpdateOffered says so: the enclave moved to the newest image, make before break, on gcp alone
	// (DESIGN-COMPUTE.md §11.11). Answers once begun; Resume follows it. CLOUD_SIGN_IN asks for SignInTo first,
	// CLOUD_NOT_OFFERED for a cloud or kind with no such move
func (self *SidecarCloudSetup) Stop(resourceId *Id, callback SidecarResultCallback) // a store holder's devices then work
	// from their caches and write queues (§11.11). An enclave's incarnation is revoked first (DESIGN-COMPUTE.md §11.11), but for
	// the store's holder, whose stop ends nothing in the network (owner decision 1620)
func (self *SidecarCloudSetup) Resize(resourceId *Id, size string, diskByteCount int64, callback SidecarResultCallback)
	// another of the kind's sizes, priced first by Plan, and a larger disk, 0 keeping it: stops, resizes and starts
	// the VM
func (self *SidecarCloudSetup) Delete(resourceId *Id, withStore bool, callback SidecarResultCallback) // revokes its
	// sidecar, retires its designation and deletes its resources; CLOUD_HOLDS_STORE while it holds the network store,
	// unless withStore, the person's explicit "delete the store too" after the app offered Storage().Export, the
	// store's move through the migration wizard keeping it instead (§11.13.1)
func (self *SidecarCloudSetup) SignInTo(resourceId *Id, callback SidecarResultCallback)
	// CL10's Sign in here. Use only the existing stack id. Resolve this member's cloud and region from
	// the stack record before sign-in, locally or on a control session (§5.8, QD-2042). Each device obtains
	// and keeps its own credential (QD-1670). Only then can Resource query the VM.
func (self *SidecarCloudSetup) Resource(resourceId *Id, callback SidecarCloudResourceCallback)
	// Read the stack record and the state of its VM (cloud.status).
func (self *SidecarCloudSetup) SetCloudKeyHost(host SidecarCloudKeyHost)
	// The local wizard uses the app's hardware key per stack. A remote daemon keeps its own key.
// Revocation (§5.6): when one of the member's devices is revoked, each device holding a kept credential for a
// resource removes the revoked device's identity from that resource's list at once, the revoking device first where
// it holds one, so the revoked device's cloud credential stops working with its admission
type SidecarCloudSpec struct { // json in the C ABI and js
	Cloud         string      // gcp | aws
	Kind          string      // indexer | indexer_enclave | agents_enclave
	Store         bool        // Community: designate it the store indexer, the store on its persistent disk
	Services      *StringList // an indexer's §7.9 services: mail, mirror, search
	Region        string      // the cloud's own region or zone name
	Size          string      // one of Clouds' sizes for the kind
	DiskByteCount int64       // the persistent (data) disk; 0 the size's default
}
type SidecarCloudPlan struct { // json in the C ABI and js
	PlanId          *Id
	Spec            *SidecarCloudSpec
	Account         string // the project or account the sign-in names
	MachineType     string // the cloud's name for the shape
	Confidential    string // "" | sev-snp | tdx
	Image           string // the published image or AMI and its version; an enclave's measurement too
	EgressPath      string // the egress-only path DESIGN-COMPUTE.md §11 chose; no inbound port opens
	MonthlyMicros   int64  // the cloud's list-price estimate a month, in millionths of Currency
	ShapeMicros, DiskMicros, EgressMicros int64 // its parts
	EgressByteCount int64  // the monthly egress the estimate assumes
	Currency        string // the cloud's, USD
	PricedMillis    int64  // when the list prices were read
}
type SidecarCloudPlanCallback connect.ApiCallback[*SidecarCloudPlan]
type SidecarCloudResource struct { // json in the C ABI and js
	ResourceId    *Id
	Cloud         string
	Account       string
	Region        string
	Kind          string // indexer | indexer_enclave | agents_enclave
	Size          string
	DiskByteCount int64
	State         string // creating | running | stopping | stopped | starting | resizing | deleting | deleted | failed
	Step          string // creating's: invite | create | boot | enroll | evidence | admit | designate
	Reason        string // a stop the cloud made, unpaid or quota among them, in its own words: an outage as any
	                     // device's, which the storage screen names
	SidecarId     *Id    // once enrolled
	EnclaveId     *Id    // an enclave's (DESIGN-COMPUTE.md §11)
	HoldsStore    bool
	UpdateOffered bool   // this device may move the enclave to a newer image (Update)
	MonthlyMicros int64  // its plan's estimate
	Code          string // failed: a CLOUD_ code
}
type SidecarCloudKeyHost interface {
	CloudPublicKey(stackId string, create bool) ([]byte, error) // P-256 in hardware, public key in PKIX DER
	CloudSign(stackId string, digest []byte) ([]byte, error)   // SHA-256 digest, ECDSA signature in ASN.1 DER
	CloudDeleteKey(stackId string) error
}
type SidecarCloudResourceCallback connect.ApiCallback[*SidecarCloudResource]
type SidecarCloudResourceListCallback connect.ApiCallback[*SidecarCloudResourceList]
type SidecarCloudListener interface { // app-implemented; called on a Go thread
	CloudProgress(resource *SidecarCloudResource) // at each step; the last running or failed
}
func (self *SidecarMail) GetAliases() *SidecarAliasList
func (self *SidecarMail) Send(draft *SidecarDraft, callback SidecarResultCallback) // internet mail: §14's outbox unless this host proves;
	// the result names its send_id, whose outcomes GetSendResult reads and the mail_send event announces; a
	// remote-mode Sidecar calls §5.8's mail.send, mail.check_send and mail.send_result for Send, CheckSend and
	// GetSendResult, so desktop apps on `ur daemon` get all three (owner decision 288); the core's
	// MailClient.CheckSend and SendResult serve them, SendResult reading or/'s outcomes by the send_id the record
	// carries, so every device of the member answers alike, a daemon following its phone's sends (owner decision 651)
type SidecarMailApprovalListener interface {
	OnMailApproval(approvalId string) // called once for a supported, waiting local action, before its result
}
// These two calls opt in to §16.6's one-use version 3 request (QD-2011, QD-2025). Approval sends this exact
// message or creates this personal address. The app shows that consequence before the person approves.
// A desktop app's daemon holds the action for it, and drops it when the app closes (owner decision 1099, §15.10).
// Another paired or remote call, an older host or daemon, or a nil listener keeps the ordinary result and any second
// press.
// The app keeps the listener until the result callback. An edit must withdraw the waiting action first.
// A late answer, reconnect or restart cannot initiate another send or create another address.
func (self *SidecarMail) SendOnApproval(draft *SidecarDraft, listener SidecarMailApprovalListener, callback SidecarResultCallback)
func (self *SidecarMail) CreateAddressOnApproval(localPart string, listener SidecarMailApprovalListener, callback SidecarResultCallback)
func (self *SidecarMail) WithdrawApproval(approvalId string) bool // true only if withdrawn before claim. Otherwise await the result.
func (self *SidecarMail) CheckSend(draft *SidecarDraft, callback SidecarSendCheckCallback) // for the composer, per recipient
	// domain: mode (bdat|data|unknown), encoded bytes, the DATA cap, expected delay and ok|too_large|unknown (§14.5)
func (self *SidecarMail) GetSendResult(sendId *Id, callback SidecarSendResultCallback) // per recipient domain:
	// sent|queued|queued_here|deferred|too_large|refused|tls_refused|failed|unconfirmed, with bytes and cap, retry_after_ms or the MX's code
func (self *SidecarMail) SetReceiverEnabled(enabled bool, callback SidecarResultCallback) // remote mode: its daemon, an
	// always-on receiver; in a personal network or a member scope, enabling files that device's IndexerSet for mail and
	// disabling retires it (§15.6, §7.9); on a Community network with no store indexer it names that daemon the receiver
	// in mail settings instead, by §15.4's move; local mode answers refused, as app hosts receive only while open (owner
	// decision 197)
func (self *SidecarMail) GetReceiverCoverage() string // indexer|foreground-only|none, with Coverage's copy (below; §15.9)
func (self *SidecarMail) GetMailPlace(callback SidecarMailPlaceCallback) // where this network's mail lives for this
	// device (owner decision 816's answers 23 and 25; D-SDK-41): on Community with no store indexer, every SidecarMail
	// call on a device paired with the receiver goes to it as remote mail (§15.4), and on an unpaired one answers
	// MAIL_ON_RECEIVER (Mail on Community, below)
type SidecarMailPlace struct { // json in the C ABI and js
	Mode           string // store: this device reads mail from its current store, hosted, the network store, or its
	                      // own island as the receiver | paired: from the receiver's island, live through it |
	                      // elsewhere: on the receiver's island, not paired | off: mail is not enabled
	ReceiverId     *Id    // the receiver, as sockets' list of smtp/25/mx shows it, or the paired receiver; nil when
	                      // store or off, or elsewhere with the receiver not listed
	Receiver       string // its device name; "" as ReceiverId
	ReceiverOnline bool   // listed, or its pairing's session up, now
}
type SidecarMailPlaceCallback connect.ApiCallback[*SidecarMailPlace]
func (self *SidecarMail) GetMailRecords(check bool, callback SidecarMailRecordsCallback) // the mail records
	// check's state for each of the network's mail domains and the fixes this person may make here (§15.9.1);
	// check asks for a new check where the last is over 10 minutes old
func (self *SidecarMail) FixMailRecords(preview bool, callback SidecarMailRecordsCallback) // preview: the fixes
	// and what each changes, nothing written; else, once the person approved on this device: URnetwork's repair
	// (POST /mail/records/repair), this device's keys posted again, a key that replaces another only after its own
	// approval; for a custom domain, the Domain Connect URL to open or the records to copy (§15.9.1)
type SidecarMailRecords struct { // json in the C ABI and js
	Domains []*SidecarMailDomain
	Fixes   []string // FixMailRecords' preview: each fix in words, then the records before and after
}
type SidecarMailDomain struct {
	Domain  string // the label's zone, an alias, a scope or a custom domain
	Kind    string // label | alias | scope | custom
	Prompt  string // hidden | fix | another_device | ask_admin | checking | ours (§15.9.1)
	Device  string // for another_device, the device that holds the key; "" otherwise
	Checked int64  // the last check, unix ms
	Records []*SidecarMailRecord
}
type SidecarMailRecord struct {
	Owner, Type string // `_dmarc`, TXT
	State       string // ok | propagating | missing | wrong | unreachable | bogus | by_design | note
	Reason      string // a code, with its words in the app's strings
	Want, Have  string // the set's value and what the authoritative servers answer
}
type SidecarMailRecordsCallback connect.ApiCallback[*SidecarMailRecords]
func (self *SidecarMail) GetBlockBatch(callback SidecarBlockBatchCallback) // Block Wizard's batch (§15.9.2): a batch
	// left unfinished first, else up to 12 new cards, the most mail with the least read first, from this device's index
func (self *SidecarMail) DecideBlock(key string, decision string, callback SidecarResultCallback) // keep |
	// unsubscribe_block | block | later, on a card of the open batch, changeable until FinishBlockBatch
func (self *SidecarMail) FinishBlockBatch(callback SidecarBlockBatchCallback) // Done: the batch's bw/ records, then the
	// block set for the receivers, then its unsubscribes queued (§15.9.2); answers the summary
func (self *SidecarMail) GetBlockHistory(callback SidecarBlockHistoryCallback) // every decision, newest first, with
	// each unsubscribe's state
func (self *SidecarMail) Unblock(key string, callback SidecarResultCallback) // the key's tag out of the block set at once
func (self *SidecarMail) BlockSender(messageId *Id, callback SidecarBlockBatchCallback) // B12's Block sender: a batch
	// of one card for the message's sender, a person's by their address (§15.9.2)
type SidecarBlockCard struct { // json in the C ABI and js
	Key         string   // list:<list-id> | address:<address> | domain:<domain>
	Name        string   // the sender's name, or the list's
	Kind        string   // list | spam | other | person
	Verified    bool     // the newest message's DKIM aligned with its From
	Messages    int32    // in the last 60 days
	Opened      int32    // of those, opened
	Subjects    []string // the three newest
	Reasons     []string // two codes, their words in the app's strings
	Unsubscribe string   // post | mailto | none: what Unsubscribe and block sends
	Why         string   // with none, the reason, a code
	Decision    string   // the choice so far, "" before one
}
type SidecarBlockBatch struct {
	Cards     []*SidecarBlockCard
	Left      int32    // candidates after this batch
	Resumed   bool     // a batch left unfinished
	Done      bool     // FinishBlockBatch ran: Cards carry the choices that took effect
}
type SidecarBlockBatchCallback connect.ApiCallback[*SidecarBlockBatch]
type SidecarBlockHistory struct {
	Entries []*SidecarBlockEntry
	Count   int32 // blocks in the set, of at most 5,000
}
type SidecarBlockEntry struct {
	Card        *SidecarBlockCard
	State       string // unsubscribed | unsubscribe_sent | unsubscribe_failed | blocked | kept | unblocked
	Time        int64  // the decision's, unix ms
	SubscribeUrl string // the list's List-Subscribe, where its mail carried one
}
type SidecarBlockHistoryCallback connect.ApiCallback[*SidecarBlockHistory]
func (self *SidecarSockets) Dial(address string, timeoutMillis int64) (*Socket, error) // §9
func (self *SidecarSockets) DialPaired(sidecarId *Id, address string, timeoutMillis int64) (*Socket, error)
	// a name the paired device sidecarId listens on and lets this one dial, by the token path of its reach answer
	// (§9.9's Pairing); Dial never reaches one, a paired island blinding its names under its own K_sock
func (self *SidecarSockets) Listen(address string, weight int32) (*SidecarSocketListener, error)
func (self *SidecarSockets) ListenExpires(address string, weight int32, expiresMillis int64) (*SidecarSocketListener, error)
	// Listen whose tls/ or smtp/ grant asks to last expiresMillis from now, as Dial's timeout and the daemon's expires_ms
	// are: 0 for the requests rule's expiresDefault, past its maxExpiry refused by the core naming the maximum, a
	// negative one or one past what a duration holds refused before the core; Listen asks none
	// (§9.9; owner decisions 687, 792)
func (self *SidecarSocketListener) Accept(timeoutMillis int64) (*Socket, error) // worker thread
func (self *SidecarSocketListener) GetGrantExpiresMillis() int64 // the end of the grant the listen registered under,
	// the core listener's GrantExpires, TlsListener's on a tls/ name; 0 where a standing grant passed it or its name
	// asks none
func (self *SidecarApprovals) GetPending() *SidecarApprovalList // §16.8 requests; admissions this device may sign (§5.6);
                                                                 // admission alarms, parked devices included; recovery_rebind
                                                                 // alarms; on AdminSet devices, recovery windows: §7.9's
                                                                 // recovery-signed authority statements (owner decision 127);
                                                                 // recovery_unseen, where this device may revoke the
                                                                 // recovered device; access_request: §16.11's requests
                                                                 // this member approves (owner decisions 179, 180); on
                                                                 // AdminSet devices, another AdminSet member's device
                                                                 // revocation proposal this device may cosign (§5.6);
                                                                 // on admin devices, admissions_near_cap's cleanup list
                                                                 // (§7.10's cleanup row); proposal: an act this device's
                                                                 // person signed that waits for other Owners or Admins, or
                                                                 // how it ended (§5.6's waits row), deny taking the
                                                                 // notice away
func (self *SidecarApprovals) GetPendingUnread() bool // whether that list, or a listener's last, may lack requests: they
	// could not be read in time, as while a device catches up with a busy record. It then holds those of the last whole
	// read, a Decide of one that can't be checked signs nothing and answers UNAVAILABLE, and a listener's next read
	// comes in 2 s, then ever later up to its usual minute
func (self *SidecarApprovals) AddPendingListener(listener SidecarApprovalListener) Sub
func (self *SidecarApprovals) CreateRecoveryCode(callback SidecarResultCallback) // §5.9's recovery setup for apps: runs
	// in process, draws the code, signs RecoveryBind or RecoveryRebind through the sidecar and hands the 12 words
	// to the host's UI once, never over control mode
func (self *SidecarApprovals) Decide(approvalId *Id, decision string, callback SidecarResultCallback) // as shown (§16.8):
	// request: approve|deny, an ApprovalDecision (§16.6) for the uses the request names, a template's count as the
	// agent asked it and rendered, 1 for any other action, and deny alone for a version-1 template request, which
	// names no count (owner decision 574); admission: approve signs the SidecarAdmit (§5.6), with one
	// presence check over the act where §7.9's presence row asks (owner decisions 187, 189), and for
	// a page Worker, in the same act, SidecarRevoke{removed} of each of its member's page Workers §7.10's stale row
	// lets this device revoke, an admin's included (D-TEAM-29), on the member's own device listing its other page
	// Workers to revoke through RevokeDevice, and for an AdminSet member's admission proposal its AuthorityCosign
	// and one for each stale-revocation proposal filed with it that passes that row's check; admission alarm:
	// approve signs OwnerConfirm{sidecar_id} for a parked device, revoke revokes that device (below), deny dismisses
	// it, a parked device staying parked (§2.10), and each answer for a page Worker an admin admitted also signs
	// §7.10's stale revocations this device sees and lists the member's other page Workers to revoke through
	// RevokeDevice; revocation proposal (AdminSet devices): approve signs §7.9's AuthorityCosign once the person
	// reviews §5.6's plan, which this device derives, with §5.6's approval, deny dismisses it; recovery window
	// (AdminSet devices, either kind): deny signs §7.9's RecoveryVeto naming it, countersigned as §7.9's presence
	// row asks (owner decision 187); of an Owner's recovery only another Owner's devices and the person's own have
	// deny, an Admin's shows it alone (owner decision 1343); recovery_rebind: not me signs a SidecarRevoke for compromise of the rebind's
	// signer from a since_n at or before the rebind, and I did this runs §5.9's compromise procedure, which clamps
	// since_n past the rebind for the rebind's signer, revoked last (owner decision 212);
	// recovery_unseen: revoke signs a SidecarRevoke for compromise of the recovered device from a since_n at or
	// before its activation; each once the person confirms §7.9's cascade list (what P parks and voids, what
	// stands, and each device that sealed to a binding it voids, to revoke for compromise and enroll anew if its
	// backups may hold that sealing, §5.9); deny dismisses it; a revoke answer naming a device of this member runs
	// through RevokeDevice's rules (§5.6's plan, approval, Suspend and codes), for compromise from the since_n its
	// alarm fixes, an admission alarm's at that admission; access_request: approve signs §16.11's grant (a
	// RepoGrant, an owner's EvsShare, or for reach an ApprovalDecision on channel device or presence), the decision
	// entry and the notice's rewrite, deny its decision entry and the notice's rewrite to denied, both by §16.11's
	// resumable protocol, finished after a crash from the device's ledger; admissions_near_cap (admin devices,
	// §7.10's cleanup row): revoke signs SidecarRevoke{removed} of each listed page Worker, an AdminSet member's
	// at k > 1 as proposals, under §7.9's presence row, deny dismisses it until the count rises. The signer of an
	// admission or revocation then makes what it requires in the config group and a team's directory group: the
	// new device's first wrap, or a rotation (§10.9; owner decisions 128, 182)
// Revoking another of this member's devices (§5.6; D-SDK-30): a person's act in the app's UI, never MCP; a
// remote-mode Sidecar forwards each call to its daemon over §5.8's control channel, where, under Presence,
// RevokeDevice first returns the act's countersigned bytes (§7.9's presence row), which the app signs by
// SignWithPresence and sends back in a second call before the daemon signs anything
func (self *SidecarApprovals) GetDevices() *SidecarDeviceList // this member's admitted devices, this one first
func (self *SidecarApprovals) NameDevice(sidecarId *Id, name string, callback SidecarResultCallback)
	// §7.7's client name of any of the network's devices, empty to take it back; Value the name the network shows
func (self *SidecarApprovals) PreviewRevokeDevice(sidecarId *Id, reason string, lostAtMillis int64, sinceN int64,
	callback SidecarRevokePlanCallback) // §5.6's plan; reason lost | compromise; sinceN 0: the proposed position
func (self *SidecarApprovals) RevokeDevice(planId *Id, revokeKeys *SidecarRevokeItemList, callback SidecarResultCallback)
	// after the plan's copy (below) and the person's confirmation: SignWithPresence over the act's bytes where
	// Presence, then §5.6's statements, each with its countersignature (owner decisions 185, 187); revokeKeys:
	// the plan's key items the person left selected; the result names
	// the entry, or authority_pending:<proposal_id> while other AdminSet devices' cosigns are due, its Message then
	// saying for whom it waits and until when (§5.6's waits row), as Decide's does for a revoke answer, a cleanup's
	// naming each waiting revocation's id, with commas between them, and what was done; refusals carry
	// §5.6's REVOKE_ codes
type SidecarDevice struct { // json in the C ABI and js; §5.4's MemberDevice
	SidecarId        *Id
	Name             string // its config device name
	This             bool   // this device: Sign out, never Revoke
	ReadOnly         bool   // a page Worker
	Ephemeral        bool   // a quick burner
	CanApprove       bool   // it can answer this member's approvals (§16.6): what an app names where this device can't
	State            string // live | pending | parked | stale | revoked (§5.4)
	AdmittedMillis   int64
	LastChangeMillis int64 // 0: none seen
}
type SidecarRevokePlan struct { // json in the C ABI and js; §5.4's DeviceRevokePlan
	PlanId      *Id
	SidecarId   *Id
	Name        string
	Reason      string                 // lost | compromise
	SinceN      int64                  // compromise: where P starts
	SinceMillis int64                  // its entry's time
	Items       *SidecarRevokeItemList // §5.4's DeviceRevokeItem rows: park | void | stands | reseal | key
	Signatures  int32                  // 1, or k for an AdminSet member's device
	Presence    bool                   // RevokeDevice runs SignWithPresence
}
type SidecarRevokeItem struct { // json in the C ABI and js
	Effect, Kind, Name string
	Id                 []byte // §5.4's: 16 bytes, a recovery_binding's 32-byte key hash or a key's key_id
	Position           int64
}
type SidecarRevokePlanCallback connect.ApiCallback[*SidecarRevokePlan]
type SidecarSearchQuery struct { // json in the C ABI and js
	Text         string  // §11.14's query: terms AND; "quoted" phrases; -term drops only confirmed containment
	RepoIds      *IdList // empty: every repo this sidecar reads with its index on
	Scope        string  // "cached" (default: buckets and any cached all) | "latest" | "all" ("search more")
	SinceMillis  int64   // 0: unbounded; a range inside the buckets never needs all
	UntilMillis  int64
	Fuzzy        bool   // near hits even when 3 or more exact hits exist
	AllowMetered bool   // "all" may download past 25 MiB on a metered link
	Remote       string // "" (the network's mode, 18.4) | "off": this search stays on the device
	Kinds        string // "": every kind; else §16.10's kinds, space-separated, `turn` among them for what a
	                    // session said (DESIGN-COMPUTE.md §39.10)
	PageSize     int32  // default 50
}
type SidecarSearchHit struct { // json in the C ABI and js
	RepoId     *Id
	Path       string
	Version    int64
	TimeMillis int64
	Title      string // subject or title
	From       string // sender, or the writer's label
	Snippet    string // verified hits: around the match; mail: i/'s snippet; else ""
	State      string // verified | confirmed | possible | near | unmatched (a local possible or near hit an
	                  // indexer's checked span disproved, which apps fold into one "not matched by" row, §11.14)
	Partition  string // latest | all
	Correction string // near: the corrected term
	By         string // "": this device | the answering indexer's config device name ("verified by")
}
type SidecarSearchProgress struct { // json in the C ABI and js
	Searched, Total                  int32 // partitions
	FetchByteCount, FetchedByteCount int64
	Uncovered                        int32           // recent changes not yet searchable
	Waiting                          string          // "" | metered | offline | update
	CoveredFromMillis                int64           // the oldest time this search covered
	Remote                           string          // "" | notice | asking | answered | partial | fallback | off
	RemoteBy                         *SidecarIndexer // the indexer asked, or the one a notice names
	FallbackReason                   string          // "" | none | offline | busy | refused | unreachable | off | notice
	Excluded                         *SidecarSearchExclusionList // the repos and refs left out; nil for none
}
type SidecarSearchExclusion struct { // json in the C ABI and js
	RepoId, RefId *Id    // RefId nil: the whole repo
	Reason        string // no_index | deposit_only | consent_pending | index_off | unbuilt | receipt | update
}
type SidecarSearchStatus struct { // json in the C ABI and js
	IndexOn, FormatSupported                 bool
	Policy                                   string // background | wifi_charging | on_demand | never
	Remote                                   string // this network's mode: on | own | off
	LatestFromMillis, AllCachedThroughMillis int64  // 0: all not cached
	AllCachedByteCount, AllMissingByteCount  int64
	Uncovered                                int32
}
type SidecarIndexer struct { // json in the C ABI and js
	SidecarId     *Id
	Name          string  // its config device name
	MemberId      *Id     // its member, or a tagged device's sponsor
	Member        string
	Own           bool    // a device of this member
	State         string  // online | unreachable | busy | unknown
	Acknowledged  bool    // another member's: the person answered its notice
	ServedRepoIds *IdList // repos it answered in the last 24 h
}
type SidecarSearchListener interface { // app-implemented; called on a Go thread
	SearchPage(hits *SidecarSearchHitList, progress *SidecarSearchProgress, done bool) // replaces the last page
}
func (self *SidecarSearch) Search(query *SidecarSearchQuery, listener SidecarSearchListener) *SidecarSearchHandle
func (self *SidecarSearchHandle) More(pageSize int32) // the next page
func (self *SidecarSearchHandle) Cancel() // local: no Cancel reaches an indexer, whose cursor a newer search supersedes
func (self *SidecarSearch) GetStatus(repoId *Id) *SidecarSearchStatus
func (self *SidecarSearch) SetPolicy(repoId *Id, policy string, callback SidecarResultCallback) // nil repoId: every repo; "" restores the host default
func (self *SidecarSearch) SetConditions(unmetered bool, charging bool, lowPower bool) // the app, on each change (18.7)
func (self *SidecarSearch) SetForeground(foreground bool) // the app at start and on each lifecycle change, a page
	// Worker's frame on tab visibility; daemon hosts never call it, and an unreported state counts as background
func (self *SidecarSearch) RunBackgroundSync(budgetMillis int64, callback SidecarResultCallback) // an OS window; stops at the budget, resumable
func (self *SidecarSearch) DropCache(repoId *Id, callback SidecarResultCallback)
func (self *SidecarSearch) GetIndexers() *SidecarIndexerList // indexers that may answer this device, own first
func (self *SidecarSearch) SetRemote(mode string, callback SidecarResultCallback) // on | own | off, this network's
func (self *SidecarSearch) AcknowledgeIndexer(memberId *Id, allow bool, callback SidecarResultCallback) // a notice's
	// answer: allow false sets own; a nil memberId clears every answer ("reset notices")
func (self *SidecarDirectory) List(filter *SidecarDirectoryFilter, listener SidecarDirectoryListener) Sub // while one is
	// open the view is open, the only time a phone fetches announcements (18.4); past the metered cap its listener
	// reports partial coverage (sidecars fetched and left, bytes left, waiting=metered), and AllowMetered on the filter
	// continues from where it stopped
func (self *SidecarDirectory) Get(announcementId *Id) *SidecarAnnouncement // attested and identifier fields; prose as
	// untrusted text for people
func (self *SidecarDirectory) GetRepoId() *Id // the directory's own repo id, nil while the network has none: a
	// directory view scopes its "search more" to the directory alone by naming it in SidecarSearchQuery.RepoIds
	// with Scope "all"; on the remote backend it is nil until the daemon's directory status carries it, the
	// view's "search more" covering every repo meanwhile (owner decision 628)
func (self *SidecarDirectory) SetRuns(projectKey string, value string, callback SidecarResultCallback) // this member's
	// claims, auto | prompt | off, per project ("": its default; owner decision 170)
func (self *SidecarDirectory) SetWorker(enabled bool, callback SidecarResultCallback) // this sidecar's worker item
func (self *SidecarDirectory) Request(request *SidecarAccessRequest, callback SidecarResultCallback) // a repo, a
	// worker's announced services (owner decision 179) or a socket, with role, expiry and reason; filed by this person
func (self *SidecarDirectory) GetRequests(view string) *SidecarAccessRequestList // "mine" | "incoming"
func (self *SidecarDirectory) AnnounceRepo(repoId *Id, announcement *SidecarRepoAnnouncement, callback SidecarResultCallback)
	// a repo admin; an owner-bound repo only on its owner's consented device; writes or replaces its item
func (self *SidecarDirectory) RevokeRepo(repoId *Id, callback SidecarResultCallback) // the same signers: the private
	// marker over the announcement at once, and an erasure_request that the directory's erasure runner completes;
	// the result reads hidden, and SidecarEvent directory_erasure names a request still pending past 24 h (owner
	// decision 181)
type SidecarResult struct { // json in the C ABI and js
	Ok      bool
	Value   string // a repo_id, send_id, approval_pending:<id>, authority_pending:<proposal_id>, or queued: a
	               // write waiting in the write queue (owner decision 816)
	Code    string // a REVOKE_, EVS_, STORAGE_, CLOUD_ or MAIL_ code
	Message string
}
type SidecarResultCallback connect.ApiCallback[*SidecarResult] // one terminal result (sdk/api.go:950)
// Go only; gobind skips, mobileexports names each.
func (self *Sidecar) Core() *sidecar.Sidecar
func (self *SidecarSockets) ListenContext(ctx context.Context, address string) (net.Listener, error)
```

Rules: `*Id`, `*Time` or `int64` milliseconds, `[]byte` for byte strings that are not 16-byte ids, as `ProviderIdentity.PublicKey` binds (sdk/post_quantum_identity.go:29), `int32`/`int64` counts, `exportedList[T]` lists (sdk/gomobile.go:10-71), no NSObject names (`Description`, `Hash`) or basic-type aliases (golang/go#71827), every export under `trace` (sdk/trace.go:12, :54), since a crossing panic exits the app.

- **Gate.** Outward calls (§5.4's list) pass `Sidecar.Authorize` on both backends and return `pending` with an approval id (synchronously, `approval_pending:<id>`) until a grant or decision exists.
- **Search (D-SDK-22, D-SDK-26).** Apps only render: the core assembles partitions, masks, confirms and ranks, and chooses indexers, asks, merges and labels (§11.14); hits carry their state and possible matches are labeled; apps render the notice, the remote states and "verified by `<device>`" (18.4); a remote-mode `Sidecar` forwards these calls to the daemon (18.7) and never asks an indexer.
- **Storage (owner decision 816; D-SDK-33).** The sdk takes the migration bar's Owner view from `Sidecar.StorageOwnerDevice()` locally and `storage.status`'s `owner_device` remotely (QD-1877). Both use the core's `storageGraceOwnerDevice` rule. No verified Owner yields false. This is a display choice. Each act verifies its signer again. The field changes neither `SidecarStorageState` nor the storage event. Apps only render what `Storage()` reports; DESIGN-UI.md owns the screens. The migration bar shows in every app while `Status` reports `MigrationPending`, the `storage` event raising and clearing it, and states what waits and how much from `MigrationByteCount` and `List`'s sources; it never shows for queued writes alone. A phone cannot move its own storage yet (owner decision 1122): there the bar has no Move, and its page says "This phone can't move its storage yet. It stays on this phone." Elsewhere its action opens the wizard over `List`: what moves (each repo, its size and destination, and the estimate); each clash one at a time, offering only its `Choices` (`Resolve`), keep both naming the copy as `KeepBothName` does and a config merge shown waiting for a config writer's review while `Review` is set; Move (`Start`), with `storage` events' progress, `Pause` and `Resume`; and Done once the destination has verified every object and the source is freed, listing `Readmit`'s sidecars for the person to admit again. A downgrade's or a lapse's bar shows on Owners' devices with `GraceKind`, `GraceEndMillis` and `GraceWarningMillis`, its warnings coming as `storage` events 7 days and 1 day before a downgrade's end and 30, 7 and 1 days before a lapse's, and says that paying or upgrading at any point restores everything, which clears it. Queued writes show only as the quiet sync status, from `QueuedCount` and `Holder`, which each `storage` event updates. The storage screen shows `Status`: where the data lives (this device, or the store indexer by name, and for a VM the person runs in a cloud, `HolderCloud` and `HolderAccount`) and, on Community, the words the owner set below, a phone's `Backup` switch (`SetBackup`) with what a restore needs, the recovery code where `BackupRecovery` holds, the platform's keychain backup where it carries the keys, and otherwise the plain fact that restored objects are unreadable, and, on Android, that Google's cloud backup holds at most 25 MB an app, skipping the app's whole cloud backup past it (https://developer.android.com/identity/data/autobackup), so the island goes there only while the app's backup fits and otherwise only into a device-to-device transfer; or, where a provider's indexer enclave holds it, that it lives on that rented machine's volume at `HolderProvider`, ciphertext only, which the provider's host sees as hosted evs's servers would, with, while that enclave is stopped, a countdown to `HolderEndMillis` and the plain fact that the store is lost, its volume deleted, if it is neither moved nor paid for by then, the bar's wizard offering the move first; a cloud enclave in the person's own account has no countdown, its stop an outage named in its cloud's words with `HolderCloud` and `HolderAccount`; a browser island's `Clearable` note (18.8); the store's bytes, cap, disk and free space and the cache's, with the caps the person sets (`SetCap`, `SetCacheCap`); Export; and, in product-forward words with no fear copy, what the compute plans' and Team's hosted storage adds. Refusals carry `STORAGE_` codes: `STORAGE_REFUSED` (not this host's call, or not an Owner's act), `STORAGE_NOT_DRIVER`, `STORAGE_CLASH_OPEN`, `STORAGE_NO_ROOM` (an inventory past the destination's room, naming what to skip or delete, §11.13.1), `STORAGE_EXPORT_INVALID` (a manifest or object that fails its check), `STORAGE_FOLDER` (the host's folder refused a file or ran out of room), `STORAGE_PAIR_OFFLINE` (a pairing's peer not listed online) and `STORAGE_PAIR_MISMATCH` (the person said the pairing numbers differ, which cancels the pairing on both). Pairing (D-SDK-40): on a Community island the storage screen lists the paired devices from `Pairings().List` and `PairedCount`, and its Pair action lists `Candidates`, starts or accepts with `Start`, shows the pairing number in 12 groups of 5 with a yes and a no, `Confirm`'s `matches`, on both devices, the person comparing them side by side, and offers `Unpair` on each paired device; it says plainly that a paired device reaches this device's services and, where this device is the mail receiver, its mail, never its storage, and that a store indexer replaces the pairings, and an incoming offer shows as a `storage` event until answered. A remote-mode `Sidecar` calls §5.8's `storage.status`, `storage.migrations`, `storage.pairings`, `storage.export` and `storage.cache` as plain methods, and `storage.cap`, `storage.import`, `storage.migrate`, `storage.pause`, `storage.resume`, `storage.pair` and `storage.unpair`, with a store indexer's `IndexerSet`, as the person's confirmed acts (D-CORE-13); `ur native-host` relays only the plain methods, so the extension shows the bar and its action opens the desktop app's wizard. The app's words for four states are fixed (owner decision 816):

```text
sync        QueuedCount > 0: "<QueuedCount> changes waiting for <Holder>"; never the bar
offline     EVS_HOLDER_OFFLINE, a read the cache lacks while the holder is unreachable: "on <Holder>, offline"
full        Full: "Storage full on <Holder>"
where       Community: "Your data lives on your devices, and in your phone's encrypted backup with Apple or
            Google if backup is on.", the second half only on a phone whose app has put the island in
            the system's backup and has the system's word for it; until then "Your data lives on your
            devices." (owner decision 1122)
```

- **Bridge List (QD-1863).** `SidecarListeners.List(optionsJson)` backs BR1 to BR3. A remote desktop draws each host's reachable LAN devices from §17.7.1's `lan_devices` field. A phone's local backend has no DNS-SD view and leaves this field absent. Neither backend infers names from subnet routes.
- **Cloud setup (owner decision 817; D-SDK-38).** For GCP, CL2 uses `Projects` and `SignInProject` (§5.8's `cloud.projects`). Save the first `ResourceId` for `Resume` if creation is interrupted (QD-2013). The sdk chooses the new stack id and reports creation steps through its listener from §5.8's status polls. `Status` maps every listed stack as `Resource` maps one, using the same credential inventory locally and through `cloud.stacks` remotely (QD-1857, QD-1858, QD-1859). Apps only render what `CloudSetup()` reports; DESIGN-UI.md owns the wizard's screens (choose the cloud, sign in or quick-create, the kind, region and size with the plan's price, create, approve, designate, done) and the management screen. The wizard shows each plan's list-price estimate, its shape, disk and egress lines and their basis, before `Create`, and says that the cloud bills the person's account. Creating runs `Create`'s steps from its listener: the approve step is the usual admission card on a member device (`SidecarApprovals`), an enclave's showing its verified evidence first, and the designate step is part of the act the person confirmed with the plan. On every tier it offers indexers, the indexer enclave and agents' enclaves, and on Community the cloud indexer and, where a cloud qualifies, the cloud enclave also as store indexer (DESIGN-UI.md's B10). The management screen offers `Start`, `Stop`, `Resize` and `Delete` from `Status`; it routes deleting a store holder through the migration wizard first, else through `Delete`'s `withStore` once the person declines an export. It names any stop the cloud made in the cloud's words, which the storage screen repeats for a store holder. Refusals carry `CLOUD_` codes: `CLOUD_NOT_OFFERED`, `CLOUD_SIGN_IN`, `CLOUD_REFUSED` (the cloud refused, for quota, billing or permission, in its own words), `CLOUD_ENROLL`, `CLOUD_EVIDENCE` and `CLOUD_HOLDS_STORE`. A remote-mode `Sidecar` calls §5.8's cloud methods, the app running the sign-in in its own browser seam and handing the daemon its result, and Create, Resume, Start, Stop, Resize and Delete go as confirmed acts. No call, reply, event or log carries the kept credential or the sign-in's token (I-7).

- **Approvals** (owner decisions 112, 126-128, 149, 179, 180). `Decide` signs what each kind requires; admissions and `OwnerConfirm`s follow a safety-number check, never through MCP (D-CORE-13), and only the member's consented devices that are not `read_only` (§7.9, §8.5) sign its scoped admissions, `OwnerConfirm`s and owner-bound `EvsShare`s; an access request reaches the approver §16.11 names for its target. The host's own requests need the `SidecarPresenceSigner`, as does every act §7.9's presence row covers wherever this device registered a live presence key, its evidence becoming the countersignature each of the act's statements carries (§5.6; owner decisions 185, 187); a remote-mode or `ur approve` decision signs `device` evidence only for another sidecar's request (§16.6).
- **Device revocation (D-SDK-30).** `GetDevices` lists the member's devices from the config and the groups this device holds; `PreviewRevokeDevice` returns §5.6's plan; `RevokeDevice` signs it only on a host approval-capable for the member (§16.6) and not suspended (§5.6's caller), after `SignWithPresence` over the act's countersigned bytes wherever the plan's `Presence` is set, its evidence the countersignature that api and every member device check on each statement (owner decisions 185, 187), an empty signature answering `REVOKE_CANCELLED`. The revoked device keeps only what it could already decrypt, and its keys go as §5.6's `effects` row says. Apps show this copy:

```text
devices     GetDevices' rows: this device first as "This device", with Sign out in place of Revoke,
            then each other device by name with "Last active <LastChangeMillis>", marked "Paused"
            (parked), "Inactive" (stale) or "Being revoked: waiting for another admin" (pending)
ask         "Revoke <name>? Last active <time>."  [It's lost]  [Someone may have used it]  [Cancel]
lost        "<name> will get nothing new from this network and can't act for you. It keeps what it had
            already downloaded. Choose this if it was wiped or broken, or is locked and nobody used
            it."
compromise  "When did you last have <name>?" [date and time]; then the plan: "Devices <name> added
            since then are paused until you confirm them: <devices>. Keys, auth keys, shares and
            recovery codes it set up since then stop working: <items>. Access and approvals it granted
            stay until you revoke them: <items>." Each reseal row: "<device> may hold a backup <name>
            could open: revoke it too and set it up again."
keys        with Presence: "Also remove these keys <name> registered:", each checked, "Uncheck a
            security key you still have"; without it: "Keys <name> registered stay until you remove
            them on a device that asks for your fingerprint, face or security key."
confirm     with Presence, the platform's prompt, "Revoke <name>"; else the app's own confirmation
pending     Signatures > 1: "Another admin must approve. Until then <name> is paused and gets
            nothing new."
cosign      Decide's revocation proposal: "<member> asks from <device> to revoke their <name>.", the
            plan, then "Approve" with the platform's prompt where Presence; while another pending
            proposal of <member>'s names <device>: "<member>'s devices asked to revoke each other.
            Check with <member> before you approve either."
done        "<name> is revoked. Your other devices are changing the keys to everything it could read;
            what it already downloaded stays on it."; with items that joined after the preview:
            "Also paused or stopped since you checked: <items>."
refusals    REVOKE_PARKS_SELF: "<name> added or confirmed this device after <time>, so revoking it
            from here would pause this device too. Pick a later time if you still had <name> then,
            choose It's lost, or revoke it from another device."; REVOKE_LOSES_FILES: "Files
            that this device brought in would no longer open.", with the plan's counts and time;
            REVOKE_STALE: "Something changed. Check the list again.", with the new plan; REVOKE_REFUSED: "The network didn't accept
            this, so nothing changed."; UNAVAILABLE: "Can't reach URnetwork, so nothing changed."
```
- **Key store (D-SDK-15).** Statuses follow §5.9's store states (D-CORE-15): only Absent, for a network with no recorded `sidecar_id`, creates a root key.
- **Coverage (owner decisions 12, 125, 150).** `GetReceiverCoverage`'s values and copy:

```text
indexer          an IndexerSet designates a mail indexer for this user's mail (§7.9, §15.6), or on Community a
                 store indexer receives the network's mail (owner decision 816)
foreground-only  receivers, but no mail indexer: "A phone alone cannot reliably receive mail: an indexer, an
                 always-on device (a desktop ur daemon, a NAS or VPS), is needed; time-sensitive codes may
                 not arrive" (owner decisions 12, 197)
none             no receiver; CreateBurner shows foreground-only's copy (§15.9)
every value      says nothing of sending: outbound size limits are CheckSend's and GetSendResult's
```

- **Burner fill (B8).** In the in-process app’s foreground grant, `SidecarMailBook.FillCategories` offers current categories, `FillLogins` lists scoped account labels and `FillCredential` releases only the selected credential (§15.4). The two lists answer a page of at most 64 with `more` and a `cursor` for the page after it, narrow by the words in `query` (a login's title, username and listed sites; a category's address), and never refuse a sign-in or a sign-up for being longer than a page. A page of logins stops after reading 4,096 entries, so it can hold none and still have more after it. A fill cannot designate a store. Open the app separately for Pair, cloud setup or the Owner’s store choice. Verify the active receiver through `GetMailStoreReceiver` and confirm the same id in `SetMailStoreReceiver`. A name or submitted id alone never qualifies a target.
- **Mail on Community (owner decision 816's answers 23 and 25; D-SDK-41).** With no store indexer the mail repos live on the receiver's island, the device sockets' list shows on `smtp/25/mx` (§15.4), and `GetMailPlace` says where. On a device paired with the receiver every `SidecarMail` call, `Send`, `CheckSend`, `GetSendResult`, `CreateBurner`, `Burn` and the vault and one-time-code calls among them, goes to the receiver as remote mail, which judges it under its island's policy and writes each act there after this device's gate passed it (§15.4's D-MAIL-22); reads answer from this device's sealed cache while the receiver is away, a read it lacks and every act answering `EVS_HOLDER_OFFLINE` with the receiver's name, shown as the offline state's `on <Receiver>, offline`, never queued, the app keeping an unsent draft until the receiver is back. For a wake, the sdk accepts a count only when that local `mail.unread` result itself carries `fresh: true` (QD-1995). A sealed-cache answer carries false and gives `EVS_HOLDER_OFFLINE`. Missing freshness, including an older daemon's reply, gives `MAIL_UNAVAILABLE`. Neither refusal publishes a count or inbox snapshot. Ordinary offline reads still work. The optional boolean stays local to the daemon reply, outside the paired protocol and the app's state. On an unpaired device every call answers `MAIL_ON_RECEIVER`, its Message naming the receiver where the list shows it, and the app says, in product-forward words (DESIGN-UI.md), that mail lives on that device and offers to pair with it (`Storage().Pairings()`) or to set up a store indexer (`SetStoreIndexer`), which is no refusal for coverage (§15.9). `SetReceiverEnabled(true)` on such a device moves the mail repos here only through the migration wizard, never by starting a second receiver.

- **An older program (owner decisions 1344 and 1593).** Where the program behind the app is too old for an act, it answers `update_required` and the page says "ur on this computer is older than this app. Update ur to use this." `not_built` stays for a build that really has no such part.
- **Send capability (D-SDK-31; owner decision 125).** `CheckSend` runs as the person composes, and `GetSendResult` and `mail_send` follow the send, from the outbox too (§14.5). Their copy:

```text
compose     too_large: "<domain> accepts messages only up to <cap> from your devices, and this one
            is <size>. Send <domain> a smaller message; your other recipients aren't affected.";
            unknown, over the cap: "If <domain>'s mail server is an older kind, it accepts only up
            to <cap>, and this message is <size>."; data mode under the cap: "Sending to <domain>
            takes about <delay>."
results     sent; queued: "Waiting for one of your computers to send it."; queued_here, where this
            app sends it itself: "Sending…"; deferred: "Sending again at <time>."; too_large: compose's copy; refused: "<domain> refused it (<code>).";
            tls_refused: §14.4's TL4 refusal; failed: "Couldn't send to <domain>.";
            unconfirmed: "It may have arrived.", with "Send again" behind "It could arrive twice."
open        while queued_here (SidecarMailSent's keep_open): "Keep the app open until your mail is
            sent." on a phone, "Keep this page open until your mail is sent." on ur.io
never       an indexer, receiver or coverage setting: those are inbound (GetReceiverCoverage)
```

| Gate | Change |
|---|---|
| mobileexports | A `mobileSidecarGoOnlyIds` map; names avoid `Proxy`, an `Rpc` suffix and a `DeviceRemote` prefix, whose broad rules hide lost methods |
| C ABI | Thirteen handle types, `SidecarSearch`, `SidecarSearchHandle`, `SidecarDirectory`, `SidecarStorage`, `SidecarMigrations`, `SidecarPairings` and `SidecarCloudSetup` included, join `behavioralTypes` (sdk/cgo/gen/gen.go:48), Go-only members `skipMethods` (:182), `SidecarSettings` `jsonParamDefaults` (:158); `SidecarSecret`, `SidecarIndexer`, `SidecarDevice`, `SidecarRevokePlan`, `SidecarRevokeItem`, `SidecarSendCheck`, `SidecarSendResult`, `SidecarStorageStatus`, `SidecarMigration`, `SidecarMigrationRepo`, `SidecarMigrationClash`, `SidecarPairing`, `SidecarMailPlace`, `SidecarCloudSpec`, `SidecarCloudPlan` and `SidecarCloudResource` cross as JSON, as data structs do (:15), and `SidecarIndexerList`, `SidecarDeviceList`, `SidecarRevokeItemList`, `SidecarSendDomainList`, `SidecarMigrationList`, `SidecarMigrationRepoList`, `SidecarMigrationClashList`, `SidecarPairingList` and `SidecarCloudResourceList` as JSON arrays, as lists do (:178); listeners and app interfaces cross as function pointers; `NewDeviceLocalWithForwardKeyStore`, with `NewDeviceLocal`'s parameters and a final `SidecarForwardKeyStore`, which gomobile exports too, takes the VPN component's forwarding key store as function pointers, so the Windows and Linux app services give their VPN component its key store as owner decision 197 has every VPN component forward, `DeviceLocalSettings.SetForwardKeyStore` staying for gomobile callers and the json settings staying data (owner decision 490); and the sdk's own `MemoryTeardownObservation`, whose fields are all unexported, joins `behavioralTypes` too, so `urnet_device_local_begin_memory_teardown_observation` answers a handle, where it answered json that was always `{}`, and its four methods bind (owner decision 799) |
| js | Local mode, `NewSidecarLocal`'s in-process sidecar root, which is not §11.13.1's local backend, carries `!js`, so sdk.wasm links no sidecar root and stays under its gate: on js `NewSidecarRemote` runs over a host-supplied `ur native-host` port, and `NewSidecarLocal` answers unsupported until the extension's own Worker (Later). The extension Worker's main (18.8) and `gen_types.go` types, the device revocation's among them, where `PreviewRevokeDevice` and `RevokeDevice` answer `REVOKE_NOT_CAPABLE` while the extension is alarms-only (18.4); the page Worker on the `sidecar_http` leg links no sdk, and ur.io's, on the `sidecar_page` leg, links it for its screens' view controllers alone (18.10; owner decision 1096), and its key origin offers no revocation, since it is read_only (18.8); `ur native-host` relays no call that §5.8 signs only on confirmation, §5.6's revocation included, answering `REVOKE_NOT_CAPABLE` itself; the storage types join `gen_types.go`, and the native host relays only storage's plain methods, answering `STORAGE_REFUSED` itself to the rest (owner decision 816); `CloudSetup()` answers nil on js but in ur.io's page Worker (owner decision 1427; 18.10), and the native host relays no cloud method (owner decision 817) |

**State (D-SDK-14).** Both backends, by client generation (§5.6):

```text
reasons     unenrolled: expired | refused | parent_lost | session_ended | network_deleted | keystore_lost;
            revoked: signed
confirmed 401 for generation g    -> unenrolled(session_ended if its cause is session_revoked,
                                     network_deleted if its code is network_deleted, which erases nothing (§5.6),
                                     else parent_lost for a child, which sidecar.json records at pairing or sdk
                                     enrollment, and refused for a top-level client), only if
                                     IsAuthLogoutCurrent(g) at the transition; identity, keys, admission and
                                     pins kept
strict_exp passed unrefreshed     -> unenrolled(expired)
parent client removed or reaped   -> the child's confirmed 401 above, unenrolled(parent_lost): no server signal
                                     tells it from a refusal, and the remedy is the same
a confirmed 401 for generation g  -> ask for the log again with the refused credential, for 2 min while no refusal
  not of an expired credential         carries the signed entry that removed this device (D-CORE-29): revoked(signed)
                                       only if it verifies, else as below
a core revocation hint, or a bind -> fetch the config: revoked(signed) only if a SidecarRevoke{sidecar_id}
  refused with sidecar_revoked       verifies against it, else unenrolled(refused) and an alarm
re-enrollment (EnrollWithDevice,  -> offline, binding generation n+1 under the same sidecar_id
  ur login)
generations every event names its generation; one of an older generation is dropped
```

**Compute** (owner decisions 733, 751, 770, 783; DESIGN-COMPUTE.md §15.3). `Sidecar` also exposes DESIGN-COMPUTE.md's API: `NewHarness` and its `SidecarHarness`, `Models()` for the catalog and model settings, `Compute()` for the balance, its packs, charges and spend, `Enclaves()`, `Agents()`, `Disclosures()` with `AckDisclosure` and `AckNetworkDisclosure`, `AutoApprovals()`, `Calendar()`, `Connections()`, `OpenSsh`, `Listeners()`, which backs the apps' Listeners section, the listeners list beside `GetDiscovery`'s DNS-SD view (§17.7.1), and `Support()`, which backs the apps' support conversation, its `support_update` events carrying enumerated fields alone, an app the `support` hint wakes as `mail`'s does composing its own notification with no reply's text (§6.8; DESIGN-COMPUTE.md §28.4, §28.9); their UI stays outside this design (owner rule 6).

### 18.6 Device abstractions and the DeviceRemote mirror

The app gate (§18.4) leaves DP1 in force. Keep the post-AN-34 key store and directory available for either gate state (§5.9).

**Device list (QD-1767).** Account sign-out closes Sidecar and keeps the admission. Only this device’s confirmed Sign out uses `Logout`, after the warning and offer to move the last copy in §5.6.

```go
// sdk/device_sidecar.go: unexported, so connect and netip types reach no binding.
// device.Bridge (sidecar/device) satisfies it; nil keeps today's behavior.
type deviceBridge interface {
	Route(packet []byte) connect.UserNatClient // a link, a reject client, or nil for the default route; lock- and allocation-free
	EgressHook() connect.EgressHook            // §4 C5, §17.6: pass, map or deny per flow
	Routes() []netip.Prefix                    // the block if chosen in RFC 1918 (owner decision 132), hosted addresses,
	                                           // granted prefixes and aliases, minus every local /32 the physical path
	                                           // needs (interfaces, gateways, resolvers), never the whole block; with
	                                           // those unknown, per-peer /32s instead of the block (§17.4, D-BRIDGE-12)
	LocalZone() connect.LocalZone              // §12.9's private names from the state's Names and NameZones; nil before a state
	SetPending(pending *bridge.Pending) error  // legacy -> pending, at forwarding's setup (Setup, below)
	SetState(state *bridge.BridgeState, log *device.PostureLog) error // §17.8, from the forwarding role's own compile
	                                           // (Following), with the log run that vouches for the state, from the
	                                           // component's own store; versions only rise
	ApplyDeltas(log *device.PostureLog) error  // projection deltas, verified offline against the state's anchor (§8.9)
	Status() device.BridgeStatus
	AddChangeCallback(callback func()) func()
}
// bridge is sidecar/protocol/bridge (D-SDK-20). BridgeState (§17.8) carries compiled rules, names, identities and
// share keys (§17.9), its AuthPin and the anchor; in an app the forwarding role produces Pending and states in the
// VPN component's own process (Following, below), and none crosses the device RPC. DeviceLocal also implements
// §17.10's BridgeHost (NewBridgeLink), in sidecar/device, minting each link's window clients under its forwarding
// client and signing their delegations with its forwarding key (Signing, below).
func (self *DeviceLocal) GetBridgeRoutes() *BridgeRouteList // bound, for the tun owner in its process (18.15), with its listener
func (self *DeviceLocal) SetBridgeLocalAddresses(addresses *StringList) // bound: the tun owner's interface, gateway and
	// resolver addresses from the platform's routes and DNS settings, on each path change, since
	// connect.LocalIpv4Networks sees only interface subnets, or nil where enumeration is restricted
	// (connect/tun.go:490-495); until set, Routes() exports per-peer /32s
// Device, so DeviceLocal and DeviceRemote: GetBridgeStatus() *BridgeStatus, AddBridgeStatusChangeListener(listener) Sub
```

- **Lifecycle.** Past legacy, `DeviceLocal` builds `device.Bridge` on its provider client and rebuilds it with the client, like subprotocols (sdk/device_local_subprotocol.go:95-110), at §17.5-§17.6's call sites (sdk/device_local.go:5766, :5859, :6421). On each change it re-reads hook and routes and passes `LocalZone()` to C14's `UpgradeMux.SetLocalZone` beside `SetBlocker` (:5385; owner decision 85). That zone owns §12.9.1's DNS-SD names in each of the state's `NameZones` and answers each NODATA, so no browse leaves the tunnel; no discovery gathering, watch or advertising proxy runs in a VPN component or an app's sidecar role (owner decision 778).
- **Setup (D-SDK-32; owner decision 197).** The sidecar role's one act for its VPN component, in each network it has joined: in process on Android, over the device RPC to the iOS extension, and from `ur daemon` through the desktop app paired per §5.8 to the macOS extension or the Windows or Linux app service; never through MCP. After it the forwarding role holds everything it needs, and the app's absence stops nothing:

```text
when        each new client generation of the sidecar S (enrollment, re-enrollment, pairing; 18.5's State), and
            any run of the app 90 days or more after the last setup; after a DelegationRevoke of S's forwarding
            Delegation by any signer but S (§7.9), only when S's person confirms in the app's UI; the app hands
            the sidecar role its VPN component's Device at each start (18.5's SetForwardingDevice), and the role
            checks what is due then and at every interval after: the 90-day rotation, no live forwarding
            Delegation, a new client generation the core finds (owner decision 490)
steps       S is the sidecar role and C the VPN component; each step is idempotent (DESIGN-DETAILS.md section 4)
C0 keys     C generates, and never exports, a key set under a fresh 16-byte key_set_id in its key store's slot
            next: a forwarding key (a signing seed, §6.9), a forwarding reader key (X-Wing) and its forwarding client's
            ClientKey; it replies ForwardingKeys, their public halves, a repeat while next is unpromoted
            returning the same set
S1 sign     S records forward/<network>/setup {key_set_id, the public halves, its step} and signs its
            forwarding Delegation {pubkey, reader_xwing_public_key, forward: S, and in its device client D's
            network D as host_client_id and host_client_public_key} (§7.9's forwarding row), which supersedes
            S's earlier one; delegation_id is the SHA-256 of the Signed, whose bytes it records
S2 file     POST /network/config/delta, then wait for its position n; a 409 at the tip re-signs at the new
            pin and records again; on Community the route goes over evs/store to the store's holder, the
            log's sequencer (owner decision 816)
S3 key      PUT /gkm/delegation-keys/<delegation_id>, the reader key's object, which gkm answers 409 until its
            state holds the row (§10.6); on Community the holder's storage service, which serves gkm's routes
S4 wrap     the late DelegationWrap of the config's current generation to that key (§10.5's dwraps)
S5 mint     S mints its forwarding client F: POST /network/auth-client {source_client_id: S's client,
            admin_refused, strict_exp, forward_only, the VPN component's client public key} with S's DPoP proof,
            a repeat for the same key reusing F; F and its window clients act as S (D-ACL-3), and forward_only
            confines their tokens (§7.4, §7.8)
S6 hand off S returns ForwardingHandOff: Pending {network_id, genesis_sha256, sidecar_id, identity public key,
            forward_delegation_id}, the key_set_id, F's id and token with its strict_exp, the config repo's
            and group's ids, the Signed Delegation as filed, the AuthPin that carried it, and the zones C's
            names answer under (§12.9), the network's label's and its alias's, none before the label is known;
            no key of S
C7 check    C requires the Delegation's pubkey, reader key and, where set, host client to equal slot next's
            and this device's, its forward to name Pending's sidecar_id and its signature to verify under
            Pending's identity key, else refuses and keeps current; then it stores the token and the hand-off,
            sets Pending if legacy, and follows
C8 promote  once a state at or past that AuthPin shows the Delegation live for S, C promotes next to
            current, re-signs every live window client and deletes the old set
kill        around S2 a repeat posts the recorded bytes again and finds a copy already in the log by its id,
            since the replay row refuses a second, so one Delegation is filed; after S2 the record's step
            resumes; between C7 and C8 C keeps signing with current, which hosts admit until they apply the
            newer Delegation's entry, and with next after C8: at most one compile at each host, links failing
            closed across it and rebuilding
after       the VPN component refreshes F by its own DPoP proofs (§7.4), follows and compiles (Following) and
            signs (Signing); a forwarding client left unrefreshed 7 days, its VPN component off that long, lapses
            with no grace (D-TEAM-14), and forwarding stays pending until the app's next run mints another
```

- **Following (owner decision 197).** The forwarding role takes rule changes directly, from api on compute plans and Team and through its sidecar role on Community (community, below; owner decision 816), with one compiler and follower shared with the daemon (18.10):

```text
pushes      team hints reach the VPN component on its device client D in D's network (21842 registered for
            pushes only, D-PROTO-8; D minted acl_enforcing, Rules below), and in any other network by §6.8's
            long-poll on F, on a hosted store
follow      on a hosted store it fetches the authorization log (GET /network/config/projection?after=) with
            F's config-read token (§7.8), and on Community it takes community's pages (below); either way it
            hands each page to its posture, which applies denials at once (§17.8's forwarding
            roles); when an entry is not a denial it runs a compile off the packet path, CompileDelay (2 s)
            after it and at most one each CompileMinInterval (10 s): a rows-only ConfigLog restored from its
            store judges the entries, as api's does (§7.9); DelegationWraps open the config generations
            (§10.5); the head the base names is read with the replaying head reader every leg runs, the Apple
            extensions' included (owner decisions 317, 318, 491), its files kept on disk and read on demand
            (owner decision 815), and checked against the base, never
            compiled into rows again; and AclEngine and §17.8's compiler produce S's state, the compile
            streaming the head's bridge ledger from the component's store and reading no fold (owner decision
            473), all released afterwards; a compile is admitted by an estimate of about five times its rows'
            bytes against the host's cap and heap ceiling (18.10's memory), and one refused or deferred leaves
            the last state in force, never pending, and raises bridge_alarm; so while the app sleeps a
            revocation applies within §8.9's targets, and a new rule, grant or block at a quiet moment within
            its p99 (owner decision 558; DESIGN-DETAILS.md section 4), on a hosted store, a Community policy
            narrowing waiting for community's next pages and a revocation cutting off at once (below)
witness     while the sidecar role runs, it sends its witnessed AuthPin (§6.4) as a hint: the forwarding role
            fetches and verifies up to it, and a pin off its chain raises head_alarm through the status mirror;
            a fork the sidecar role finds, a full reader that re-compiles each base's rows, forces the
            forwarding role pending until a later witness clears it; between the app's runs its view is
            unwitnessed (§17.17)
names       beside each witness, and at once when the network's label lands or its alias is chosen, changed or
            released (§12.5), the sidecar role sends the zones the names answer under (§12.9) where they differ
            from those the component took last, on a paired desktop from the daemon's witness: the forwarding
            role keeps them with its hand-off, across its restarts, and compiles again under them, so an alias
            that retires stops answering; zones over its bound or of another form are refused, and none, or a
            hand-off that names none, leaves the ones held
community   a Community network's log and config live only in its local store, which api neither holds nor
            projects (owner decision 816), so its VPN component follows that store through its sidecar role:
            whenever the role runs (the app while open, a desktop app relaying its ur daemon's), it sends the
            component, by an additive device RPC method beside the witness hint (Mirror, below), the log
            entries past the component's pin and the head each new base names, read from its store or cache,
            which the component verifies against its anchor and compiles exactly as it does api's pages,
            trusting nothing more, and every device the island is paired with, in one page, each with the
            PairedReach it signed for this device (§7.9), which the component checks under the key its own
            row names. The role runs every 5 minutes, at once when its log applies an entry or the number of
            devices the island is paired with changes, and after a run that left a part behind, as a paired
            device that did not answer, 2 seconds later, twice as long each time up to the 5 minutes; an
            answer that states the same as the last compiles nothing. A desktop app takes its daemon's pages
            by bridge.forwarding.community (§5.8's control mode, the paired app alone), a page a call, each
            call carrying where the component stands after the page before, and waits in
            bridge.forwarding.changes for the moment the daemon's log applies an entry, so it runs then too.
            Between the role's runs the component keeps its last verified state, so a policy
            narrowing signed on another device applies at the role's next run, as owner decision 816 accepts
            for Community, while a revocation cuts off at once, the revoking device removing the revoked
            device's clients at api, which every gate then refuses (§7.10, §8.9; D-SDK-35)
```

Its posture is one state machine with §17.8's engine (D-SDK-13, D-BRIDGE-18):

```text
posture      per network, persisted in the VPN component's own store, sealed under forwarding's root key (§5.9):
             iOS and macOS, the extension's container, never the app group; Android, the VPN service's files;
             Windows and Linux, the app service's state directory
legacy       no sidecar has set up forwarding here: nil deviceBridge, today's behavior
pending      setup handed it Pending{network_id, anchor, sidecar_id, identity key}: every Network source is denied
             loopback, LAN, link-local, overlay and served-prefix destinations and every exit; the block deny
             stands; maps and hosted addresses refuse
enforcing    a state its own compile verified, and the anchored deltas after it, re-verified offline against the
             anchor and restored before the first packet on every start; {doc}: §17.6's rules; {nodoc}: owner
             decisions 50, 105 and 120's allow-all, entered only on a verified base above the persisted
             document_seen_at latch (the newest pin at which has_document was true)
stored       the anchor, the newest verified AuthPin, the signed base header and rows, the statements since,
             document_seen_at, the config generations and compiled state its last compile used, the entries
             waiting for a compile with the time each was first seen, which times the alarm and nothing else
             (owner decision 487), and a fork its sidecar role reported, every record sealed under
             forwarding's root key and the highest pin committed kept in the key store as its floor (§5.9;
             DESIGN-DETAILS.md section 4)
overlay      the denials it checked by signature and applies between compiles (§17.8's forwarding roles) move to
             the component's sealed store in the review phase, streamed and indexed with only an index and a
             cache in RAM (owner decision 366), so storage alone bounds them and the per-flow check reads the
             index; until then PostureSettings.OverlayMaxCount (4,096) bounds them, and past it a denial the
             posture verified and cannot hold makes its decision pending until a state at or past that denial
             (PostureDecision.OverlayFullThroughN), the posture following the chain and alarming malformed once
             a call: it denies rather than silently stops applying denials (owner decision 485)
transitions  legacy -> pending -> enforcing{doc|nodoc}; back to legacy only on this sidecar's own sign-out,
             a Signed SidecarRevoke whose sidecar_id and signer_id both equal Pending's sidecar_id, whose
             network is Pending's and whose signature verifies under Pending's identity key (§17.8's
             any -> legacy), which wipes the stored state and forwarding's keys; another sidecar's sign-out or
             an admin's revocation of this one lowers nothing, and a later Pending for the same network and
             anchor replaces the stored id and key and changes no state
never        an unverified projection, one that does not chain, a lower version, a state below the one in
             force or an unsigned has_document changes the posture; one that fails to verify leaves it
             unchanged and alarms; a store below the key store's floor, or at it on another chain, is a
             rolled-back copy, pending with store_rolled_back until a follow brings the pin back to the floor
             on the floor's chain
DP1          after a device's first verified state, no restart, delay or unsigned response lowers enforcement
so           an unverified projection is never read; a verified no-document state keeps owner decisions 50,
             105 and 120's allow-all
```

- **Signing (D-SDK-13, D-SDK-32).** The forwarding role signs its own links' delegations, so no link waits on the app:

```text
sign     per window client a link builds (§17.9's sign), the VPN component signs its WindowDelegation with the
         forwarding key: subject S, signer_id the forwarding Delegation's delegation_id (§6.9), not_after_ms at
         most the window client's strict_exp, which F's children inherit; on a share link, with the share's
         current BridgeShareSigner, read from the config, while its ShareCert is unexpired (§17.9); the window
         clients are F's children, so C13 seals S's client as their subject
only     the forwarding key signs nothing but S's WindowDelegations (§7.9's forwarding row); targets check
         every flow against their own state (§17.9's use), so it gains no reach S lacks
host     in D's network, the device's hosted address, maps and served prefixes run on D's sdk provider once
         C16 lands (D-SDK-3), which S's forwarding Delegation names, so senders link to D and check its key
         (§17.9's target); in any other network an app device hosts nothing
```

- **Rules.** An sdk mints its device client `acl_enforcing` (§7.7) only after its forwarding role leaves legacy, so its resident publishes `team` hints to it (§6.8) on a hosted store, a Community network's changes coming by Following's community row; earlier or older-sdk clients stay legacy until the app re-mints them (owner decision 106), its sidecar re-enrolling (18.5's State). `checkDeviceSubprotocolId` (sdk/device_local_subprotocol.go:85-93) also refuses 21842-21851 to apps.
- **Mirror.** Bridge status and forwarding's setup calls (the keys' public halves out, the hand-off in, the witness hint, the network's name zones and published labels (§12.9) and, on Community, Following's pages; owner decision 816) are additive, like network peers (sdk/device_rpc.go:6202-6232, :12100-12135, :14388), each listed in its method table (sdk/device_rpc_methods.go:18, :234): an older peer answers unlisted methods as unknown (:9-18), so `DeviceRpcVersion` stays 3 (:7677). No other sidecar-role API crosses the device RPC, and no key: forwarding's keys never leave the VPN component, and S's never enter it. A bridge status crosses it only on a change, since reading a forwarding role's posture tells the listeners nothing (§17.8's forwarding roles; owner decision 807).

### 18.7 Host services the sdk injects

**Programs (CA-120).** §18.5 lists the planned controller for T13 to T18 separately from the implemented inventory.

| Service | sdk host | Into §5.4's `SidecarHost` |
|---|---|---|
| JWT, refresh | an Api session holding only the child token (sdk/api.go:182-192), `strict_exp` for 7 days (owner decision 131); `StartJwtRefresh` at 40-50% of lifetime; refresh carries a DPoP proof from a signer sdk/sidecar.go installs (`Api.SetDpopSigner`, Go only, from the core's ClientKey), and none is sent without one | `TokenSource()`; D-CORE-8's refresher off once the signer is installed; the host's session adopts no re-minted token, since `POST /sidecar/bind` answers the generation alone and sockets reads the sidecar from a service token (§5.6, §9.8; owner decision 588, reversing owner decision 286's adoption) |
| Logout | `AddAuthLogoutEventListener` (confirmed 401, with its generation; `IsAuthLogoutCurrent` at the transition) | `Unenrolled` with a reason; `Revoked` only on a verified `SidecarRevoke` (D-SDK-14) |
| State, secrets | `StateDir` or IndexedDB; the app's `SidecarKeyStore` | `Store()`, re-sealing tokens on refresh; `KeyStore()` |
| Conditions, foreground, background windows | the app's `SetConditions` and `SetForeground` on each change, `SetForeground` at start too, a page Worker's frame reporting tab visibility, and the app's OS window calling `RunBackgroundSync` (below); daemon hosts report no foreground, and an unreported state counts as background | the search engine's sync windows and the foreground row below (D-SDK-23) |

**Network credential (I-6; owner decision 45).** Same-user agents read `.auth_state` and the extension's `chrome.storage.local` (18.3), so two releases precede §7.4's stage 2 (M3): the desktop app's keeps no network credential that another program can read, and mints device clients `admin_refused` (owner decision 1304). On the Mac, whose keychain has a store only the app reads, it seals `.auth_state` under a key there (`NewNetworkSpaceManagerWithLocalStateSealer`), and the sign-in stays in the file. On Windows and Linux, which have no such store, the sign-in is held in memory (`SessionOnlyNetworkCredential`): once the device client exists the file holds no `by_jwt`, and after each start of the app the first account page a person opens asks for a sign-in, which `NetworkSpace.KeepAccountSignIn` keeps until the app ends without signing the device out. The VPN and a set-up Bot or Burner go on without it, and there is no switch to stay signed in. A sign-in an earlier app left in the file, or in a folder no space uses any more, ends at the new app's start; one in use only once the server says that the account has a sign-in method, since a legacy guest's person could never sign in again. The extension's stops persisting `by_jwt` in `chrome.storage.local` at each of 18.3's four writes, re-authenticating where it needs one.

**Search windows (D-SDK-23, D-SDK-27).**

```text
window      iOS: a BGProcessingTaskRequest with requiresExternalPower and requiresNetworkConnectivity
            (https://developer.apple.com/documentation/backgroundtasks/bgprocessingtaskrequest), which cannot
            require an unmetered path, under the processing background mode and a permitted identifier the app
            adds (owner decision 1391; written, in no release, 2026-12-25; the released Info.plist lists only
            fetch and network.ur.update-tunnel: apple/app/URnetwork-Info.plist:17-20, :96-99), asked for only
            by a device that is in a network, at most every 6 h and for up to 8 min, and withdrawn at a
            sign-out; Android: WorkManager periodic work with
            setRequiresCharging(true) and NetworkType.UNMETERED
            (https://developer.android.com/reference/androidx/work/Constraints.Builder); each calls
            RunBackgroundSync(budget), which does 18.4's window work while the reported conditions allow it,
            asking again before each read of all (owner decision 583), stops at the budget and resumes next
            time
conditions  SetConditions(unmetered, charging, lowPower) on each change: iOS NWPathMonitor (unmetered =
            neither isExpensive nor isConstrained), UIDevice batteryState, ProcessInfo
            isLowPowerModeEnabled; Android NET_CAPABILITY_NOT_METERED, BatteryManager.isCharging,
            PowerManager.isPowerSaveMode
foreground  an app host with remote search on opens or reuses the Network contract with an own search
            indexer when a search needs it, sending §6.4's Hello with feature bit 1 (§6.11) where it finds
            no session there, and keeps no pair warm and sends no keepalive Ping (owner decision 609), its
            hourly HeadCheck round counting its own indexers among its own-device picks; a HelloResult
            within 3 s marks an indexer online for 10 min; another member's indexer is asked only once its
            notice is answered
control     a remote-mode Sidecar forwards Search, GetStatus and SetPolicy over §5.8's control channel to
            the daemon as a stream, asking for untrusted hits' text, since a person reads them (§5.8), so the
            desktop app and the extension's native host use the daemon's cache and policy; it never asks an
            indexer, its daemon holding all: GetIndexers lists none, and SetRemote and AcknowledgeIndexer
            answer refused
```

**Paired mail (v1, QD-1684, QD-1995).** The vendor's evs wake carries no sender, subject, count or message id. On wake the app calls `GetMail().Inbox().Wake` to poll the receiver for changes once and read the unread count (§18.5). A push may open the app itself, so the call first waits for the mail to be bound, within `WakeTimeout` (HOME-9). It can notify only from a fresh inbox result. A later successful call, including an online `mail.place`, cannot make an earlier cached count fresh.

**Wake pushes (owner decisions 17, 88; D-SDK-16).** Apps call `SetPushToken` at every launch, posting `{platform, token}` to `POST /sidecar/push-token`; the server keeps one per client in `sidecar_push_token`, with a revision that each change raises, projected as `tok` below in revision order (step 0, WK5). The queue and the sentinels aside, every key below sits in the client's slot `{scp_<C>}`, and no command spans two slots:

```text
{scp_<C>}live    EX 90; its publisher (§6.8) refreshes it every 30 s
{scp_<C>}tok     api's projection of sidecar_push_token's {platform, token} at the revision tokrev holds, as
                 <platform>\n<token>, which only the sender parses; absent while the row is a tombstone (no
                 token); written only by step 0's apply script
{scp_<C>}tokrev  the newest revision of C's row applied to tok, a decimal string; no TTL
{scp_<C>}ack     the highest hint stream id C's connect stack acked; EX 3600; written only while tok exists
{wakeq_<shard>}  16 streams in their own slots: {c, t, v, h, hint_millis, due_millis}, MAXLEN ~10000; the
                 writer's hash of C picks the stream, since the sender reads all 16
{tokgen_<n>}     16,384 sentinels, one per hash slot (n the least integer whose tag hashes to it), each holding
                 the run_id of the master that served the slot at its last reconcile (step 5); like tok and
                 tokrev, no TTL, so volatile-ttl never evicts them
                 (xops/main/ansible/templates/redis/redis.conf.j2:1184)
0 token    a change to C's sidecar_push_token row (a POST, an empty POST, a vendor rejection, C's removal)
           raises its rev by one in the statement that makes it, a removal leaving a tombstone (no
           platform or token) and a new row's rev starting at its insert's time in milliseconds, above any
           rev a lost row of C reached before a Postgres restore (§19.10), as rows change far less than
           once a millisecond; its writer reads t0, the TIME of the master serving {scp_<C>}, before the
           transaction, commits, then runs the apply script on {scp_<C>}: EXPIRED when that master's TIME
           is over 60 s past t0; STALE when tokrev > rev; nothing written when tokrev = rev; else SET
           tokrev and SET tok, or DEL tok for a tombstone; an EXPIRED or failed apply rereads t0 and the
           row and applies again, at most 3 times; a POST equal to the row commits nothing and applies the
           row as it stands; revisions stay far below 2^53, so the script compares them exactly
1 hint     §6.8's one EVALSHA on {scp_<C>}: HSET ver if higher; INCR n -> seq; XADD hint with seq -> h;
           return {h, tok, live}
2 enqueue  after the script, the owning service, only if tok and the topic is mail, team, evs, core or
           support (DESIGN-COMPUTE.md §28.9's, which wakes the apps as mail does), XADDs to
           {wakeq_<hash(C) mod 16>}: due now if forced or live is absent, else now + 15 s (a deferred
           check); forced: §15.6's router on a receiver miss, and POST /sidecar/wake (§6), which writes a core
           hint; an XADD error is retried 3 times within 1 s, then counted
           (urnetwork_wake_enqueue_dropped_total) and dropped, the hint state untouched
3 ack      the publisher sends each coalesced PushHint batch with connect's frame ack (18.3) and, on the ack,
           raises {scp_<C>}ack to its h
4 send     §19.4's push sender reads each stream through one consumer group, holds entries in a heap by
           due_millis and at due MGETs ack, tok and tokrev: ack >= h or no tok drops the entry; otherwise
           it wakes under §19.4's per-client coalescing (one wake per 10 s) and vendor caps, then XACKs; a
           crash before XACK redelivers through XAUTOCLAIM after 30 s idle; entries over 60 s old are dropped;
           a vendor 410 or UNREGISTERED tombstones the row only while its rev equals the tokrev read with
           that token, so it never removes a newer registration (step 0)
5 loss     taskworker's pass, every 60 s, compares each sentinel with the run_id (INFO; random per process
           start, https://github.com/redis/redis/blob/8.10.0/src/server.c initServerConfig) of the master
           CLUSTER SHARDS shows serving its slot; with no replicas, a master that comes back empty or from
           its last RDB dump, its only persistence (xops/main/ansible/templates/redis/redis.conf.j2:453,
           :1420; xops/main/ansible/REDIS.md:140-141), or that newly serves a slot leaves the sentinel
           absent or naming another run_id; each such slot is reconciled at the first pass at least 90 s
           after the pass that found it, if the same master still serves it: read t0; list the slot's tok
           and tokrev keys (CLUSTER GETKEYSINSLOT); then read its rows by sidecar_push_token.slot and apply
           each (step 0); DEL tok and tokrev of each listed client that has no row, a row being committed
           before any key of its client exists; then SET the sentinel; every apply begun before that
           master took the slot has expired by then, §19.6's chrony holding masters' clocks within 50 ms,
           and later ones are ordered by its tokrev; one master's slots take about 2 s per million tokens,
           all 16,384 about 50 s, at 20,000 writes/s, after the 90 s (FS-36: one master killed, one
           restarted from an older dump)
6 sweep    the same pass applies every row changed since 2 min before the last completed pass began, so an
           apply lost with a killed api lands within about 2 min with no app launch, and deletes each row
           24 h after its client's removal, after DELing its tok and tokrev (FS-120)
WK1  no script or MULTI spans two hash slots: a CROSSSLOT lint, and a 3-master cluster in T3
WK2  a wake-class hint to a token holder yields a vendor submission by due plus the sender's lag, unless
     the client's stack acked a stream id >= h, coalescing folds it into a later wake, a vendor cap
     applies, or the wake is lost: its enqueue dropped after step 2's retries (counted by
     urnetwork_wake_enqueue_dropped_total) or with a service killed after the script (uncounted), its
     entry older than 60 s or lost with its master, or its tok absent until step 5 reconciles the slot
WK3  losing a wake-queue entry never changes hint state
WK4  wake payloads carry a topic class and a version only (owner decision 88)
WK5  while the slot's sentinel names its serving master, tok moves only up its row's revisions: an
     apply lands only above tokrev and within 60 s of its t0, so once a change commits, tok equals the
     newest row (absent for a tombstone) as soon as that change's apply, a retry or step 6 lands, or
     step 5 reconciles a slot whose master changed, and no older token or removed one returns; until
     that reconcile, at least 90 s after the pass that found the new master, tok may hold an older or
     removed token, from an older dump or an apply begun before that master took the slot
```

- **Resync.** The app resyncs over HTTPS (§6.8), a Community store's content from its holder over `evs/store` (owner decision 816); no wake event outlives §6's hourly key (§2.8 api-6, ext-8).
- **Best effort.** Apple asks for at most two or three background pushes an hour (https://developer.apple.com/documentation/usernotifications/pushing-background-updates-to-your-app); FCM may demote silent ones (https://firebase.google.com/docs/cloud-messaging/android/message-priority).

```text
APNs  apns-push-type background, apns-priority 5   {"aps":{"content-available":1},"t":"mail","v":42}
FCM   data message, priority high                  {"data":{"t":"mail","v":"42"}}
      t: mail | team | evs | core | support (§6.8's topic with any id stripped); v: that topic's version;
      never an id; APNs's v is the stored decimal string's digits as a JSON integer, never through a float
      and with no exponent, within uint64, and FCM's stays a string
```

**What wakes a phone (owner decision 1593).** Five things beside a store's own hints: a request that this phone may answer, a mail that an agent made and that is held for the person, an answer to what they asked their team for, something that ended on another device of theirs, and news about the network's name. New mail stays as it was. The push names a class and nothing else. The phone opens its Sidecar for up to half a minute, reads what waits from the member's own storage and writes the notice itself; it answers nothing, sends no mail and starts no agent and no VPN.

**What ended** is written by the device it ended on: `ends/<sidecar id>.json` on the main ref of the member's vault, one file for each device, signed by it, read only from a device that is live. It holds ids, a reason and a time, the newest 64 of 7 days, and no name, path or text. Told are the programs whose finish the person wants to hear of, every schedule that failed or paused, and a session of theirs that worked for 2 minutes and then settled, unless they stopped it. The first is written at once, more at most once a minute, so many ends are one push. Nothing is written while the person has no other device.

**How many notices.** At most 3 for one wake; more of one kind become one that says how many. What the person was shown on this phone, in the app or by a notice, is never told again, and a notice whose request was answered elsewhere goes away.

**The person's choice.** Settings › Privacy › Notifications, on a phone: approvals (with held mail and answers), finished work, new mail, security; and quiet hours, in the phone's own time, in which notices come without a sound, except for security. These are this phone's alone. What the system has turned off says so.

- **Directory notices (D-SDK-28).** From M8 a phone leases the team directory's `q/<h>/<tgt>/` prefixes for the targets its member approves, and the notice path of each of its own pending requests (§16.11, §11.10), so a decision, a denial's included, rewrites a notice the phone leases. Their hints are `evs:<repo_id>` hints like any lease's (§6.8), so they are wake-class: a request or its decision wakes the phone under topic class `evs`, naming no directory, target or request.
- **Support wakes** (owner decision 783; DESIGN-COMPUTE.md §28.9). A wake of class `support` has the app's push handler call the sdk's `Support().Wake`, which reads the conversation at once through the core's support client and answers when that read is done, within its `WakeTimeout` (25 s), inside the window an OS gives a background push, with the notifications the read raised, from which the app composes its own words with no reply's text; on the remote backend, whose daemon holds its own push, it answers at once.
- **Community wakes** (owner decision 816). A Community store's holder sends its hints over the `evs/store` hints streams open to it and, for a client whose app is closed and whose lease is live, asks api's push sender by `POST /sidecar/hint` for the same content-free `evs:<repo_id>` hint hosted evs sends (§6.8, §11.13.1), which api enqueues by step 2 as it does evs's, so the payload stays a topic class and a version (WK4) and WK1-WK5 hold; an island a phone holds sends no hint while its app is closed, since nothing serves it then.

**Compute hosts** (owner decisions 733, 741, 768, 772; DESIGN-COMPUTE.md §6.5, §15.3). The app injects `SidecarLocalInferenceHost` (`SetLocalInferenceHost`), the local engine's seam, `SidecarSafetyClassifierHost` (`SetSafetyClassifierHost`), the reduced ONNX Runtime its safety classifier runs on, and `SidecarConnectHost` (`SetConnectHost`), the browser seam a connection's sign-in completes through.

**Storage hosts** (owner decision 816; D-SDK-34). For each export file the adapter writes a fresh `.part-<random>` name, syncs and closes it, then uses `RenameFile` at Commit to replace the destination with the whole file. Use `RemoveFile` for abandoned parts, including after interruption, so another export can resume (QD-1870). An app injects `SidecarStorageFolders` (`Storage().SetFolders`) at each start, through which Export writes and Import reads the folder the person picked: iOS opens files under the security-scoped URL a document picker returned for a folder, holding its access until the call's result and keeping its bookmark until an import's migration ends; Android creates and opens documents under a Storage Access Framework tree (`ACTION_OPEN_DOCUMENT_TREE`, `DocumentsContract`), its URI permission persisted likewise, handing the core each `ParcelFileDescriptor`'s detached descriptor; with none set, `dir` is a path the core opens, as on a daemon's host. A phone's island, its `store/<network_id>/` directory alone, goes into the phone's OS backup while `SetBackup`'s switch is on, the default (owner decision 816), which the sdk applies through a host seam, `SidecarStorageBackupHost.ApplyBackup(storeRoot, included) int32` (`Storage().SetBackupHost`), called at each start and change, the app setting iOS's exclusion and mirroring the flag for its BackupAgent (QD-1563), sealed objects only, nothing held on URnetwork's servers; every other part of the `StateDir`, `keychain.wrap` and `keychain.ur` among it, stays out, so no key enters the backup but what the platform's own keychain backup carries. iOS marks everything in its `StateDir` but the island excluded from backup, and the island too while the switch is off; its keychain's iCloud Backup copy restores only to the device it came from (https://support.apple.com/guide/security/icloud-backup-security-sec2c21e7f49/web). Android keeps the island outside `noBackupFilesDir`, which Auto Backup always leaves out and where §5.9 keeps its secrets beside AndroidKeyStore, its backup rules taking the island, and nothing else, while the switch is on, into device-to-device transfers and into Google's cloud backup only while the app's backup stays within Auto Backup's 25 MB an app, since past that the app's whole cloud backup is skipped (https://developer.android.com/identity/data/autobackup). A restored island opens once its keys are present: on the same iPhone from its keychain backup, else through the member's recovery code, whose RecoveryWraps travel in the island (§10.5); with neither it is unreadable, as the storage screen says.

**Local cloud adapters (QD-2029).** On an enrolled local Sidecar construct `NewCloudGcpAdapterOn` and `NewCloudAwsAdapterOn` with its keychain and selected `CloudSigningKeyStore`. Constructing the wizard and listing offers perform no remote operation. Only the person’s explicit sign-in or project selection opens setup. `Status` enumerates this network’s keychain alone. On request, `Resource` or `Status` may read the member’s stack record and query the VM under this device’s credential. On a daemon they are unconfirmed control-session reads. Creation, resume and management require the person’s confirmation. Missing OAuth settings, image, invite authority or live sign-in refuse the affected step. Keep the platform and release gates in place.

**Cloud hosts** (owner decision 817; D-SDK-39). The cloud wizard's sign-in runs through the app's `SidecarConnectHost` (`SetConnectHost`, above): for Google Cloud, `Open` opens the adapter’s sign-in URL for the `cloud-platform` scope, which the wizard's IAM and workload identity calls need (DESIGN-COMPUTE.md §11.3) (Android's `AuthorizationClient`, iOS's `ASWebAuthenticationSession`, a desktop's loopback), whose sensitive scope needs Google's verification of the app (§23.7), the token held in memory for the wizard alone; for AWS, `Open` opens the CloudFormation quick-create link the core builds in the system browser, where the person creates the stack in their own console. The least-privilege credential the wizard keeps afterwards is scoped to the resources it created. It may start, stop, resize and delete those VMs. It may read their serial console output, read-only and only theirs, for D-CORE-26's first-boot check that the device to admit is the one the VM started. It may also remove a revoked device from the stack’s list of trusted identities (18.5). It lives only in this device's key store: the app's `SidecarKeyStore` (18.4's Secrets), and on desktops the daemon's keychain (§5.9). It never enters a repo, the config, an export or an OS backup, a log, a reply or an MCP result, and never reaches URnetwork's servers. Its mechanism per cloud, and how it holds without a long-lived secret crossing the network, is DESIGN-COMPUTE.md §11's. On another device choose Sign in here. The sdk calls `SignInTo` for that stack. The owner decided “No sharing in v1” (QD-1670).

### 18.8 The browser sidecar (X14): the extension and ur.io pages

**Plan login (CO-54, DESIGN-COMPUTE §30.12).** On ur.io the key origin keeps a plan login only in this browser, sealed under the page Worker's keys. No page script can read the login.

```text
ur.io:     page, labeled as served code (§2.8 EX7) -> iframe https://sidecar.ur.io/v1/ (key origin)
             -> Worker: sidecar.wasm; the quick burner memory-only; from M13a beside it the engine Worker,
                keyless, for local models and the safety classifier (owner decisions 793, 794)
Chrome:    extension page -port urnetwork-sidecar-v1-> service worker (relay; mints client; alarms)
             -> offscreen document (reason WORKERS; alarms re-create it) -> Worker: sidecar.wasm (IndexedDB, WebCrypto)
Firefox:   event page -> Worker: sidecar.wasm; both unload when idle (MDN)
extension: connectNative -> `ur native-host` or the desktop app (stdio) -> the sidecar (The browser asks the computer)
carrier:   first HTTPS-only: §6 long-poll, §10, §11 (config repo too) | wss H1 + in-band protocol.Auth (§4 C4),
             from M13a for ur.io's page Worker (owner decision 794), the extension's Worker Later
store:     hosted: §10 and §11 over HTTPS | local (Community, Pro): an island in browser storage, or the network store
             over C4's evs/store socket, so from M13a (owner decision 816; D-SOCK-18; Islands, below)
```

**The browser asks the computer** (owner decision 1593). The extension fills passwords, codes, new addresses and passkeys from Burner, from the app or `ur` on the same computer.

- **Who answers.** The browser starts a small host for the extension: `ur native-host`, the desktop app's own program on Windows and Linux, or the Mac app's. The manifests name three extension ids, the ones of Chrome's, Edge's and Firefox's stores (`nativehost/ids.json`), and no wildcard. The daemon writes them at each start for the browsers that the person has; the Mac app writes its own. A Flatpak can't be reached, and its page says so. The host keeps nothing, relays only its own list of calls, and takes the extension's id from the browser, never from the message.
- **One pairing for each browser profile.** The extension asks and shows a six-digit number; the app, or `ur burner browsers`, shows the same number and the browser's name. The person allows it with the computer's unlock. An asking ends after 5 minutes; 3 may wait, 32 may be paired. The id that the extension keeps is no secret: it works only from that extension in that browser. The person ends a pairing in the app, in `ur` or in the extension.
- **What a page gets.** The list of its own site's logins, titles and user names alone, takes no unlock. Each password, one-time code, passkey sign-in, new passkey and new address takes one, whose prompt names the site, the account and the browser, and which ends when the page goes. The site is what the browser itself says the page is: https alone, no port, the top page or a frame of the same origin, never a frame of another site. The rules are the vault's own (§15.8), the same package as Android's and Apple's.
- **Approval keys stay out of it, on every device (owner decision 1624).** A passkey of ur.io's, or of a name under it, proves that a person approved, apart from what asked, and it stays with the device's own unlock. So Burner neither makes, lists nor uses one: the vault refuses it (`mailPasskeyCheckRpId`), and the copy that a phone fills from leaves it out (`fill.Approves`). In a computer's browser and for Windows the system's own passkeys take the request, and the person sees nothing of Burner's there. Android doesn't list Burner among the places for it. On iPhone, iPad and Mac the person can pick Burner all the same, and its page says, without an unlock: "This is your approval key for ur.io. It stays with this device's own unlock, so Burner doesn't save or use it. Go back and choose another option." Passwords that are kept for ur.io fill as those of any site.
- **A user name alone** is filled without an unlock, on the person's press: it is in the list already. That is what a sign-in in two steps needs.
- **What the extension sees and keeps.** It has no right on any site until the person turns Burner on in its popup, which asks the browser for native messaging and for the pages. It then looks for sign-in fields, and sends nothing of a page but its origin and, where the page asks for a passkey, that request. It keeps the pairing's id and nothing else. Its panel is closed to the page's scripts and fills only on a press that the browser says is the person's. A person who doesn't turn it on sees nothing new.
- **Passkeys.** A page that asks for one gets Burner's where the person picks it, else the browser's own: for a site that takes no ES256, for a press on "Use the browser's", and wherever Burner can't answer. The request is made again there unchanged.
- **Agents.** A session of an agent's, a container, and a browser that a harness started get no answer: the daemon looks at who started the host.
- **Windows' host.** `URnetwork.exe` is itself the program that a browser starts for the extension: with the host's argument it opens no window and writes no log, and it starts the app outside of the browser's job where the extension asks for that.
- **Its calls** on the daemon are `mail.browser.*` for the native host and `mail.browsers*` for the person's app and `ur` (§5.8). The unlock has six purposes more: `fill_password`, `fill_code`, `fill_passkey`, `fill_passkey_new`, `fill_address` and `browser_pair`.

The page Worker and the extension beside that:

- **Phasing (owner decisions 15, 26, 76, 794, 820).** HTTPS-only needs neither C4 nor C17, so the page Worker, on 18.10's `sidecar_http` leg, serves ur.io/app from RS1 (M4) and the team console from RS2 (M6), for compute plans and Team: a Community network's store, and Pro's without a compute plan, is held on its devices, which only C4's sockets reach, or in the browser itself, so the page Worker and the quick burner serve Community from M13a (owner decision 816). In the release being built, a phone and a browser hold their own store on the free plan too, so M8 and M13a here give the order of the work, not what the release may leave out (owner decision 1148; built, in no released app, 2026-12-26; 18.17 lists what is missing). From M13a ur.io works fully like the apps (owner decision 794): its page Worker, a full member device (identity, below), runs the apps' Harness, its runs recorded in EVS (DESIGN-COMPUTE.md §7.5, §7.7), and reaches over C4, with the full connect client on 18.10's `sidecar_page` leg, both brought forward to M13a for it, what the apps reach beyond URnetwork's own hosts, its tools and direct providers and, from M14, its attach to the person's remote harnesses; URnetwork's own hosts, evs, the api and the broker, it reaches over HTTPS. Its local models run in the browser itself, in the engine Worker (key origin, below; owner decision 793). The extension's Worker stays Later.
- **Uploads (owner decision 815).** Go's js/wasm HTTP transport, which sends through the browser's fetch, reads a request's whole body into memory before it sends it, so each upload a Worker makes holds its body in the Worker's heap however §11.13's upload streams it: a segment up to 8 MiB, a path-map part up to about 7 MiB and a push part up to 1 MiB. A Worker therefore runs one upload of each kind at a time, `UploadConcurrency`, `MapUploadCount` and `PartConcurrency` each 1, about 16 MiB at worst within its heap budget (18.4); a gate across kinds waits for a Worker heap measurement that calls for one (§11.11). ur.io's page Worker hands a body of known length to the browser in 64 KiB pieces instead, into a buffer of the browser's own that is freed with the upload, so its heap holds one piece: read by Go's transport, an 8 MiB segment took nearly three times its size. One upload of each kind at a time stays. A Community Worker's pushes go to its own island or over C4's socket to the holder, where Go's own HTTP transport, dialing that socket, streams them (owner decision 816).
- **Carrier.** C4's `GOOS=js` WebSocket carrier, templated on sdk/device_rpc_platform_js.go, needs the server to admit `chrome-extension://` ids, the `moz-extension:` scheme (per-install UUID origins, https://bugzilla.mozilla.org/show_bug.cgi?id=1372288) and the key origin `https://sidecar.ur.io`, safe since auth is a bearer frame. At M13a, for ur.io's page Worker, the platform admits the key origin's Origin; the extensions' ids and scheme come with the extension's Worker (owner decision 794). Where the socket is refused the page works over its requests, hearing what moved from `versions` while a tab is visible (§6.8's pages in place of hints).
- **Identity (owner decisions 112, 114, 126, 144, 794).** Each Worker but the quick burner is an untagged member device, admitted per §5.6 with the member's consent (§8.5) and counted in `config_admissions` (§20.4). Until M13a the page Worker reads records, receipts and the config's names, tags, groups and policy (owner decisions 46, 67), a hosted network's alone, as it reaches no local store (owner decision 816); it is admitted `read_only` (§7.9), so every verifier refuses what it signs but its sign-out `SidecarRevoke`, its own ReaderKeys under its r scopes (§10.6), read receipts and, from §4.6's C4, HeadCheck replies, and it is never approval-capable (§16.6) or a key deliverer; without C4 it runs no HeadCheck, so a page's view is unwitnessed and shows no `witnessed_at` (§7.9's read_only row). From M13a ur.io's page Worker is a full member device, as an app is (owner decision 794): admitted without `read_only`, it is approval-capable (§16.6) and a config signer, signs admissions, consent and config and counts toward k of n, and writes and deposits where the apps do, owner decision 704 no longer binding it; approvals and admissions reach it through §16.6's channels while a page of its member is open, and it runs HeadCheck over C4. The extension's service worker, or on ur.io the key origin by its sign-in hand-off (owner decision 219), mints one `admin_refused`, `strict_exp` top-level client declaring no egress (§20.8), re-minted under its `sidecar_id` after expiry (§5.5); the Worker gets only its token, listens for nothing but its network's mail on ur.io (owner decision 1150; built, in no released app, 2026-12-26), and serves only its own pages. While a page of ur.io/app is open, its Worker is to keep this browser's member keys in memory, also when nobody is at the computer: there is no idle lock, since mail arrives only while the page is open (§15.6). Closing the page, signing out or being removed from the network ends it. `nativeMessaging`, which warns of "cooperating native applications", stays optional (Firefox 87+, https://bugzil.la/1630415).
- **Key origin (D-SDK-18).** ur.io pages frame it and message it by exact origin:

```text
pages       https://ur.io/app, the console and the quick tools render views and hold no sidecar key, sidecar
            token or wrapped secret, though ur.io's account panel keeps a network byJwt in localStorage while a
            member is signed in on that browser, with which a page calls /auth/code-create for the key
            origin's sign-in and hands it the one-time code (owner decision 219), and which its hello gives the
            frame (person, below); the team console shows the
            directory, and the drops of the repos it reads with their states and the device command; it files
            no request or decision and never dry-runs, signs or cancels a drop (read_only, admin_refused;
            D-SDK-29); from M13a, when the page Worker holds the member's whole authority, every ur.io page
            that frames the key origin loads no third-party script, Cloudflare's script injection, analytics
            and challenge scripts being off on those paths, and serves a CSP of its own with no inline or
            third-party script (owner decision 794)
key origin  https://sidecar.ur.io/v1/, served direct from the lb, never through Cloudflare, which terminates
            https://ur.io (§2.8 EX7, §19.5's W10; owner decision 211), serves only a promoted build's loader
            and sidecar.wasm and, from M13a, the web engine's scripts, its adapter and WASM builds and ONNX
            Runtime Web's, under /v1/engine/<version>/ (owner decisions 793, 794), all listed in the
            release's signed SHA256SUMS (§4.10), the loader pinning sidecar.wasm's SHA-256 and checking it
            before instantiating, as it pins each engine WASM build's, which the adapter checks before the
            engine instantiates it: signed means listed in those sums,
            so anyone can compare the served bytes, and no browser verifies them on load, so EX7 stands
            (owner decision 221); its CSP is exactly default-src 'none'; script-src 'self'
            'wasm-unsafe-eval'; connect-src 'self' <18.9's hosts>, from M13a also the broker's
            https://compute.bringyour.com and C4's WebSocket host, which the page Worker's Harness and its
            tools reach (owner decision 794), and, once it receives mail (§15.6; owner decision 1150; not
            built, 2026-12-24), the apps' three DNS resolvers by name, https://cloudflare-dns.com,
            https://dns10.quad9.net and https://doh.dns.sb; frame-ancestors https://ur.io, worker-src
            falling back to script-src; beside the build it serves ur.io's own files of the signed compute
            policy and its released tickets, at ur.io's path for them, https://sidecar.ur.io/compute/policy/v1,
            the one place that connect-src lets the page Worker fetch them from (DESIGN-COMPUTE.md §5.4;
            settled for the build, 2026-12-25): data no browser runs, sent as application/octet-stream with
            nosniff, trusted by its signature and never by the origin; and its framing rests on that
            frame-ancestors alone: the lb sends it
            no X-Frame-Options, warp's services.yml listing it among the exact hosts the lb sends none for,
            checked as no_access_log's are, while every other host keeps SAMEORIGIN (owner decision 486); its
            Worker holds IndexedDB, the non-extractable WebCrypto root key and its token
engine      from M13a (owner decisions 793, 794): the engine Worker, a classic dedicated Worker of the key
            origin, which the key-origin document starts beside the page Worker while a local model is
            loaded and, for the safety classifier's ONNX Runtime Web, in any browser ur.io runs in; it holds
            no key, token or record, opens none of the sidecar's IndexedDB databases and takes only model
            files and requests over a MessagePort the frame hands the page Worker, which serves
            SidecarLocalInferenceHost and SidecarSafetyClassifierHost on the js leg through it; its script
            is served with a CSP of its own, which a Worker follows in place of its creator's, exactly
            default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'
            https://api.bringyour.com, for the api's model routes alone, so it reaches nothing but the key
            origin and the api; one runs a browser, under the Web Lock ur-engine
            (DESIGN-COMPUTE.md §6.5, §27.5)
sockets     the page Worker's sockets component lets through exactly SidecarSocketSettings.Names (owner decisions
            1150, 1440; D-SOCK-18): it listens for smtp/25/mx and dials ur/smtpedge and evs/store. Every other
            listen and dial is refused
words       a person's word on another device's store, and the quick burner's decision on a request, are given in
            the key origin's sheet, which names the device, the number and what it opens; the Worker refuses both
            from the page (owner decision 1441)
sign-in     the hand-off from the ur.io session (owner decision 219): the page calls /auth/code-create and
            posts the one-time code; the key origin runs /auth/code-login, mints the page Worker's client with
            POST /network/auth-client and drops the network token, and re-mints the same way under its
            sidecar_id after a lapse
person      a team is one network of several people, who may share a browser, and the page is not trusted to say
            who is there: its hello carries the page's own network token, the frame gives it to the api
            (GET /account/networks), and only once the api has accepted it does the frame take the network and
            the member from its claims (member_id, or user_id where the token names no member, as a personal
            network's does); the token stays in the frame and reaches neither the Worker nor storage; the
            sign-in's session and client token must name the same member (owner decision 219); a frame serves
            one person: of two sign-ins under way at once, the first that the api answers for opens, and the
            other is refused with the reads sent after it; at pagehide the frame ends its Worker and forgets the
            person, and a page that the back button brings back says hello again
messages    postMessage, accepted only when event.origin is exactly https://ur.io in production (per-env
            lists; never localhost or http:); requests name an operation (hello, sign-in, list, read view, record
            view, directory view, drop states, search, search more, search cancel, search status, search
            policy, from M13a storage status, storage caps, export, import, migrations and a migration's
            start, answer, pause and resume, and the person's word, same or different, on a store found on
            another device, named by its number alone, from a member's page and from a quick burner's (owner
            decision 816), the files' find, card, mentions, open,
            status, draft, save, discard, leave, export and disclose (DESIGN-COMPUTE.md §39.20), sign-out); a
            file's text travels beside the request's JSON and an exported file's bytes come back as a Blob,
            only after the person's Share or Export; replies carry plaintext views
            only, search hits as display fields and states, and an export's sealed files, which the page writes
            (Islands, below); GetSecret's strings never leave the Worker
private     from M13a the frame's document draws one thing, ur's own dialog for a human-only input
input       (DESIGN-COMPUTE.md §37.15), over the ur.io page while one is open: no message from the page reaches
            it, what is typed goes to the frame's own Worker alone and never over the channel, and the page
            hears only that a dialog is open and the presence ceremony to run
storage     one IndexedDB database per person of a network, urnetwork-sidecar-v1-<instance>, <instance> being
            §5.9's name of that member in that network, as in the apps, each its own sidecar instance with its
            own instance document and WebCrypto root key, so two people's page Workers share nothing and the
            instance row's Web Lock covers everything a Worker writes (owner decision 217); a database that an
            earlier build named by the network alone, urnetwork-sidecar-v1-<network_id>, opens only for the
            member whom its own stored client token names, and stays closed and unchanged for anyone else;
            same-site with ur.io, so first-party there and kept (§22.9's reload test checks it); Safari also
            keeps it apart by the page's origin, so a window of the key origin's own finds none of it, reads no
            storage and only shows what the frame draws in it (below), and a second page origin would be a
            second browser device; in a frame its indexedDB.databases() lists nothing, so nothing asks that;
            the search cache is its own IndexedDB store, written only by the lock holder (D-SDK-24); a browser
            clears an origin's storage bucket in its entirety (https://storage.spec.whatwg.org/, §7), every
            network's keychain and token with the cache: under storage pressure unless the bucket is
            persistent, and in Safari after seven days of Safari use without user interaction on the site,
            Home Screen web apps keeping their own count
            (https://webkit.org/blog/10218/full-third-party-cookie-blocking-and-more/); so the frame calls
            navigator.storage.persist(), which Safari grants by heuristics such as a Home Screen web app
            (https://webkit.org/blog/14403/updates-to-storage-policy/, 2023-08-10), and the page tells the
            person what an eviction costs: the next Worker enrolls anew (admission, below); Chromium grants
            persistence only to a top-level origin, so there the framed key origin's call answers false and
            its storage stays best-effort, and the frame still calls it, since Safari and Firefox may grant
            it, the apps and ur.io showing a browser device as one whose keys its browser may clear
            (owner decision 794); from M13a the browser's model files sit apart, in the origin private file
            system, in a storage bucket of their own, ur-models, best-effort and never persisted, wherever
            navigator.storageBuckets exists (Chromium 122+), so evicting them leaves the default bucket's
            keychain and token, Firefox and Safari keeping them in the default bucket
            (owner decision 793); a Community island is the store's place names (§11.13.1) as files in the
            origin private file system (https://fs.spec.whatwg.org/), under store/<network_id>/ in the default
            bucket beside the IndexedDB databases, read and written through a Worker's sync access handles by
            one Worker at a time, so an eviction, or somebody who clears the site's data, takes the
            island with the keys that open it (not built; Islands, below; owner decision 816)
instance    one Worker per person of a network (§22.9's two-tab case), as §5.8's flock keeps one daemon: a
            Worker opens a person's state only while it holds the Web Lock
            urnetwork-sidecar-<network_id>-<member_id> (exclusive, scoped like IndexedDB to the storage
            bucket: https://w3c.github.io/web-locks/), so only the
            holder loads the keychain and token, refreshes and writes; every other Worker
            loads no state and relays its page's requests, and the views back, over a BroadcastChannel of
            that name; the lock frees with the holder's Worker (its tab closed, reloaded, crashed or
            discarded), and the next waiter reloads from IndexedDB, relayed requests retrying; Chrome 133+
            does not freeze a tab whose lock blocks another
            (https://developer.chrome.com/blog/freezing-on-energy-saver, 2025-01-20); the frame refuses to
            start without locks (before Chrome 69, Firefox 96, Safari 15.4), while a SharedWorker would need
            Chrome 148 on Android (https://github.com/mdn/browser-compat-data, 2026-11-05); quick burners,
            memory-only, take none
tls         a browser negotiates its own TLS, which a page cannot see, so the lb adds Sidecar-Tls-Group, the
            group of the connection it ended, to each answer of a host the Worker calls, and the Worker signs,
            seals and opens nothing until it has read X25519MLKEM768 there, asking the person to update the
            browser otherwise (owner decision 821's answer 4; D-PROTO-29)
process     same-site framing lets Chrome place ur.io's page and the key origin's Workers in one renderer
            process, so a renderer exploit delivered by ur.io's own script could reach the Workers' memory,
            from M13a the member's whole authority; the key origin stays same-site at launch, every page that
            frames it loading no third-party script (pages, above), and a key origin on a registrable domain
            of its own is weighed again if such an exploit is seen in the wild (owner decision 794)
extension   (Later) its Worker accepts only its own extension pages' ports, never a content-script relay,
            and takes the same lock
admission   a page Worker or quick burner needs a consented device of its member online to admit it (§5.6),
            and the quick burner also to sign its EvsShare; with self_admit off, an admin admits a page
            Worker, which stays parked in owner-bound repos until OwnerConfirm; a Worker enrolling after an
            eviction is a new sidecar_id, adding a config_admissions entry (§20.4), and on Community joins the
            network store where one exists (§7.9's join row), else starts an empty island, the evicted
            island's content gone but for an export (owner decision 816); the device
            admitting it, an admin's included, and the member's consented device revoke the member's stale
            page Workers as §7.10's stale row says (D-TEAM-29), so evictions pile up only as that row bounds,
            and from 90% of the cap admins' devices list the rest to revoke (§7.10's cleanup); from M13a, the
            page Worker a full member device, a page that finds its keys gone enrolls anew as a new device
            and the person revokes the old browser device from any member device, whose list shows its last
            activity, so evictions pile up for 90 days at most (§7.10's
            stale row), and an evicted browser device keeps its k-of-n seat until it is revoked, so a network
            should not count on one to reach a quorum (owner decision 794)
keys        each page Worker holds deliveries of each repo it reads, read_only until M13a (owner decision
            794); sign-out revokes it, and one that signed no ReaderKey for 90 days goes by §7.10's stale row
disclosed   script running in https://ur.io (served code, Cloudflare's altered page script, an XSS, an
            extension with page access) can request views while it runs, never the Worker's key or token, so
            that access ends with it; it can also take the account panel's network byJwt from localStorage
            while a member is signed in on that browser, and the sign-in hand-off's one-time code as it
            crosses the page, which reaches network-credential routes, but a client
            minted with it gets no admission, key or plaintext without a consented device (§5.6, §7.9; §2.4,
            §2.10); until §4.6's C4, which ur.io's page Worker takes at M13a, a page's view is unwitnessed,
            since its Worker runs no HeadCheck; from M13a whoever controls what the key origin serves can act
            as the member while a page is open (§2.8's EX7; owner decision 794)
```

**The key origin's own sheets (owner decisions 794, 1437, 1441 and 1449; DESIGN-UI.md D-UI-59 and D-UI-60).** What ur.io's page must not have, or must not put its own words on, the key origin's document shows and takes itself: a sheet that the page asks for by its name and with ids alone (`sheet_show`; loader.js's `guardedSheets`), and of whose end it hears one word. The sheet's view controller is `frame_only` in sdk's js/page_views.json: the page can neither open it nor read it, and its passkey, its snapshots and its id stay in the key origin.

**What a sheet says of an act (decision 1463).** ur.io's page isn't trusted, so it could show one change and have another signed. For every act that gives somebody access, a role or money, or that puts words into the agents' mouths, the sheet therefore names who, what and how much, and nothing in it comes from the page or points to it.

- **Where the lines come from.** The act itself makes them in the Worker's core, from the values that it writes, or from the statements of the network's log that it has signed (harness_save_facts.go). A person stands there by the address that the signed policy has, else by their member id with a warning; a rule by its source, its target and its end; a changed policy by its changed lines; and what agents follow by its whole text.
- **A device whose files go with it.** Removing one that was lost before its storage moved leaves files that nobody can open any more (decision 1439). In a browser that removal always asks for the passkey, also where the log wants none, and the sheet names the device and counts the projects, the vaults and the rest that are lost, as the removal's own plan reads them in the log.
- **A device that somebody else may have used.** Its removal says that what the device did no longer counts, and from when, by the log's own time of that entry. The keys that go with it have lines of their own.
- **Who still has to sign.** Where one signature isn't enough, the sheet says how many it takes, and that an Owner's is still missing. A change of the roles that also changes how many admins must sign says from how many to how many.
- **What binds them.** They are kept under the SHA-256 of the very bytes that the passkey signs, and reach the key origin with that ceremony. The lines of one act can't stand over another's.
- **Without them nobody is asked.** The Worker and the key origin refuse every act that has none: a save, a statement of the network's log, or a request of this browser's own that the key approves. The core refuses a save by itself too, and loader.js's `saveFacts` lists the lines that each kind of save has to bring, so a new kind can't forget them. Only the unlock before a sheet of the key origin's own and what the person typed there need none.
- **An approval** says the same from the card that the Worker holds, in the person's language: what is asked, what approving does, what to notice, and each line of it; for access, to what, how much, for whom and what it takes the place of; for a calendar, each event that is let through, with what stood there. An end stands as a day and time in the person's own zone and as a length from now, "30 days". The core's English text, which is what is signed, stands last, under a label that says so. A yes isn't asked for where a part of the card doesn't read, where it has no lines, or where an end is neither a time to come nor "no end" (loader.js's `checkedAsk`). A no always is.
- **Others' words.** Names and texts stand as text. Control characters and marks of direction are written out, and a name that is too long is cut with a line that says how much is missing. A line or a word that the sheet has no text for is shown under the core's own name.
- **Long texts** stand whole, and the button to confirm waits until their end was on the screen.

```
who frames it       https://ur.io alone (frame-ancestors, above), and the frame answers that origin alone
under a cover       Chromium tells a frame whether the person sees all of it (IntersectionObserver's isVisible): while
                    something of the page lies over the sheet, cuts it, fades it or shrinks it, no button answers and a
                    secret is taken out of the document. Nor does a button answer in the first second after what stands
                    there changed or was uncovered, to a script's click, or, for one that decides for the person, before
                    the end of the sheet was on the screen
other browsers      Safari and Firefox don't tell a frame that, so there the sheet stands in a window of the key origin's
                    own, on which no page can draw. The press that opens it is all that a page could steal
the passkey         asked for in the sheet, beside its words (16.6's key origin row), and where a browser doesn't let the
                    frame ask, in the window of the key origin's own. ur.io's page has no part in it: its Worker takes the
                    making, the answer and the end of a passkey, and an approval's decision, from the key origin's document
                    alone (worker.js's documentOperations), and a page that asks for one is refused with a line in the
                    browser's log
an act of the page  something pressed on ur.io's own screens that needs the passkey has a sheet too, which the key origin
                    lays by itself: what every agent of the person or the network follows from then on, or, for an act that
                    is no save, what it signs, by kind and by the name in the signed statement. One sheet at a time; the
                    next waits. An approval shows the card as the Worker has it, not as the page drew it. The page
                    may refuse a request by itself. Refusing a new device takes the person's press in the sheet, which
                    names the device, since it leaves the network's list for everybody, and asks for no passkey, since it
                    gives nobody anything (decision 1476). Dismissing a warning (a new device's alarm, a recovery) takes
                    the press too, so that no page hides one. A page that doesn't show the sheet within ten seconds has
                    the act end unsigned
a recovery          its alarms are decided on ur.io as on any app, by whom §7.9 lets, and a person who may not stop one is
                    offered nothing. Stopping one takes the passkey where the log asks for it and none in a browser that
                    holds none, since stopping protects. Letting one on, by the signature under the new device's admission
                    or by putting the alarm away, takes the passkey always: a browser without one can only stop it. The
                    sheet says whose recovery it is, since when, from when its device gets in, and what becomes of it if
                    nobody does anything (sidecar's page_approval_recovery.go)
a copied secret     taken off the clipboard a minute later. Firefox and Safari let no page write there without a press, so
                    there the sheet says that the copy is still there, and the next press in it takes it off. A sheet that
                    nobody touches for two minutes ends; with a copy still to be taken off, all it showed goes, its view
                    controller and the unlock with it, and that one sentence stays until the press
making a passkey    always in a window of the key origin's own. The new key is used once there before it counts, and a key
                    that this browser had confirms the new one
its own window      ends with the frame: once ur.io's page takes the frame away, leaves or reloads, what stands in the window
                    is taken out and the window closes
the unlock          before each look at a secret, as the apps ask for the device's: the passkey this browser holds for
                    its device, over "urnetwork-sidecar-v1/key-origin-unlock" || 0x00 || 32 random bytes of the Worker's,
                    used once (KeyOriginUnlockBytes). The Worker takes it from the key origin's document alone, ur.io's
                    page never being asked for it, and it is no signature of anything: no purpose begins that way. It
                    needs the browser's approval key; without one the sheet says how to get it, and shows nothing
a copied secret     off the clipboard after a minute while the sheet stands and has the focus, as in the apps; it says
                    that somebody who closes it sooner clears the clipboard themselves
a typed secret      a provider's key (DESIGN-COMPUTE.md §56) has its field in its own sheet alone. On the person's press it
                    leaves as bytes beside the request, never in its JSON: the document's bytes go with the message, and
                    the Worker's and the program's are overwritten once the view controller has its own. No action of
                    the page takes bytes (sdk's js/gen_views.go). The text of a browser's field can't be overwritten,
                    only let go of, which the press does, and whatever hides or covers the sheet
a save in a sheet   what a sheet saves is confirmed apart: the core's own lines of that save stand over the sheet, and a
                    press on them opens the prompt. Leaving them saves nothing, and the sheet goes on with what it had.
                    A key with its models and its limit takes the passkey once, as does a change that lets agents do
                    more with one; a lower limit or fewer models take none
an SSH key          the person's key for git hosts (DESIGN-COMPUTE.md §57) is made in the sheet, which stands first, or
                    picked as a file or pasted there with its passphrase, under the rule of a typed secret. A file of
                    more than 64 KiB is not read at all. The key's kind and strength are checked before it is sealed; a
                    key without a passphrase is taken, with one sentence of advice. After a wrong passphrase the picked
                    key stays for another try; the passphrase is never kept. The host that the sheet names is a hint of
                    the page's, and the sheet says so. Where no other device of the person's has the key, the sheet says
                    before it saves that clearing this browser's data loses it
left alone          it goes after two minutes, and what it shows as soon as its tab is hidden
```

*Known limit: what script in ur.io's page can still do.* It can draw a sheet of its own that looks like the key origin's and ask for a password, a provider's key or an SSH key; what a person types or picks there it has, and no frame can prevent that. So "Make a key" stands first and larger than bringing one's own, and nothing of ours on ur.io asks for a secret without the person's press. It can also ask for sheets again and again, close them, name a wrong host or a wrong login, and keep a sheet from showing. It can't read a real sheet, press in it, take what is typed there or its passkey's proof, make it save something other than its lines say, or get back a key, a password or a code that was saved: no reply to the page has a field for one, and the page's program checks that when it is built (`frame_only`, sdk's js/gen_views.go).

Known limits. No frame can stop a page of ur.io's that somebody else has changed from drawing a sheet of its own that looks like this one: it can ask the person to type or paste a secret there, a password they just copied included, open a real sheet for another login than the one pressed (the sheet names the site and the name itself), or open none. So a sheet makes a key before it asks for one, and the page never asks for a secret itself. What such a page still can't get: what a sheet shows or takes, the unlock or an approval without the person's passkey beside the key origin's own words, or a press on a sheet it covers. A fault of the browser that lets a page read its whole process is §2.10's row on the renderer, not this one's.

**The script policy of /app (owner decision 1239; not joined yet, 2026-12-24).** It is the policy that owner decision 794 asks for, for the pages that hold the frame. Apple's sign-in works there without Apple's own script. Until it stands, the pages for members stay off.

**Other pages' windows (owner decision 1262; not joined yet, 2026-12-24).** ur.io/app sends `Cross-Origin-Opener-Policy: same-origin-allow-popups`, so no other page can reach into an /app window. It joins only once every sign-in, paying, the extension and links into /app were tried in a browser with it.

- **Islands (owner decision 816; D-SDK-36).** From M13a, when ur.io's page Worker is a full member device, a Community network with no store indexer gives it an island of its own, the storage service's local backend over the origin private file system (storage, above), and one with a store indexer has it reach the network store over C4's `evs/store` socket (D-SOCK-18), its sockets component answering every other dial and every listen but its mail's unavailable, keeping the cache, 2 GiB by `Storage.CacheByteCount` (18.4), where its mirror is, in its IndexedDB database; before M13a an HTTPS-only Worker reaches no Community store. The page of a full member device makes its island's Genesis at first use (§7.9's Bootstrap) in its own browser's store and nowhere else: never at api, never in a store another device holds, and never as a quick burner or a page without member operations, which hold no island. Its member has no vault then, so the first session it starts makes one (§11.12) before it claims the run there (DESIGN-COMPUTE.md §24.7), as on any device that is its member's first and files a vault by itself. Where the network has a store on another device, the browser stands on its own island until the person joins it to that store, as any device does (§11.13.1): its storage screen shows the store it found by number, and a quick burner, which holds no island, shows it while it waits. The browser's disk keeps `StorageFs`'s contract but for a directory's sync, which no browser offers: a name is as durable as the browser makes its own record of it, and one lost to a power cut reads as a write that never landed. A name missing under a store the browser cleared is an error, never a missing object, so nothing the browser took reads as deleted. A browser without `createSyncAccessHandle` or `move`, or one that gives a page no files of its own, as some do in a private window, holds no island and says so: while it waits its `admission_status` carries `no_island`, for that cause alone and never for a full disk, and the page asks the person for another browser in place of an approval that could not let it in, unless a store on another device was found, which it may still join. The store's own jobs run there as on any device's island (§11.13.1); what they spool goes to the Worker's memory, since a browser has no temporary directory. An evacuation run takes no further minute once it spooled 32 MiB of records, and what it leaves waits for the next; a path map's part is at most 8 MiB; an epoch copy's index grows with the repo's paths and has no bound of its own there. An island's room is the smaller of its cap and what `navigator.storage.estimate()` leaves the origin, at which the service refuses as at its cap, and the browser may clear it whole, under storage pressure or by Safari's seven-day rule (storage, above), so `Status` reports it `Clearable` and the storage screen says that this browser holds the data and may clear it, whether `navigator.storage.persisted()` granted persistence, and that an export or a store indexer keeps a copy, ur.io saying the same wherever the browser device is listed. No export can be brought back yet (§11.13.1), so none is called a backup. Somebody who clears the site's data removes the island and the keys that open it together. A browser can make a file's bytes durable but has no call that does so for its name. So a store whose tab or browser is killed keeps every write it answered, while after a power cut the names written in the last moments may be missing. Export streams the island's sealed files from the frame to the page over a `MessagePort`; the page writes them into a folder by `showDirectoryPicker()` where the browser has it (Chromium), else downloads them as tar parts of at most 256 MiB, each staged in the origin private file system and deleted once saved, so an export needs at most one part's room beside the island; Import reads a folder the person picks (`<input webkitdirectory>`) or those parts, whose files are the folder's, as `ur storage import` reads them once unpacked. Until the key origin has a dialog of its own for the member's 12 words, the page checks an export and imports none, and says so: a restored store opens with those words alone (§11.13.1), they outlast every page and every device, and they are never typed into the page or sent through it. The page sees only sealed bytes, as evs does. A move into another store (11.13.1; D-SDK-33) runs in the open page as an app's does, stops with it, and goes on from its record once the person continues it; a settings merge's review stays with a device's app or `ur`. The extension's own Worker (Later) takes the same rule in its origin. **Not built (2026-12-23), and one point is open.** An island is sealed under its network's keys, so it can stay one per network. But the instance row's lock is one person's, and two members in one browser each have a Worker that holds one, so the island's writes need a lock of the network's own.
- **Quick burner (Q-SDK-4).** An ephemeral sidecar: a memory-only keychain (§5.6) on an `ephemeral` client (§7.7), never a genesis signer, reading the member's mailbox by ReaderWraps through an `EvsShare` (§8.8, §15.7) that the consented device admitting it signs, and reaped 30-36 min after its last poll (the lease below, §7.10); with no consented device of its member online, the page waits. It searches the mailbox's two buckets in memory only and never fetches all. It runs no mail client, so its search reads the shared mailbox's own flags (§15.7) for itself, and passes over a message the mailbox only refers to in a group's repo, which its share does not open. That search reads the mailbox's index alone (§16.10's receipts), and an index is written in storage format 2 (§11.14): while a mailbox's index isn't whole, the search says what it left out, and the page still opens each message. On Community the mailbox lives in a local store, so a quick burner reaches it only over C4's `evs/store`, from M13a (D-SOCK-18), while its holder is online (owner decision 816). It then has the page's client generation and that one dial, no engine, no disk, no island and no other page operation; it checks the holder's heads against its witness as any follower does (§4.6; I-16). While it waits it shows the stores it found, each by its safety number, which the device that admits the burner shows too, and never the holder's identity; the person's word on one, the same or different, chooses the store to follow and grants nothing, since the burner is still admitted and the mailbox still shared by that device's signature. A page that finds no holder online shows no store and goes on waiting.
- **Lease (D-SDK-17).** No resident measures an HTTPS-only host's disconnect, so its polls carry its liveness, in a narrow table rather than `network_client.auth_time`, whose every write updates that table's ~10 indexes, so `ConnectNetworkClient` refreshes it at most hourly (server/model/network_client_model.go:3625-3634):

```text
lease        network_client_lease(client_id PK, seen_time, close_sha256 unique): one row per ephemeral
             client, inserted at its mint (§7.7); a GET /sidecar/sync/poll whose SET {scp_<C>}hb 1 NX EX
             300 sets, or errs, writes seen_time = now, so at most once per 300 s while Redis answers
reap         taskworker's ephemeral job, every 60 s, reaps (§7.10) each ephemeral client with no open
             connection whose seen_time and newest connection disconnect_time, if any, are both over 35
             min old, probing each lease row past 35 min by network_client_connection's (client_id,
             connect_time) index (server/db_migrations.go:3149-3152; closed rows live 8 h,
             server/taskworker/work/network_client_work.go:93): 30-36 min after the last poll, 35-36 min
             after the last disconnect, so an agent connected for hours survives any disconnect under 35 min
close        §7.8's enroll and auth-client responses return an ephemeral client's 128-bit close capability
             once, api keeping only its SHA-256 (§7.7); the key-origin document, not the Worker, holds it
             and on pagehide sends navigator.sendBeacon(POST /sidecar/close) with it as a text/plain body,
             since sendBeacon sets no Authorization header and Workers lack it; the Public route (§6.16)
             reaps the client whose close_sha256 matches at once; best effort, the lease bounding the rest
generations  each poll authenticates its own client_id; a reaped or revoked client's polls get 401 and
             write nothing, so no old generation keeps a replacement alive
suspended    a tab suspended over 36 min is reaped; on resume its polls get 401 and the page offers
             re-enrollment, since a memory-only keychain cannot rejoin
cost         one narrow-row write per ephemeral page per 5 min (about 33/s for 10,000 pages) and one
             index probe per lease row past 35 min per run; auth_time refreshes on a connect and on a
             strict_exp refresh, GET /auth/refresh taking refreshClientAuthTimesInTx's one-hour gate
             (server/model/network_client_model.go:3882), a child's source client included, so an HTTPS-only
             client refreshing at 40-50% of 7 days writes it about once per 3 days and the 30-day idle sweep
             never takes it in use; no poll writes network_client (§6.16)
```

**A Go app on ur.io (DESIGN-COMPUTE.md §58.4; being built, 2026-12-25).** It never runs in the key origin's Worker, which holds keys. It runs in a sandboxed frame of an opaque origin, which can reach neither the key origin's storage nor its cookies, and speaks to the page Worker over a `MessagePort`. The toolchain runs in a Worker of its own and is downloaded at first use. The key origin's own policy above stays as it is.

**A PDF on ur.io (owner decision 1617).** The /app pages' policy lets them frame `blob:` beside ur.io itself and the key origin. Scripts stay ur.io's own (owner decision 794): what is made of bytes has the same policy, the bytes are always read as a PDF, and a script in one gets nothing of the page. Other pages of ur.io may not frame it.

**A browser's storage that moves to URnetwork.** The key origin's release always has `sidecar-whole.wasm`; a release without it stops.

**Taking a browser out of the network.** As every app before its sign-out, ur.io names each shared inbox, the Team's record and each project whose keys nobody else is known to have, or says that this browser can't tell. Nothing is removed until the person said yes to each in the key origin's own sheet; what is found only then is shown first.

### 18.9 Headless and cloud agents

| Rung | Carrier | Needs | Gives |
|---|---|---|---|
| 1 | H1 wss direct | egress to the platform host | everything |
| 2 | H1 via HTTP CONNECT (`HTTPS_PROXY`) | §4 C8 (M4), including API dials | everything |
| 3 | HTTPS-only | the required hosts below | evs, records, long-poll; no streams, sockets or mail send, so no Community store, which only its holder's socket reaches (owner decision 816) |

Owner decision 49 runs `ur` in the VM on rung 2, as a desktop daemon without mail receipt. `ur` embeds its allow-list and the issuer SPKIs of its hosts, `ur status` probes each entry, and mmm publishes the list at `https://ur.io/app/hosts/v1.json`, served ahead of the web app's routes (owner decision 820), versioned by path, as `{"version":1,"hosts":[{"host":"...","tcp":443,"need":"..."}]}` generated from the one table `ur` embeds, which is also the one copy of the service urls: `DefaultSidecarSettings` leaves them empty, `NewSidecar` refuses until a host sets them, and cli and sdk hosts fill them from this table (§5.4; owner decision 282), tests staying on `.example` names. Beside `hosts` the embedded table carries the user root, `user_root`, which `PublishedJson` leaves out, so the published list is unchanged: `ApplyServiceUrls` fills `SidecarSettings.UserRoot` from it as it fills the service urls, and the sdk's hosts do the same, so `ur daemon` resolves `.ur`'s, a git remote's and §9.4's addresses' `<net>` labels, and files `GET /sidecar/label`'s rows, under that root from M2, offline and before any api answer (§12.5); a release keeps it equal to dns.yml's root, which `bringyourctl release-preflight`, an existing command that stays there (§4.5's operations commands row), checks last, failing and naming both roots where they differ, and the table's where config holds no dns.yml or one naming no root or several (owner decision 791; built by track daemon-label-resolution, sidecar e74a8491, 195168c2, df01bdee, sdk 02504962, the check by release-preflight-user-root, server c1d864d10). The hosts: Include this file and its tests in §4.10’s coordinated UI release.

```text
host                          tcp  need
api.bringyour.com             443  required: enrollment, /sidecar, /acl, /tls, /mail, long-poll (§6)
auth.bringyour.com            443  required: login, token exchange (§7.8; server/IDP.md:18)
evs.bringyour.com             443  required on a hosted store, and on a local one in a downgrade's grace (§11.13.1's moves):
                                   the hosted store (§11); Community's stores are local
gkm.bringyour.com             443  required on a hosted store, and on a local one in a downgrade's grace (§11.13.1's moves):
                                   the repos' keys (§10); Community's deliveries are its store's
connect.bringyour.com         443  rungs 1-2: RPC, streams, sockets, mail, bridge, a Community store's evs/store;
                                   UDP 443 (H3) optional
sockets.bringyour.com         443  with sockets (§9), a Community store's evs/store among them (owner decision 816)
dns.bringyour.com             443  with records or TLSA (§12.8)
api.certspotter.com, crt.sh   443  with tls: the CT watch (§13)
ur.io                         443  optional: install.sh, the release key, this list
github.com                    443  optional: `ur update`'s check, its and install.sh's downloads, and the host GitHub
                                   sends them to
```

Claude Code cloud adds secrets at its proxy (https://code.claude.com/docs/en/cloud-environments), so the proxy may see bearer tokens, never Required-mode traffic or repo content; `ur status` reports interception (§2.4), a chain ending outside those SPKIs, without blocking it. Offline agent phases spool (§16.9).

### 18.10 Build and size

- **Imports.** sdk imports the sidecar root and `protocol` in sidecar-role files, and in forwarding files `sidecar/device`, `protocol/bridge` and the root's forwarding files, by a new rule on sdk/dependency_boundary_test.go's legs (:80-92); §4.7's `make check` fails the `ios_extension` leg if its root files leave the forwarding list below or it registers a `protocol` descriptor outside it (D-SDK-20).
- **Forwarding leg (owner decision 197; D-SDK-20).** Every VPN component runs forwarding and no other sidecar code: Apple's extensions link only forwarding, as the `ios_extension` leg, and the Windows and Linux app services the same file list, while Android's VPN service runs in the app's own binding, where the sidecar role's code is present but runs only while the app is open (18.4):

```text
links       sidecar/device and sidecar/protocol/bridge whole; of the root, built with ios_extension, only the
            files on the leg's list, check/testdata/ios_extension_leg.txt, which check/ regenerates as the
            closure of the Forwarder's files and §17.8's compiler (owner decision 275): 269 of 428 root files
            when first computed on 2026-11-10 and 395 of 906 on 2026-11-17, many there for one type or
            constant, since the root's files are not layered, and the linker keeps only what an entry point
            reaches; through them the every-leg types and SidecarApi, the forwarding client's DPoP refresh
            (§7.4), the rows-only follower and config verification (§7.9), DelegationWrap unwrap, X-Wing and
            the key ladder (§10.5), evs head reads of the config repo, a base's head by the replaying config
            head reader every leg runs, with the push records' readers and the seal part record's parser it
            needs (§11; owner decisions 317, 318, 491), AclEngine (§8), §17.8's statements and compiler and
            forwarding's signer; of protocol, every generated file but mail.pb.go and socket.pb.go, which
            protocol/Makefile tags; operator-core, whose Id the root's aliases (owner decision 251); and sdk's
            device_sidecar*.go, which name the root only through the Forwarder (DESIGN-DETAILS.md section 4)
leaves      every other root file, by its !ios_extension tag, as connect-facing ones carry !sidecar_http:
            every mail_, search_, host_, daemon_ and indexer_ file, most smtp_, socket_, tls_, dns_ and evs_
            files and some record_ files; and by module, mail's servers and verifiers, DNS, ACME and its test
            server, the MCP sdk, brotli and yaml.v3, with x/text's legacy encodings and x/net's HTML parser,
            whose tables a package-level variable roots past any dead-code pass: no listed file imports them,
            and make check refuses each in the leg's go list -deps beyond what connect links there itself
            (§4.7's legs); without the tags the same entry points measured 1,885,888 B more, stripped
            (2026-11-10)
never       cli/, mcp/, smtpproof, sidecarctl and every <svc>service: other modules or packages (the sdk brings
            smtpproof into the apps and the page beside the root, never into the iOS extension); and of Go apps
            the toolchain, wazero and the bridge (DESIGN-COMPUTE.md §58); sidecar.wasm links none of these three
make size   from M4 the leg adds at most 7.5 MiB (7,864,320 B) of executable over today's binding, measured
            stripped as the shipped binding is (owner decision 491, amending 215's 6 MiB), and the signed iOS
            extension's ceiling rises from 50 MiB to 54 MiB (56,623,104 B) (owner decision 215); owner
            decision 491 is the revisit with measurements that owner decision 251 foresaw: on 2026-11-15,
            with go1.27.4 and the replaying head reader on the leg, the leg added 7,009,216 B, 1,000,736 B of
            it the reader and the evs client it links, with no new package, leaving 855,104 B of room; a
            read-only evs core for the leg's reader is review-phase work, beside owner decision 366's
            storage-backed replay
memory      forwarding's Go heap at most 4 MiB steady, inside the iOS tunnel's 28 MiB target and 32 MiB soft
            limit (sdk/build/APPLE_EXTENSION_MEMORY_BUDGET.md); a compile is transient, and in the iOS and
            macOS extensions it is admitted only when 5 x rows + 2 x head + 1 MiB fits a 10 MiB per-compile
            cap and the room under a 30 MiB process ceiling, about 4,300 devices at the tunnel's connected
            baseline, waiting for room under provider load, the head reader keeping the head's files on disk
            and reading each only when it is asked for, a head and its cache holding names, sizes and hashes
            alone, with no limit per file (owner decisions 491, 815); a larger network keeps its
            last verified state on that device, applies at once every revocation it can check by signature,
            holding each in the posture's overlay (18.6), which past its bound makes the decision pending
            rather than stop applying them (owner decision 485), and raises bridge_alarm narrowing_overdue,
            with the oldest waiting statement's position and age, once a statement that could narrow reach
            and that it cannot check by signature has waited NarrowingOverdueTimeout (10 minutes) for a
            compile, again at doubling intervals (20 min, 40 min and so on) up to once a day while that
            lasts, and at once for each further statement that becomes overdue, the condition staying in the
            posture's status until the first compile clears it (owner decision 487); no VPN component goes
            pending for that wait, so forwarding never drops for it, the next compile judging every waiting
            statement, at the accepted cost that such a revocation may not apply on a device that cannot
            compile; it compiles on Android, Windows and Linux (owner decision 216); bulk state stays on
            storage and RAM is a working set, so the review phase's path past the cap is a storage-backed
            compile that reads its rows from the sealed store under the same cap, with an index the follow
            writes as the rows stream in (owner decision 366; DESIGN-DETAILS.md section 4); measured on
            surrogates only (owner decision 100)
```
- **Pruning.** No `net/rpc`, templates or dynamic reflect lookups (sdk/build/mobile_method_pruning_test.go:27); the worker needs protobuf v1.36.12, the first that keeps pruning (sdk/build/go.mod:98; sdk/js/go.mod:97 has v1.36.11), and sidecar generates with v1.36.11 (§6).
- **Tags.** sdk's sidecar-role files carry `!ios_extension`, and §5.10's Keychain tag keeps gomobile's darwin slices (sdk/dependency_boundary_test.go:91) on the app's `SidecarKeyStore`. The golang.org/x/mobile sdk pins runs each macOS slice in two configurations and fails the bind if either fails: its binding step, gobind's type-check of the bound package and its dependencies, uses GOOS=ios with the bind's tags plus `macos` (its cmd/gomobile/env.go's platformOS; https://go.dev/issue/52299), and the compile of the c-archive the slice links uses GOOS=darwin with the bind's tags alone, since a command-line `-tags` replaces the `-tags=macos` gomobile sets in GOFLAGS. So desktop behavior selects on gomobile's `macos` tag as well as on GOOS: sdk's remote dial files carry `!ios_extension && !js && ((ios && !macos) || android)` (sidecar_remote_dial_mobile.go) and `!ios_extension && !js && (!ios || macos) && !android` (sidecar_remote_dial.go), and the root's daemon client files that carry `!ios` add `|| macos` the same way, the daemon's server files staying out through `!sdk_mobile_bind`, so both configurations select the desktop dial and the daemon client, and the macOS app's `NewSidecarRemote` reaches `ur daemon` (18.4, 18.5, R-SDK-9) from one xcframework (owner decision 493). The compiled archive selected them before these tags, so the macOS app's remote mode works as linked; the tags make the binding step agree, and §4.7's legs hold both configurations, the root's desktop client files checked to build in each, so a later divergence between them fails `make check` rather than the bind (owner decision 554). Should the daemon client not build under GOOS=ios, a separate GOOS=darwin bind is a new question (owner decision 493).
- **iOS.** From M4, §4's `make size` holds the `ios_extension` leg to the forwarding leg's budget above (owner decisions 215, 491; D-SDK-20); memory is measured on surrogates only (owner decision 100).
- **wasm (D-SDK-19).** A connect-only js/wasm main is already 55.0 MB unstripped (53.2 MB stripped; 2026-11-03), since Go links every imported package's `init` functions and initialized variables, connect's IP stack included (42 gVisor packages, §4.6). The page Worker's `sidecar.wasm` therefore leaves out the root's connect-facing files, and though the root's `Id` aliases operator-core's, which imports connect, on every other leg, this leg keeps a twin of it, the root's own `[16]byte` type with the same methods and encodings, so it links no connect package (§4.4; owner decision 276, amending 251 for this leg). `make size` measures it at about 57.8 MB unstripped, so the goal below is a recorded slip and the miss rule's gate stands; the Q-SDK-1 spike before M4's entry decides C17 for the extension only (owner decision 22):

```text
leg         js/wasm, -tags sidecar_http, main sdk/js/cmd/sidecarwasm, importing only the sidecar root and
            protocol (not sdk); its entry type is sidecar.Sidecar from this leg's NewSidecar, with no
            components and a SidecarHost of Store over IndexedDB, KeyStore over the WebCrypto key and a
            nil TokenSource, so §5.6's sidecarTokenManager refreshes (§5.4)
excluded    the root's connect-dependent files (client generations and SidecarEnv, Subprotocol and
            streams, remote search's search_remote_*.go, sockets dial and listen, bridge, tls and smtp
            listeners) and the engine host
            interfaces (host_*.go), since no server engine (§4.4) runs in the page Worker, each //go:build
            !sidecar_http; only they import connect or name a connect type, connect.Id included, or the
            root's Subprotocol
kept        identity, keychain, config verification and ACL evaluation, key deliveries and the ladder, evs head
            reads and writes over HTTPS, records and approval views, search (x/text normalization, about 0.6
            MB unstripped; no zstd), the long-poll, and the token path over SidecarApi: POST /sidecar/bind,
            GET /auth/refresh with §5.6's DPoP proof (crypto/ed25519), and the token exchange for evs and gkm
            (§7.8), all a hosted store's: this leg holds no store and dials no socket, so it reaches no
            Community store (18.8's Islands; owner decision 816)
types       §5.4's every-leg types: the root's Id (here its own twin of operator-core's, owner decision 276),
            Logger, MonitorValue and CallbackList, and the net/http SidecarApi (bearer plus DPoP signer), so its
            events, actions, binding and Sign link here; connect-facing files convert at that boundary
make check  from M1: no root file of this leg imports a github.com/urnetwork/connect package, and its go
            list -deps holds no connect, operator-core or gVisor package (owner decision 276)
gate        41,943,040 B unstripped (owner decision 22's goal), measured from M2; estimated at 13-21 MB (Go's
            js runtime, net/http's fetch transport, protobuf, crypto/hpke, search), and measured at
            about 57.8 MB once the twin Id took connect's IP stack back out (owner decision 276)
threads     js/wasm runs one thread: X-Wing is pure Go in the Worker, and an operation over 50 ms
            yields between steps, so a long-poll's fetch and page requests interleave
gc          the loader sets go.env = {GODEBUG: "gcstoptheworld=1"} before go.run, the one variable make
            check's Worker harness gives its programs: with one thread and no preemption, Go's background
            mark worker runs only when the program blocks, so a long CPU-bound call (decrypting a large
            repository) could leave a cycle open while linear memory, which
            never shrinks, grows; under it the goroutine that starts a cycle yields to a dedicated worker
            that marks to the end before anything else runs; the page Worker's boot test holds a planted
            allocation loop (a 4 MiB heap of pointers, then 256 MiB in 64 KiB blocks) under a bound on linear
            memory, and sdk's test harness gives its binaries the same environment; no GOMEMLIMIT or yield
            rule (owner decision 492)
C17         no longer gates the page Worker; it stays for the extension's streaming Worker (C4, Later)
miss        if the leg still exceeds the goal at M4's entry, RS1 ships it under today's 74,965,628 B sdk.wasm
            gate, a size ur.io already serves, and Gn-in records the slip; never a hosted sidecar
```

- **ur.io's page Worker from M13a (owner decision 794).** Running the apps' Harness, its tools and its attach, the page Worker builds a leg of its own, `GOOS=js GOARCH=wasm -tags sidecar_page`, not `sidecar_http`, with the full connect client over C4, which its tools need: their egress is a userspace TCP/IP stack over the network's NAT path, which C17, a build without gVisor or the IP stack, leaves out, so it would carry only sidecar streams (the compute plan's answer QD-1410). The compute families link as on the apps' leg, no constraint changed, and what cannot run in a page carries `!sidecar_page` beside `!sidecar_http`. For a Community island it links the storage service, its hosts among it (`storage_*.go`, `host_*.go`), exactly as the apps' js leg does, which `make check` holds, while its `evs` and `gkm` engines and its disk, a `StorageFs` over the origin private file system (18.8's Islands; owner decision 816), are the page Worker main's alone, handed to a full member device's Sidecar as an app's host hands its own; the size spike measures them with the rest. The 2026-12-21 development measurement (QD-2252) accounts for the added program and file checks, imports and remote Harness attachment. With the full C4 client and gVisor, the go1.27.5 build measured 141.2 MB unstripped and 137.4 MB stripped. This program, and the one with the storage engines that takes its place while a storage moves (`sidecar-whole.wasm`), may each have up to 200 MB (200,000,000 bytes), packed as a release serves it and not compressed, and only the owner raises that (owner decision 1492). Until 2026-12-26 the gate was that stripped size plus 10%, 151.1 MB. A program beside it keeps a gate of its own, what it measured plus 10%, so that what doesn't belong in it shows. A release serves the program packed (owner decision 1206; built, in no released app, 2026-12-26). On wasm Go's linker writes sixteen equal entries for each function into `runtime.findfunctab`, and the runtime reads the first. sdk's `js/cmd/packwasm` leaves the other fifteen out after the build, and writes the data section again in at most 100,000 segments, the most a browser takes. No code, name or feature goes. It stops the build for another version of Go than the one whose linker and runtime were read, or for a table that isn't as expected. The gate then counts the bytes and the segments of the packed file. The same step is to shorten Go's line tables, and one shared sort takes the place of many, about 9.6 MB together (owner decision 1270; not joined yet). Function names, 4 MB more, go only if the measured total needs it. Each release keeps the unpacked file, so that errors can be read. Across five starts on Node v24.19.0, the median was 313.3 ms and linear memory at boot reached 63.7 MB. The scripted tool turn ended at 62.9 MB of linear memory. The integrated release candidate needs a separate recorded measurement at M13a's entry. The size spike at M13a's entry measures the leg stripped and unstripped, with its start time in Node and a tool-using turn's linear memory, and `make size` holds the limit (§4.7). The screens' shared view controllers run in this Worker too, beside the core (below; owner decision 1096). The extension's Worker keeps the `sidecar_http` leg, and C17 stays its streaming Worker's. QD-1723 calls for a new measurement with the additional parts and again at M13a entry. Record the reason and the measured size each time. Use the verifier and local silent logger from §4.7.
- **Where a screen's view controller opens (owner decision 1120).** A controller of a sidecar screen opens from the `Sidecar`, `OpenMemoryViewController` for one, and not from a device's `ViewControllerManager`, since the desktop apps and ur.io have no device. One that also shows without a Sidecar opens from the `Api`. It holds the screen's logic for every app, whose view draws its snapshots and sends its actions. Its performance tests run in package sdk, against the controller itself. DESIGN-UI.md's "How a screen is built" has the list by screen.
- **Long sessions (owner decision 1121).** The session thread's controller keeps a window with a bound in bytes and reads older text from the session's record in EVS a page at a time, so a session's length changes neither the memory it takes nor how soon new text shows.
- **On a computer, ur.io suggests the desktop app (owner decision 1138).** The web app can still be used there, on Mac, Windows and Linux. “Remember my choice” ends the question, and the last answer holds from then on. Not built yet (2026-12-23). DESIGN-UI.md owns the page and its words.
- **What an app's raw log export masks (owner decision 1139).** “Export all logs (raw)” and the export of selected logs mask sign-in secrets too: tokens, codes and keys. Addresses, ports and client ids stay as they were logged, and the README in the export says so. Not in a release yet (2026-12-23).
- **A session without a network (owner decision 1142).** On the person's own device a session starts and goes on while the network's store doesn't answer. What would act outside waits, but for what the person approves there and then on this device. An idle session is given up, so that another device can take it. DESIGN-COMPUTE.md §7.10 holds the rules and says which parts are built.
- **A session's folder (owner decisions 1168, 1169, 1177).** An open session keeps its folder when the app is closed or killed. A folder whose work couldn't be saved stays until it is saved, or until an act that the person confirmed on that device deletes it. DESIGN-COMPUTE.md §7.5 holds the rules. In the core (2026-12-24), but for the list of such folders under Left open.
- **A note that couldn't be stored (owner decision 1189).** A run keeps notes in the person's memory (DESIGN-COMPUTE.md §31.12). When one couldn't be stored by the end of the run, the run's result says so, under an id of its own, and a one-shot `ur` prompt prints one line.
- **The screens' view controllers in ur.io's page Worker (owner decision 1096).** Each complex screen has one view controller in package sdk, in Go, and every app only draws its snapshots. On ur.io a controller over the member's data runs in the page Worker, so the `sidecar_page` leg links package sdk, whose controllers read the core in the same process (`NewSidecarOfPage`). A controller whose only source is the Api under the ur.io sign-in runs in sdk.wasm, which still links no core. The page's side is five operations: `view_open`, `view_act`, `view_read`, `view_show` and `view_close`, and a pushed `view` message with what changed.
  - *Closed list.* The page names a controller and an action of a list generated from the sdk's source and a reviewed file (sdk's js/page_views.json), which the frame (`loader.js`) and the Worker both hold. Anything else is refused at the frame. A controller is on ur.io only once it is on that file. An action that changes the member's data names the version, revision or digest the person saw, or the file says why it needs none. The generated list names every field a snapshot brings the page, so a new one shows in review.
  - *Who.* Only a full member device on a protected page origin (18.8). A quick burner, a read-only browser and the extension have none. The signed admission is read again before each open, act, read and change, and another enrollment, a sign-out or a lost admission ends every open view.
  - *Where.* A view belongs to the frame that opened it, in the tab that holds the person's lock (18.8). It is never relayed, sent over the BroadcastChannel, or asked again of another holder.
  - *Secrets.* Keys, tokens and the core stay in the Worker, and nothing of them is in a snapshot. A controller clears what it revealed when its page is hidden or its view closes. WebAuthn stays in the page, with the presence operations.
  - *Size.* The limit above is theirs too. On this leg package sdk is the sidecar's own files and the few they are written with: every other linked file carries `!sidecar_page`, and a test names a new one that joins (sdk's sidecar_page_leg_test.go). With what the controllers share and the first of them, the program is 138.2 MB stripped (2026-12-23), about 0.5 MB more than without them. Each controller's cost is measured as it joins. To keep the program small, the build leaves out of the finished file the bytes that Go never reads, and a check stops the build if Go's layout has changed; no feature is cut (owner decision 1206). One sort serves all types, and the runtime finds a function by its number, which on wasm its address begins with, so the linker's table for that is left out too (owner decision 1270). The page's own packages, sdk and the Worker's main, are built without inlining, about 2 MB; the core and what is under it are built as everywhere. Go counts with addresses in 64 bits on wasm and cuts each result to 32; the packed file counts them in 32 at once, about 5 MB less, and the build checks that every other instruction is as it was. Code that a page needs only now and then is a program of its own beside the main, which the page's loader starts when it is needed, pinned and checked as the main is: a store's engines, the mail proof's prover. The size gate names functions that only such a program may have, and fails as soon as the main links one.

### 18.11 Alternatives considered

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| Full sidecar in network processes | always on | iOS: 4,690,096 B headroom, 32 MiB shared, jetsam kills the VPN; desktop: root, LocalSystem or sandboxed processes (apple/app/app.xcodeproj/project.pbxproj:1291) hold content | rejected (owner decisions 87, 197) |
| The keyless device role: the app compiles the rules and signs each link's delegation | no key or config reader in the tunnel; a 1 MiB budget | new rules and new links wait for the app, and a sleeping app stalls links | not taken (owner decision 197) |
| A file allow-list of the forwarding files alone | a short list | the root's files are not layered: the closure was 269 of 428 files when first computed | not available without seam work: a computed list, tags on the rest, and the linker (18.10; DESIGN-DETAILS.md section 4) |
| The follower kept resident in the tunnel | no reload at a compile | 10.5 MB decoded at 5,000 devices | rejected: transient compiles (18.6; DESIGN-DETAILS.md section 4) |
| A forwarding sidecar of its own in the VPN component, admitted as a device | hosts verify as today | two sidecars per app device in policy, `ur devices` and admissions; filings signed for a sidecar the app does not hold; with self_admit off an admin admits every phone's | rejected: a forwarding Delegation of the device's own sidecar (D-SDK-32) |
| A second, minimal follower, policy evaluator and compiler in `sidecar/device` | keeps the tunnel near 1 MiB | two implementations of security-critical rules to keep equal | not chosen (owner decision 215) |
| A forwarding Delegation that expires within 90 days, as an auth key's | bounds a copied forwarding key with no revocation | forwarding stops where the app has not run for 90 days | rejected: it ends with its sidecar, its revocation or a newer one (owner decision 197) |
| Forwarding in the root package, linked whole | no new package | links every root `init` and `protocol` descriptor into the jetsam-bound tunnel | rejected: `sidecar/device` with the listed root files (Q-SDK-5; D-SDK-20) |
| Hosted sidecar like ProxyDevice | no install | keys and plaintext on servers | ruled out (owner directive 2026-11-03; owner decision 26) |
| No browser sidecar before M8 | smaller M4 | ur.io/app and the console decrypt nothing (owner decisions 15, 46, 820) | rejected (18.8) |
| Keys in the `https://ur.io` origin | no frame or messages | any ur.io XSS uses the key and takes the token | rejected (D-SDK-18) |
| Poll lease in `network_client.auth_time` | no new table | non-HOT writes over ~10 indexes at 12 times server's hourly cadence; a reap keyed on it revokes a long-connected agent within 60 s of a blip | rejected (D-SDK-17) |
| Phones keep all in the background on any network | older results at once | tens to hundreds of MB over cellular, and battery | rejected (D-SDK-21) |
| Browser tabs missing a condition prefetch all on a guessed Wi-Fi and charging state | parity with phones | Safari and Firefox expose no battery state, and desktop browsers no network type (MDN); a wrong guess spends cellular data | rejected (D-SDK-21) |
| Phones download all at "search more" only for the fallback, asking a designated indexer first | no first download of ~110-165 MB for a five-year mailbox; verified hits | relays see when each search and page runs; the indexer's holder sees the words | chosen once an indexer is designated (D-SDK-26; owner decisions 175, 178) |
| Hedging requests to other members' indexers | lower tail latency | the query reaches more devices | rejected: only the first two own indexers are asked at once (D-SDK-27) |
| Other members' indexers by default, with no notice | owner decision 175's literal default | silent cross-member disclosure of search intent | rejected: one notice per answering member (D-SDK-26) |
| Keeping phones' islands out of their OS backups | "only on your devices" holds to the letter | a lost phone takes its island with it | not taken (owner decision 816): the island in the backup, sealed objects only, a switch turning it off (D-SDK-34) |
| Exporting a phone's island through a staging copy in its container, then the platform's share sheet | one path on both phones | doubles an island's bytes on the phone that holds it | rejected: the host's folder seam writes in place (D-SDK-34) |
| A browser island in IndexedDB | one store beside the keys | file-shaped objects split into structured-clone records, every read a transaction | not taken: the origin private file system, in the keys' bucket (D-SDK-36) |
| On Community, the VPN component following its holder's `evs/store` itself | follows while the app sleeps | links sockets and the sidecar subprotocol, which `checkDeviceSubprotocolId` refuses there, into the jetsam-bound extension past its 855,104 B of room | not taken: the sidecar role's hand-off, which owner decision 816 accepts for Community (D-SDK-35) |
| Relaying a Community network's log to forwarding through api | follows with the app closed | api would hold the network's policy and membership graph, which owner decision 816 rules out | rejected |
| Cloud sign-in through an OAuth client URnetwork runs, its refresh token stored for every device | one sign-in serves all the person's devices | a cloud credential on URnetwork's servers, which owner decision 817 rules out | rejected: sign-in on the device, the credential in its key store (D-SDK-39) |
| Keeping the wizard's sign-in token for later lifecycle calls | no second sign-in | a broad, long-lived grant over the whole project or account kept on the device | rejected: only a least-privilege credential for the resources the wizard created (owner decision 817) |
| A designation call per kind of store indexer (`SetReceiverEnabled`'s pattern, a remote-mode app's own daemon alone) | one subject a call | a phone could never designate a daemon its island admits, nor the indexer enclave, as §7.9's store indexer and owner decision 816's addendum let an Owner's device | not taken: one `SetStoreIndexer` naming a daemon or the enclave (D-SDK-33) |
| Pairing a browser island, the page Worker dialing its paired device's services | ur.io pairs as an app does | a page Worker listens for nothing but mail (owner decision 1150), so the device paired with it reaches nothing of it, and every browser socket dial but `evs/store` and `ur/smtpedge` is Later (D-SOCK-18) | not taken: a browser island does not pair (D-SDK-40) |
| Queuing a paired device's mail acts while the receiver is away | an act survives the receiver's absence | the receiver would run it hours later under a policy and a mailbox state the person never saw | rejected: `EVS_HOLDER_OFFLINE` and an unsent draft (D-SDK-41) |

### 18.12 Decisions proposed

**D-SDK-1 (proposed).** Two roles (18.4): the sidecar role in the app or `ur daemon`, and in every app's VPN component only forwarding, which holds its own forwarding key and nothing else of sidecar. *Why:* owner decisions 4, 87, 197; tunnel budgets.

**D-SDK-2 (proposed).** One `sdk.Sidecar` with local and remote backends and 18.5's gates. *Why:* PLAN.md:28 within gobind limits.

**D-SDK-3 (proposed).** 18.6's seam, setup and mirror; app devices host, serve and map only on the device client's sdk provider, in that client's network, sealed by C16 (D-BRIDGE-5). *Why:* Go types stay off bindings; the Opportunistic device client (sdk/device_local_provider.go:258) may reply in plaintext; the device client exists only in its own network.

**D-SDK-4 (proposed).** The sdk Api session owns the token and injects 18.7's services. *Why:* one refresh per process.

**D-SDK-5 (proposed).** 18.4's budgets are carved out of each process limit. *Why:* message pools and the soft limit are process-wide (sdk/sdk.go:554-571).

**D-SDK-6 (proposed).** The browser sidecar is phased per 18.8; its Workers are member devices, the page Worker admitted `read_only` until M13a, when ur.io's becomes a full member device (owner decision 794), and the quick burner a wrapped reader. *Why:* owner decisions 15, 26, 76, 114, 794.

**D-SDK-7 (proposed).** Cloud hosts climb 18.9's rungs against its host list. *Why:* owner decision 49; connect proxies only over SOCKS5.

**D-SDK-8 (proposed).** Adopt 18.10's gates. *Why:* 18.3's iOS headroom and 18.10's wasm sizes.

**D-SDK-9 (proposed).** Apps decide approvals, admissions, alarms and recovery vetoes through `SidecarApprovals`; control mode signs `approval` as `device` evidence for another sidecar's request, after the person confirms at the host, and as `unlock` evidence for one request of the computer's own, after `ur daemon`, or the app's own core where there is no `ur`, had the person unlock that computer (§16.6; owner decisions 1151, 1269). For the computer's own request that lasts and can be taken back, or for one act where the policy takes no unlock, it signs `presence` evidence with a key held there, after that unlock (owner decisions 1272, 1277, 1288). *Why:* I-4, I-8; owner decisions 112, 126, 127, 149, 1151, 1269, 1272, 1277, 1288.

**D-SDK-10 (proposed).** Wakes carry only a topic class and version (18.7), from M8. *Why:* owner decision 88; §2.8 ext-8.

**D-SDK-11 (proposed; owner decision 1304).** The desktop app and extension releases adopt 18.7's credential rules before §7.4's stage 2 (M3): they keep no network credential that another program can read. *Why:* I-6; owner decision 45; same-user agents read both stores. *Settled by the owner 2026-12-25 for the desktop:* on Windows and Linux the sign-in is held in memory only. After each start the first account page asks for it once, and the VPN, Burner and Bot go on without it. On the Mac the file is sealed so that only our app can read it. The core's and the sdk's parts are written, and their tests haven't run yet. Paying doesn't ask for the sign-in first, in any desktop app (owner decision 1335). *Settled by the owner 2026-12-25 for ur.io (owner decision 1356; no code yet):* a person stays signed in there, and the server limits what a stored sign-in may do. The page asks for a fresh sign-in, once per opening and kept in memory alone, before a new device, a new key or credential, a change of how one signs in, a deletion, and money going out or a change of where it goes. The server refuses by default: an act that isn't listed as open to a stored sign-in needs the fresh one. This comes before setting up devices is opened to everybody.

**D-SDK-12 (proposed).** ur.io's hosted DeviceLocal runs no sidecar or bridge, and 18.3's hosted check marks it for §8.10's gate. *Why:* I-10.

**D-SDK-13 (proposed).** The forwarding role takes rules and names only from the `BridgeState` its own compile of the verified config produces and the anchored deltas after it, persists its posture (legacy, pending, enforcing), restoring enforcing state before the first packet, and signs each window client's `WindowDelegation` itself, with its forwarding key or a share's current `BridgeShareSigner` (18.6); its posture applies denials at once and opens only on a compiled state, and a narrowing entry it cannot check never makes it pending: the last compiled state stays in force and `bridge_alarm` is raised at 10 minutes, again at doubling intervals to once a day and for each newly overdue entry, until a compile judges it (owner decisions 216, 487). *Why:* owner decisions 3, 85, 197; forwarding must never wait on the app, a restart plus an unsigned `has_document = false` must not reopen a LAN, and §17.9's hosts admit only delegated window clients.

**D-SDK-14 (proposed).** Transport rejections are generation-bound and map to Unenrolled with a reason; only a verified `SidecarRevoke` maps to Revoked. *Why:* a lost or expired client is not a revocation (D-CORE-8), and a stale callback must not end a new pairing.

**D-SDK-15 (proposed).** `SidecarKeyStore` returns status codes and a `SidecarSecret` struct (18.5). *Why:* gobind carries no error type, and a crossing panic exits the app.

**D-SDK-16 (proposed).** Wakes follow 18.7: a slot-local script, a separate enqueue for token holders, client acks from connect's frame ack, a deferred check while live, and per-slot sentinels that reconcile a restarted master's tokens. Token projections follow each row's revision: every change, a removal's tombstone included, raises it in Postgres; a slot-local script applies a revision only above `tokrev` and within 60 s of the TIME its writer read before the transaction; a slot whose master changed is reconciled 90 s after the pass that found it; and each pass re-applies the rows changed since the last one. *Why:* Redis Cluster refuses cross-slot transactions, a stale live marker must not drop the only wake, and masters have no replicas and restart from their last RDB dump; a post-commit SET lands in no order that a Postgres commit or row lock sets, so an older POST's SET could replace a newer token or revive a removed one until the next launch (meta review F15).

**D-SDK-17 (proposed).** An ephemeral client's polls refresh its narrow `network_client_lease` row at most once per 5 min; it is reaped only with no open connection once that lease and its newest disconnect are both over 35 min old, 30-36 min after the later, and an unload beacon closes it early by a 128-bit capability (18.8). *Why:* no resident measures an HTTPS-only host's disconnect; `auth_time` refreshes hourly over `network_client`'s ~10 indexes, so a reap keyed on it revokes connected agents on any blip; `sendBeacon` sets no Authorization header, and the token stays in the Worker.

**D-SDK-18 (proposed).** Browser keys, tokens and the Worker live in a key origin that ur.io pages frame and message by exact origin, one Worker per person of a network under a Web Lock. *Why:* one shared origin would let any ur.io XSS take the key; two tabs' Workers over one IndexedDB would race refreshes, commits and keychain writes; and two members of a team who share a browser must not open each other's sidecar.

**D-SDK-19 (proposed).** The page Worker builds the root with `-tags sidecar_http`: connect-facing and engine host (`host_*.go`) files are `!sidecar_http`, and the rest, token path included, use only §5.4's root types and `SidecarApi`. The root's `Id` aliases operator-core's, which imports connect, on every other leg; on this one it is a twin with the same methods and encodings, so the leg links no connect or gVisor (owner decision 276, amending 251), and at about 57.8 MB it misses 18.10's goal, a recorded slip under the miss rule's gate. Its loader starts `sidecar.wasm` with `GODEBUG=gcstoptheworld=1` (owner decision 492). From M13a ur.io's page Worker builds `-tags sidecar_page` instead, with the full connect client over C4, package sdk for the screens' view controllers, and the server engines' hosts `!sidecar_page`, with the owner's limit of 200 MB (owner decision 1492), and `sidecar_http` stays the extension's Worker's (18.10; owner decisions 794, 1096). *Why:* until M13a the page Worker runs no connect client, engine or `Env`, and connect's IP stack puts the 40 MB goal out of reach without C17; on js/wasm's one thread the background mark worker runs only when the program blocks, so a long CPU-bound call could leave a GC cycle open while linear memory, which never shrinks, grows. The size check measures the packed program, as ur.io serves it. It misses its goal of 40 MiB, which the check writes down, and no limit is raised for it (owner decision 1309). To stay under its limit the page program is cut: every browser loads it without the storage engine, and the prover for mail to outside addresses is a program of its own, loaded at the first such mail (owner decision 1340; being built, 2026-12-25). For a browser with its own storage the engine is a small program beside it, if it comes to 40 MB packed or less. Otherwise the whole program is loaded instead of the small one, and the owner is asked for its limit before it is opened (owner decision 1358). If measuring shows that it helps, they are built without function names, which stay readable from the unpacked file (owner decision 1349).

**D-SDK-20 (proposed).** The forwarding role is `sidecar/device`, importing connect and `sidecar/protocol/bridge` only, with the root files on the `ios_extension` leg's list, a computed closure every other root file is tagged out of, whose list, refused modules and descriptors `make check` holds and whose stripped size `make size` holds (18.10); through the root's `Id` the leg also links operator-core (owner decision 251), and with the replaying config head reader every leg runs it is held to 7.5 MiB, the budget owner decision 491 set from the measurement owner decision 251 asked for, amending 215's 6 MiB. *Why:* owner decision 197 puts the config follower and compiler in the VPN component, and only an allow-list keeps every other root init and descriptor out of the jetsam-bound tunnel.

**D-SDK-21 (proposed).** Every host that searches a repo keeps its two latest buckets synced, phones' team directory aside (D-SDK-28). Desktops and indexers keep all in the background; phones fetch it at "search more" for repos no designated indexer answers and browser tabs at "search more", both also on Wi-Fi while charging, phones in OS windows, and tabs while open only where their browser reports both conditions; ephemeral agents fetch it only at "search more"; each device may override per repo, within 18.4's caps. A condition an app or browser has not reported counts as metered and not charging. *Why:* owner decisions 154, 177 and 178; 154's per-device override covers browsers, since Safari and Firefox report neither condition and desktop browsers no network type, and ephemeral agents, whose in-memory caches would re-download all at every start; only OS windows let a backgrounded phone download tens to hundreds of MB.

**D-SDK-22 (proposed).** Apps search through `SidecarSearch` (18.5): one call streams replacing pages of hits labeled verified, confirmed, possible, near or unmatched, each naming the indexer that verified it if one did, with progress that names the bytes to fetch, any metered wait and the remote state. *Why:* gobind's limits; one implementation of masking and ranking on every host.

**D-SDK-23 (proposed).** Hosts report network and power conditions and the foreground, apps through `SetConditions` and `SetForeground` and browsers through the key-origin frame's network, battery and tab visibility, and apps grant background time through `RunBackgroundSync`; the Go core reads no platform API. *Why:* none is portable across gomobile, the C ABI and js, the OS decides when a backgrounded app may run, and without a foreground report each search opens its own contract, the timing owner decision 188's windows exist to hide.

**D-SDK-24 (proposed).** The page Worker links the search engine and keeps its search cache in its own IndexedDB store, written only by the Web Lock holder; pages receive hit views only, and the quick burner searches its buckets in memory and never fetches all. *Why:* owner decision 76's one browser runtime; eviction and Safari's 7-day rule make the cache disposable by design.

**D-SDK-25 (proposed).** Search meets 18.4's warm targets and §16.10's cold contract on phones, desktops and the page Worker, each search's masks inside its working set; §22 measures them on surrogate phones (owner decision 100) and in Safari's wasm engine before M10's exit (owner decision 169), and the remote targets on surrogates from the later of M10's and M8's exits. *Why:* the research left decryption rates on phones and in Safari's wasm unmeasured; a cold download's first hit depends on where the match lies, so only its progress, arrival and completion can be bounded.

**D-SDK-26 (proposed).** Where its network designates a search indexer that may answer, none being designated by default (owner decision 177), app hosts ask it at "search more" by default. The mode is per device and network: `on` (own indexers, then other members' that §11.14 allows, each new answering member only after the app's notice), `own` or `off`, kept in §5.9's non-derived search state, never in the config repo. Keystrokes search only the phone, and a repo none answers falls back to owner decision 155's download. *Why:* owner decisions 175 and 178; the notice and the setting make a member's disclosure of team-repo queries known and reversible without changing that default.

**D-SDK-27 (proposed).** An app host with remote search on says Hello, with feature bit 1, to an own search indexer when a search first needs it or finds its session lost, keeping no pair warm and sending no keepalive (owner decision 609); it asks its first two own indexers at once with no hedge delay (owner decision 391), waits `Search.RemoteTimeout` (3 s unmetered, 5 s metered) before the next indexer, and skips a failed one for 2 min. *Why:* the pair's contracts are accounted like any peer's, so a warm pair hides nothing and costs transfer balance (owner decision 609); the first page saves 0.5-1.5 s; and no query reaches more devices than it must.

**D-SDK-28 (proposed).** Apps reach the team directory through `SidecarDirectory`, create private repos and announce or revoke repo announcements (owner decision 181), and decide access requests through `SidecarApprovals`. Phones fetch announcements only while the view is open, ask a designated indexer at "search more", else fetch buckets and all, and lease notices for their member's targets and their own requests' notice paths, so every decision wakes its requester; past the metered cap a view shows partial coverage it can continue. *Why:* owner decisions 170, 171 and 181; approvers and requesters in the apps need wakes, and a phone cannot follow a team's cards.

**D-SDK-29 (proposed).** Drop history in the apps is admin-only, behind the server's dry run and a typed name, and on an owner-bound repo only on its owner's consented devices. *Why:* owner decisions 126 and 173; an irreversible deletion takes a person's deliberate act.

**D-SDK-30 (proposed).** Apps list the member's devices and revoke another of them through `SidecarApprovals`' `GetDevices`, `PreviewRevokeDevice` and `RevokeDevice` (18.5), bound types under gomobile and JSON in the C ABI and js, which wrap §5.4's calls under §5.6's rules: the plan's copy before the person confirms, `SignWithPresence` wherever the plan sets `Presence`, in remote mode over the act's bytes the daemon's first call returns (§5.8), its evidence the countersignature every verifier checks (owner decisions 185, 187), `authority_pending:<proposal_id>` while an AdminSet member's revocation, its target suspended, awaits other AdminSet devices' cosigns through `Decide`, and `REVOKE_NOT_CAPABLE` on hosts that are not approval-capable, the extension's alarms-only hosts among them, whose `ur native-host` relays none of these calls. *Why:* §5.6's app path had no bound call, `Decide` answering only pending items and `Core()` being Go-only; gobind's limits; and the binding must neither bypass §5.6's approval nor give a read_only or alarms-only host a signing path (§16.6).

**D-SDK-31 (proposed).** Apps check and follow internet sends through `SidecarMail`: before Send, `CheckSend` gives each recipient domain's mode, the message's encoded bytes, the DATA cap, the expected delay and a predicted outcome; after it, `GetSendResult` and the `mail_send` event give each domain's outcome, with 18.5's copy; `GetReceiverCoverage` speaks only of receiving. Report the outcome of the exact reviewed send under §15.10, observing both the pre-AN-75 and supported flows. *Why:* owner decision 125 keeps the DATA cap, so a person needs the size, the cap and the one domain it stops, at composition or before MAIL, and an inbound API cannot explain an outbound limit (meta review K04).

**D-SDK-32 (proposed).** Forwarding is authorized by a forwarding Delegation the sidecar signs for keys its VPN component generated and never exports, and runs on forwarding clients the sidecar mints as its `forward_only` children, which the VPN component refreshes itself; the forwarding key signs only that sidecar's `WindowDelegation`s, and the Delegation ends with the sidecar, its `DelegationRevoke` or a newer one (18.6, §7.9); its reader key is a gkm object the row's digest names (owner decision 202), and the component promotes a key set only once its own state shows that set's Delegation live. *Why:* owner decision 197's self-contained forwarding keeps the device one subject in policy, `ur devices` and admissions, and reuses the Delegation's signer path, reader wraps, rows, revocation and cascade.

**D-SDK-33 (proposed).** Apps reach their network's storage through `Sidecar.Storage()` (18.5): `Status`, `SetCap`, `SetCacheCap`, `SetStoreIndexer`, `Export`, `Import`, `SetFolders`, `SetBackup` and `Migrations()` with `List`, `Start`, `Resolve`, `Pause` and `Resume`, bound types under gomobile and JSON in the C ABI and js, and `SidecarEvent` kind `storage`. They render the migration bar, the wizard, the storage screen and the quiet sync status from these alone, the bar never for queued writes; a remote-mode app drives its daemon's through §5.8's `storage` methods, a cap, an import, a migration's start, answers, pause and resume and a store indexer's designation being the person's confirmed acts; an app on an Owner's device designates as store indexer a `ur daemon` its store admits, its own in remote mode, or the network's indexer enclave where its provider reattaches a persistent volume, and `Status` names an enclave holder's provider, a cloud holder's account, the holder's disk and free space, a phone's backup and what its restore needs, and a downgrade's or a lapse's grace with its end and next warning. *Why:* owner decision 816's bar, wizard, storage settings and export in every app; gobind's limits; a cap refuses the network's writes and a migration moves a store and signs its config's merge, so they stay the person's acts (D-CORE-22); and §7.9 and the addendum let an Owner's device designate any always-on daemon its island admits, or the indexer enclave, which the apps' setup offers (DESIGN-UI.md's B10). On a device that is out of its network and still keeps the network's storage (11.13.1's `back`), `OpenStorageViewController` shows that storage and its export alone, for the same person's sign-in, and every other page stays not allowed. `signed_out_storage` in `SidecarAppHostSnapshot`, in `SidecarDaemonSnapshot` and in the page Worker's admission view says that there is one, for the row that leads there. A desktop's app has no `Sidecar` then and gets the page from `SidecarDaemon.OpenSignedOutStorageViewController`; the page Worker opens `storage`, and nothing else, there (page_views.json's `after_removal`).

**D-SDK-34 (proposed; its backup rule decided by owner decision 816).** An iOS or Android app holds its Community island in its own container and serves it only while open; the island alone goes into the phone's iCloud or Google backup, sealed objects only, while the person's `SetBackup` switch is on, the default, applied through the host seam `SidecarStorageBackupHost.ApplyBackup(storeRoot, included) int32` at each start and change (QD-1563), its keys staying out but for what the platform's own keychain backup carries, so a restore opens it with that or the member's recovery code and otherwise leaves it unreadable, as `Status` and the storage screen say, Android's Google cloud backup taking it only within Auto Backup's 25 MB an app; a device that does not hold its store caches it within `Storage.CacheByteCount`, 2 GiB on phones and js legs and uncapped on desktops, over the host class's default, as each device sets; exports and imports pass through the host's `SidecarStorageFolders`, file descriptors in the folder the person picked in Files or the Storage Access Framework. *Why:* owner decision 816's answers 4, 9 and 16, the last reversing this item's first form, which kept islands out of OS backups; the core reads no platform API; and a staging copy would double an island on the phone that holds it.

**D-SDK-35 (proposed).** On Community a VPN component follows its network's store through its sidecar role, which hands it the log entries past its pin and each new base's head over an additive device RPC method that it verifies against its anchor and compiles as it does api's pages, and also the config repo's gkm objects and each paired peer's reach answer, each verified as gkm's and the pairing route's answers are (QD-1579), the latter by the statement the paired device signed for this one (§7.9's PairedReach), since the pairing stream proves nothing past the app; between the role's runs it keeps its last verified state, a policy narrowing signed elsewhere applying at the role's next run, which owner decision 816 accepts for Community, while a revocation cuts off at once through api's removal of the revoked device's clients (§7.10); compute plans and Team keep owner decision 197 as it stands, through their gates, and the trust page says so. *Why:* a Community network's api holds no log or projection (owner decision 816), the extension can link neither sockets nor the sidecar subprotocol within its budget, and the hand-off trusts the role with nothing the component does not verify.

**D-SDK-36 (proposed).** A browser's Community island is the store's place names in the origin private file system, in the bucket that holds the network's keys, written by one Worker at a time under a lock of the network's own (18.8's Islands); its room is the smaller of its cap and the origin's quota; the storage screen says the browser may clear it and that an export or a store indexer keeps a copy; exports go to a picked folder or as tar parts staged one at a time; and a page Worker before M13a, HTTPS-only, reaches no Community store. *Why:* owner decision 816 puts a browser device's island in browser storage the browser may clear; the origin private file system reads and writes file-shaped objects in place; one bucket evicts the island with the keys that open it, never one without the other.

**D-SDK-37 (proposed).** On Community, `SidecarEvs` reads the cache while the holder is unreachable, answering `EVS_HOLDER_OFFLINE` with the holder's name for content it lacks, or saying that a repo on its way to the hosted store is still moving (§11.13.1's joined row); `Write` queues, its result `queued`; and log statements, `CreateRepo` among them, need the holder, the log's sequencer. *Why:* owner decision 816's answer 3, work locally and sync later, with the words `on <indexer>, offline` and `N changes waiting for <indexer>` the app shows; a repo exists only once the holder has placed its `RepoCreate` in the log, so pushes queued into one it has not placed would have nothing to be checked against. A device that knows it is out, removed or refused by the platform, reads nothing of its cache and queues nothing; one that is only away, even past its sign-in's end, does both.

**D-SDK-38 (proposed).** The apps' cloud setup wizard runs on `Sidecar.CloudSetup()` (18.5): `Clouds`, `SignIn`, `SignInTo`, `Projects`, `SignInProject`, `Plan`, `Create` and `Resume` with a listener, `Resource`, `Status`, `Start`, `Stop`, `Resize`, `Delete` and `SetCloudKeyHost`, bound types under gomobile and JSON in the C ABI, nil on js legs but the page Worker's (18.10). `Create` is one act from the priced plan to the designation: a one-time invite in the VM's startup metadata or user data, single-use and expiring in minutes, the daemon's first-boot enrollment, a member device's admission after an enclave's verified evidence, and the IndexerSet. `Delete` refuses a store holder until its store moves or the person deletes the store too after an export offer. A remote-mode app drives its daemon's through §5.8's cloud methods, every act on the account confirmed, a start or a stop included. *Why:* owner decision 817's wizard (the clouds, sign-in, a priced plan, create with progress and status, lifecycle); gobind's limits; and a store must not vanish with a VM the person deletes in passing (owner decision 816).

**D-SDK-39 (proposed).** A cloud's sign-in is the app's act through its `SidecarConnectHost`: Google sign-in for the `cloud-platform` scope, AWS's quick-create link in the system browser. Afterwards the device keeps only a least-privilege credential for the resources it created, in its own key store, the app's `SidecarKeyStore` or the daemon's keychain. That credential starts, stops, resizes and deletes those VMs, reads their serial console output alone (D-CORE-26), and manages the list of device identities that may use it, so a revocation removes the revoked device's cloud credential at once. That credential is never in a repo, export, OS backup, reply, log or MCP result, and never on URnetwork's servers; each device signs in independently for its own credential (QD-1670). Its mechanism is DESIGN-COMPUTE.md §11's. *Why:* owner decision 817's device-only, scoped login; one browser seam for every sign-in an app runs; and a key store already protected as §5.9's are.

**D-SDK-40 (proposed).** `Storage().Pairings()` pairs a Community island with another of its network's islands: `Candidates` from sockets' list, `Start` to offer or accept, `Confirm` after the person compares the pairing number on both devices, `Unpair`, and `List`, with `Status`'s `PairedCount` and `PairingPending` and `storage` events for an incoming offer; `Confirm` and `Unpair` are the person's acts, `storage.pair` and `storage.unpair` confirmed in remote mode and never through MCP; an app pairs, and is reached, only while open; a browser island does not pair; on a hosted or a network store each call answers `STORAGE_REFUSED` (18.4, 18.5). *Why:* owner decision 816's answer 19 pairs islands with the comparison as the only trust step, which only a person can make, and `Storage()`'s shape keeps the storage screen's calls together; a page Worker listens for nothing but mail (owner decision 1150), so its paired device could reach nothing of it.

**D-SDK-41 (proposed).** On Community with no store indexer, `SidecarMail`'s calls on a device paired with the receiver go to it as §15.4's remote mail, answering from this device's sealed cache while the receiver is away and `EVS_HOLDER_OFFLINE` for a read it lacks and for every act, never queued; on an unpaired device they answer `MAIL_ON_RECEIVER`, naming the receiver where sockets' list shows it, and `GetMailPlace` tells the app which (18.5's Mail on Community). *Why:* owner decision 816's answer 25: a paired device reads the receiver's mail live and sends and makes burners through it, and unpaired devices say where mail is and offer pairing or a store indexer; remote mail runs each act where the mailbox lives, so an act queued here would run later against a mailbox and policy it never saw.

### 18.13 Open questions

**Q-SDK-1.** [X14] What runs the extension's sidecar? **Decided by owner 2026-11-03 (owner decision 26):** (a), a slimmed `sidecar.wasm` Worker, HTTPS-only first, and meanwhile (c), the native companion to a desktop `ur daemon`; never a hosted sidecar (18.8). *Residual:* 18.10's size spike, which decides C17 for the extension's streaming Worker only (owner decision 22); pages use the `sidecar_http` leg (D-SDK-19).

**Q-SDK-2.** Where does the sidecar run beside a network process (PLAN.md:28, :31)? **Decided by owner 2026-11-03 (owner decision 87):** (a), in the iOS app and the desktop `ur daemon`; network processes stay keyless (D-SDK-1). **Amended by owner 2026-11-09 (owner decision 197):** every app's VPN component (Apple's network extension on iOS and macOS, Android's VPN service, the Windows and Linux app services) runs the device's IP and port forwarding and nothing else of sidecar: its overlay address, port forwards into it, routes to other devices' subnets and its own advertised subnet, always on whenever the component runs, with no setting that turns it off, and self-contained, with its own forwarding key, taking rule changes directly so it never waits on the app (18.4, 18.6; D-SDK-32). Owner decision 87 holds for everything else, and on Android the sidecar role runs only while the app is open, as on iOS. **Amended by owner 2026-12-22 (owner decision 1097):** once the person leaves, it is paused for 5 minutes before it closes (18.4). On Community, whose log no server holds, the component takes changes through its sidecar role, keeping every state it verified meanwhile, so a policy narrowing reaches a sleeping phone's forwarding at the app's next run while a revocation still cuts off at once through api's client removal; owner decision 816 accepts this for Community, and compute plans and Team keep owner decision 197 as it stands (D-SDK-35). *Residual:* none; forwarding's budget in the iOS extension, Q-SDK-7, is decided (owner decisions 215, 216).

**Q-SDK-3.** Do phones get wake pushes? **Decided by owner 2026-11-03 (owner decision 88):** (b), content-free APNs and FCM wakes from the first app hosts (M8; 18.7). *Residual:* none.

**Q-SDK-4.** How does the ur.io quick burner run (cli/UI.md:164)? **Decided by owner 2026-11-03 (owner decision 76):** (b), an ephemeral, labeled wasm sidecar in the page (18.8; Q-CTX-2). *Residual:* none.

**Q-SDK-5.** Cross-cutting (D-REPO-2). Where does the iOS device role's code live? Even with engines in `<svc>service` packages (owner decision 104), a root-package device role links every root init and `protocol` descriptor into the iOS extension. **Closed by peer review 2026-11-04:** (b) now. The device role is the leaf package `sidecar/device`, importing only connect and a generated `sidecar/protocol/bridge` (D-SDK-20); the root never imports it, and the iOS extension links neither the root nor `protocol`. Conditions: `protocol/bridge` imports only std and protobuf (owner decision 52's test); `make check` fails the ios_extension leg if its deps include the sidecar root or `sidecar/protocol`; `make size`'s 1 MiB gate stays and passes at M4; §2.10 gains the routing-integrity row; §17.10's `sidecar.Bridge` becomes `device.Bridge`. Owner decision 197 then put the config follower and compiler in every VPN component, so the extension links `sidecar/device` with the root's forwarding files and `protocol`'s config, acl, evs and gkm descriptors under 18.10's allow-list, the root still never importing `device/`, and the size gate follows owner decision 215. *Residual:* none.

**Q-SDK-6.** May a phone or browser ask one of its network's indexers to search all and return verified hits, instead of downloading all and showing possible matches? **Decided by owner 2026-11-05 (owner decisions 175, 177, 178):** (c), amended: in v1 a phone's "search more" asks one of its network's designated indexers that reads the repo end to end over the sidecar subprotocol (Required mode) and gets verified hits, an owner-bound repo only on its owner's consented device, replies padded to 16 KiB steps (§11.14's remote search, with 18.4's notice and setting); a network has no indexer by default, so by default a phone downloads all and shows possible matches (owner decision 155), as it does whenever none is online (options (a), never, and (b), later and opt-in, not taken). Browser tabs, whose Workers carry no connect client, keep the download (18.17's Later). *Residual:* none; connect's byte reports are owner decision 176 (§6's Q-PROTO-4).

**Q-SDK-7.** Cross-cutting (§4.7, §22.9). What budget does forwarding get in the iOS network extension, now that owner decision 197 has it follow the config repo and compile its own rules there? **Decided by owner 2026-11-10 (owner decisions 215, 216):** (a), one implementation of the rule table, with measured numbers: the `ios_extension` leg adds at most 6 MiB (6,291,456 B) of executable, measured stripped as the shipped binding is, and the signed extension's ceiling rises from 50 MiB to 54 MiB (56,623,104 B) (owner decision 215); a compile in the iOS and macOS network extensions is admitted only when 5 × rows + 2 × head + 1 MiB fits a 10 MiB cap and the room under a 30 MiB process ceiling, about 4,300 devices at the tunnel's connected baseline, and a larger network keeps its last verified state on that device, applies every revocation it can check and raises `bridge_alarm`, never going pending for a statement that waits on a compile (owner decision 216). A second follower in `sidecar/device` (b) and the app compiling on iOS (c) were not taken; 18.10, §4.7 and §22.9 carry the numbers. **Amended by owner 2026-11-16 (owner decision 491):** the Apple extensions read a base's config head with the replaying head reader every other leg runs, with which the leg measured 7,009,216 B, so its budget rises to 7.5 MiB (7,864,320 B), measured stripped; the 54 MiB ceiling stays. *Residual:* none; a compile past the cap for larger teams on iOS, and a read-only evs core for the leg's reader, are review-phase work.

### 18.14 Departures from PLAN.md

- **Machines in the person's own cloud on ur.io (owner decision 1427).** The page Worker has `CloudSetup()` as the apps do. What speaks to Google Cloud and AWS is a program of its own, `sidecar-cloud.wasm` (sidecar's cloud_program.go), which the Worker loads only for this. No step runs on our servers, and the page gets neither key nor token.
  - *Key.* A machine's key in a browser is a WebCrypto P-256 key that can't be exported, in the key origin's IndexedDB. When the browser's data is cleared it is lost, and the person signs in to the cloud again, there or on another device, or manages the machine in the cloud's console.
  - *Sign-in.* The page shows the cloud's address as a link that the person opens in a tab of its own. Google answers a browser's client in the address's fragment, with an access token that ends by itself and a random state that is used once and belongs to the one sign-in that waits. No refresh token is asked for. The answer comes to the key origin's page `/v1/cloud-return`, which clears the address at once, loads no script but its own, sends nothing out and hands the answer to the Worker. The token stays in the Worker's memory and is ended at Google when the setup ends. The AWS stack's “Return to ur.io” comes back by the same page.
  - *The person's yes.* The key origin's sheet (18.8) names the account or project, the machine, what a month of it costs where the act costs money (make, start and resize) and what a delete loses, from the values the core acts on. It asks for the passkey for what starts to cost money or loses data: make, start, resize and delete. A press in the sheet is enough to stop a machine, to take one off the list, to say that it was deleted in the console, and to try again a making that already had the passkey, unchanged.
- **PLAN.md:13 ("all service code goes in the root").** The forwarding role's packet side is the leaf package `sidecar/device`, which apps' VPN components link with only the root's forwarding files, as §4.15 records (Q-SDK-5, closed by peer review; D-SDK-20; owner decision 197).
- **PLAN.md:28 ("in the background ... as a web worker").** The extension's Worker follows ur.io's page Worker (M4) and its native companion (M8); Firefox's is session-scoped (Q-SDK-1).
- **PLAN.md:28 ("used directly by the apps").** Desktop apps use the `ur daemon`; iOS runs the sidecar in the app, not the tunnel, and every app's VPN component runs only forwarding (Q-SDK-2; owner decisions 87, 197).
- **PLAN.md:31 ("initial goal", abstractions "that the Sidecar struct implements").** `device.Bridge`, not the whole `Sidecar`, implements `deviceBridge` (Q-SDK-2, Q-SDK-5), and sdk exposure arrives at M8, after M4's dark seams (Q-PHASE-1).

### 18.15 Interfaces

**Android fill window (QD-1705, QD-1828, QD-1829).** Open the Sidecar for one fill request, use the key store and any device unlock or biometric check required by the system’s flow, answer from `Book()` and `Codes`, and close it immediately. Passwords, one-time codes and passkeys share that window. Keep the vault in the Sidecar’s store. Budget for cold start. Preserve B8’s separate pairing and receiver availability limits on creating addresses. The iOS rules stay as specified.

On 14 December QD-1828 and QD-1829 settled which requests that window answers. A native app’s form names no site, so the person first picks a login in Burner’s sheet. The app then fetches that login’s site’s `assetlinks.json` over HTTPS and fills only if it delegates `get_login_creds` to the requesting package and every current signer. It keeps nothing of the fetch. A web domain counts only when a listed browser reports it. The list is a settings default of browser packages and release-certificate SHA-256 values, taken from the privileged-browser list Android’s Credential Manager uses, and the owner reviews it each release. Any other app or browser gets no fill.

- **Provides:** the `sdk.Sidecar` API, gates, state reasons and approval kinds, `Storage().Pairings()` and `SidecarMail.GetMailPlace` (owner decision 816's answers 19, 23 and 25), a revocation proposal's cosign included; the member's device list and revocation (`GetDevices`, `PreviewRevokeDevice`, `RevokeDevice`) with its copy; `SidecarDiscovery`, a desktop app's view of §17.7.1's discovery with its share and switches; `SidecarSearch`, the search policy, conditions and windows, remote search's requester side (modes, notice, `GetIndexers`, the foreground Hello, merged states) and the key origin's search operations; `SidecarDirectory`, `CreateRepo`'s `private` and access-request approvals; the drop calls and `History`'s states; the send check and results (`CheckSend`, `GetSendResult`, `mail_send`) with their copy; `deviceBridge`, forwarding's setup (its keys, the forwarding Delegation, the forwarding client and the hand-off), the VPN component's `Device` handed at each start (`SetForwardingDevice`) and the forwarding key store's constructor for C ABI hosts (`NewDeviceLocalWithForwardKeyStore`), its following, compile and signing in the VPN component, posture, zone and local addresses, `BridgeHost` in `DeviceLocal`, bridge status; the forwarding leg's file and descriptor lists; the hosted mark; the browser sidecar, its key origin, the poll lease, the ephemeral reap predicate and the close capability, and the native host; the wake dispatch and payload; 18.4's per-host log retention (§5.9, §7.9); 18.9's host list; the `sidecar_http` leg; edge-login signatures (§13.7), in remote mode through §5.8's `tls.edge_login.sign`; `Storage()` (`SidecarStorage`, `SidecarMigrations`, `SidecarStorageFolders`), the `storage` event and the copy of the quiet sync status, `on <holder>, offline` and `Storage full on <holder>`, the bar's, wizard's and storage screen's seams, each host's island and cache, browser islands and their export, the Community follow hand-off to VPN components, and Community wakes (owner decision 816); `CloudSetup()` (`SidecarCloudSetup`, `SidecarCloudSpec`, `SidecarCloudPlan`, `SidecarCloudResource`, `SidecarCloudListener`) and the keeping of the wizard's credential in the device's key store (owner decision 817).
- **Consumes:** §4 (C4, C5, C8, C14, C16, C17, `make check`'s legs, `make size`); §7.9's forwarding Delegation, §7.4's `forward_only` mark, §7.8's config-read exchange and §10.5's forwarding key holder (owner decision 197); §5 (gate, alarms, control mode, pairing, `SidecarHost`, every-leg types, `SidecarApi` and `sidecarTokenManager`, store states, §5.4's device revocation calls); §6 (the hint script's `tok` and `live`, `PollResponse`, `POST /sidecar/close`, `HeadCheckProof`'s 64 KiB); §7 (marks, P0 stages and DPoP, the ephemeral mint and its `close`, the exchange, admissions, `read_only`, the log's fold and retention, recovery windows and `RecoveryVeto`, projection, the reaper); §8.5, §8.9; §9-§11; §12.9; §14-§17; §19; §20.8; §11.14's search engine and remote search, §5.9's index cache and non-derived search state; §16.11's directory; §11.7's and §11.13's drop; §11.13.1's storage service, local stores, migration engine and export, §11.12's clashes and merges, §11.4's cache and §11.11's write queue, and §9's `evs/store` socket (owner decision 816); DESIGN-COMPUTE.md §11's cloud adapters, images, evidence, admission and kept credential, §7's one-time enrollment invite and DESIGN-COMPUTE.md §25.5's browser seam (owner decision 817).
- **Subprotocol messages:** `SearchRequest` (`SEARCH`, 0x1404) and `SearchReply` (`SEARCH_RESULT`, 0x1405) (§6.11, §11.14): app hosts send requests to designated indexers and take replies, as requesters only, never serving (M10).
- **API routes:** `POST /sidecar/push-token {platform: apns|fcm, token}` (Client; sets or, when empty, deletes the caller's wake token; M8).
- **Tables:** `sidecar_push_token(client_id, platform, token, rev, update_time, removed_time, slot)` (api; migration ≥926, §19's MG8; `rev`, 18.7's revision; `slot`, the hash slot of `{scp_<C>}`, indexed for 18.7's reconcile, and `update_time` for its sweep; a removal keeps the row as a tombstone without platform or token; no foreign key: each path that removes a client tombstones its row and sets `removed_time` in that transaction, and 18.7's sweep deletes the row 24 h later); `network_client_lease(client_id, seen_time, close_sha256)` (api; MG1, with the auth keys that mint the first ephemeral clients; read by the reaper; deleted with its client; 18.8); Redis `{scp_<C>}live` and `{scp_<C>}ack` (publishers), `{scp_<C>}tok` and `{scp_<C>}tokrev` (the token projection and its revision, which api, the push sender and taskworker change only through 18.7's apply script), `{tokgen_<n>}` (taskworker's 16,384 per-slot sentinels) and `{wakeq_<shard>}` (owning services, evs included, write; the push sender reads; 18.7); `{scp_<C>}hb` (api, the poll lease; 18.8).
- **Services and config:** `CheckOrigin` on connect's H1 upgrader (18.3); `https://ur.io` and the key origin `https://sidecar.ur.io` in `cors_origins` (warp/services/services.go:676) for api (auth included), evs and gkm; dns as the fourth service, for `GET /dns/zone` and `POST /dns/key-record` alone and the key origin alone, by its own `api.browser_origins` in dns.yml and never the lb's list, which would open every route of the block: a browser alone has to see which of the network's addresses DNS refuses mail for, to take back one that nobody burned (§15.9), and to publish the key it receives mail with (§15.6), and each call is the token's network's and sidecar's as it is everywhere else; sockets as the fifth, on its three routes for a page's mail and store (D-SOCK-18), by connect.yml's `browser_origins`, which names the same page to connect; the lb's CORS headers extended additively (warp/warpctl/config.go:2136-2138): `Access-Control-Allow-Methods` gains PUT and DELETE, `Access-Control-Allow-Headers` `DPoP`, `If-Match` and `If-None-Match`, and `Access-Control-Expose-Headers` `ETag`, `Retry-After` and `Date`, the last so a page Worker signs its DPoP `iat` by api's clock as every other leg does (§7.4; owner decision 488), the lb still sending no `Access-Control-Allow-Credentials`; warp's services.yml list of exact hosts the lb sends no `X-Frame-Options` for, which mmm.yml's fragment gives `sidecar.ur.io` (18.8; owner decision 486); the key origin's loader, CSP and frame-ancestors, the page Worker, its label and `hosts/v1.json` (mmm), with ur.io/app's signed-out page on mmm's `sidecar` branch, which owner decision 223's minimal page joins (owner decision 820): the served-code label, the key-origin frame, the sign-in hand-off, a record list, one record view and download links, unstyled beyond the site's layout, its visual design out of scope (owner decision 223), and below sign-in the apps and the `ur` CLI's install command with the release key's fingerprint; extension `offscreen` and optional `nativeMessaging`; native-host manifests for URnetwork's extension ids only; APNs and FCM credentials (§19). Move the web paths with the UI owner under §4.10 and preserve both www hosts (§19.5 W10).
- **App work this design assumes (out of scope; external releases, §23):** running forwarding in every VPN component (Apple's network extension on iOS and macOS, Android's VPN service, the Windows and Linux app services) whenever it runs, with no setting that turns it off, its keys and state in the stores §5.9 names, and Android's VPN service in a process of its own (owner decision 197); `GetBridgeRoutes`, a chosen RFC 1918 block included (owner decision 132), lifted from §17.3's tun exclusions (Windows: WFP permits; Linux: the complement set), and `SetBridgeLocalAddresses` from the platform's routes and DNS settings; 18.4-18.7's seams (receiver, the composer's send check and results, autofill as each platform's password and passkey provider from the owner's vault entries, passwords, one-time codes and passkeys at launch (§15.8; owner decision 917), on Apple's by copying from the app for now (DESIGN-UI.md Q-UI-10), push, approvals, alarms, presence key, §5.8's pairing); re-minting the device client after its forwarding role's first state (18.6); for search, 18.7's OS windows and conditions, the metered prompt with its byte count, labels for possible matches, 18.4's notice and setting, the indexer list and "verified by" labels; the directory view and access-request approvals; the drop dialog and pending drops' cancel (18.5); on Community, the migration bar, the wizard, the storage screen and the quiet sync status from `Storage()`, as DESIGN-UI.md draws them, the folder pickers with their kept access (18.7's storage hosts), the backup switch applied to the island's directory alone (18.7's storage hosts), and ur.io's export writer (18.8's Islands; owner decision 816); the cloud wizard's and management screens, Google sign-in for the `cloud-platform` scope with Google's verification of the app, and the quick-create link in the system browser (owner decision 817); and, as prerequisites of §7.4's stage 2 (M3), 18.7's credential rules: the desktop app release and the extension release that stop persisting `by_jwt`.
- **Assumptions about other sections:** §14 sends the extension's outbox mail as it does phones'; §6.8's hint script returns `tok` and `live` for 18.7's enqueue; §16.6 defines approval-capable hosts and the presence profiles; §5.6's `recovery_window` and §7.9's `RecoveryVeto` cover an admission by a binding the cascade restored as they do a recovery-signed authority statement, and §7.9's cascade list names each device that sealed to a binding it voids (owner decision 149); §17.10's `BridgeHost` and `BridgeStatus` live in `sidecar/device`, which D-SDK-20's tunnel may import; §5.8's control mode carries a remote-mode app's forwarding setup (18.6) to its daemon, which signs the forwarding Delegation and mints the forwarding client for that app alone, and its table registers TLS's `tls.edge_login.sign` as a Confirm method (owner decision 489); §17.4 carves the local addresses `SetBridgeLocalAddresses` passes; §7.7's ephemeral mint inserts the lease row and §7.8's responses return its `close` once, §7.10's ephemeral job applies 18.8's predicate, §6.16's poll writes only the lease, never `network_client`, and §6.18 phases `POST /sidecar/close` with it (M1); §19.7 lists `network_client_lease` in MG1; §7.9's fold bounds the log tails 18.4 keeps, and FS-17's phone holder answers a `HeadCheckProofRequest` from them; §22.7's Redis-write assertion admits the `{wakeq_}` entries evs writes (18.7); §19.4's token row defers to 18.7's steps 0, 5 and 6, and its sender tombstones a token on a vendor 410 only while the row still holds the revision it read; FS-36 kills one master and restarts one from an older dump, and expects a count only for step 2's failed XADDs, and FS-120 delays applies past later commits; each path that removes a client (§7.10) tombstones its token row in that transaction; §19.10's api step raises every row's rev by 2^32 after a Postgres restore; §22.9's Browsers row opens two tabs on one network (18.8's instance rule); §5.8's control mode carries `Search` streams, status and policy calls to the daemon (18.7) and returns untrusted hits' text to a caller that asks for it; §6.4's control contracts carry SEARCH where reach does not (D-PROTO-21); §11.14 owns remote search's eligibility, failover and merge and cites 18.4's notice; §16.11 defines the directory, its notices and their `q/` leases; §5.4 carries the new event kinds and fields and the `Directory` and remote-search settings, and §5.9 keeps 18.4's overrides, modes and notice answers in its non-derived search state; §5.4's `Devices`, `PreviewDeviceRevoke` and `RevokeDevice` carry §5.6's rules and `REVOKE_` codes, and §5.8's control mode carries a remote-mode app's revocation calls and presence evidence to its daemon, the first call returning the act's countersigned bytes under Presence (D-SDK-30), and §7.9's presence row and §6.9 define the countersignature that `SignWithPresence`'s evidence becomes (owner decisions 185, 187); for owner decision 816, §5.4 carries the `storage` event kind with its `SidecarStorageState`, which `SidecarStorageStatus` binds, and `Storage.CacheByteCount` and `Storage.CapByteCount`, §5.8's `storage` methods take a migration's destination where it offers choices and answer a migration's repos, clashes and `Readmit`, and §5.9 keeps a held store at `<state>/store/<network_id>/` and the person's caps in its `storage.state`; §11 answers `EVS_HOLDER_OFFLINE` at once where its own reads wait, and `queued`, defines a migration's ids, states, clashes, `Readmit` and which devices drive it, and tells each device its network's store indexer, its holder's reachability, and the holder's store bytes, cap, disk size and free space and, for an indexer enclave, its provider and its grace's end, which §5.4's `SidecarStorageState` then carries; §7.9's store designation takes, from an Owner's app, a daemon its island admits or the network's indexer enclave on a provider with a persistent volume (owner decision 816's addendum), and DESIGN-COMPUTE.md §11.10 says which providers qualify; §17.8's forwarding roles take Following's community pages; §6.8 takes a holder's wake request; §8.9, §2 and the trust page state that a Community policy narrowing reaches a sleeping phone's forwarding at its app's next run, which owner decision 816 accepts, and §7.10's revocation removes the revoked device's clients at api at once; §20.7 and §11.13.1 give a lapse 90 days with warnings 30, 7 and 1 days ahead and a downgrade 30 with warnings 7 and 1, either ended by paying, which `GraceKind`, `GraceEndMillis` and `GraceWarningMillis` carry. For owner decision 816's answers 19, 23 and 25, §5.8's `storage.pairings`, `storage.pair` and `storage.unpair` back `Pairings()` and `ur pair add|rm|ls`, `storage.pairings` a plain read and the other two confirmed acts; §5.6's pairing row gives a pairing's number from the network id and the two identity keys; §7.9 admits a paired device for reach alone and retires pairings at a store's designation; §9 lists live listeners on `evs/store` and `smtp/25/mx` for the network's clients; and §15.4's remote mail answers a paired device's `SidecarMail` calls, with `EVS_HOLDER_OFFLINE` while the receiver is away and `MAIL_ON_RECEIVER` on an unpaired device. For owner decision 817, DESIGN-COMPUTE.md §11 sets the kept credential's mechanism per cloud, its scope included (the VMs' lifecycle, their serial console read-only, the list of device identities), each plan's sizes, images and egress path and the price sources, and lists a cloud enclave in `Enclaves()` as a customer-cloud enclave; §7 issues the one-time invite, single-use and expiring in minutes; §5.8 registers the cloud methods, Create, Resume, Start, Stop, Resize and Delete among its confirmed acts; §5.9 keeps the daemon's cloud credential in its keychain; and DESIGN-UI.md draws the wizard and management screens.

**What a site is** has its rules in one package, `sidecar/fill`, for Android, Apple's extension, the browsers and Windows.

### 18.16 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| `sidecar.wasm` misses its goal or starts slowly | High | High | `sidecar_http` leg from M1; spike before M4; C17 only for the extension |
| An iOS tunnel jetsam regression reaches users unmeasured, now that forwarding compiles there (owner decision 197) | High | High | `make size` from M4; surrogates (owner decision 100); the forwarding leg's file list and budget (D-SDK-20; owner decisions 215, 216, 491); a compile past its cap keeps the last verified state and alarms |
| A compromised VPN component forwards as its sidecar and reads the config until its forwarding Delegation ends | Low | Medium | the forwarding key signs only that sidecar's delegations, and its client is `forward_only` (D-SDK-32); no mail, evs data, identity or recovery key there; `DelegationRevoke` or the sidecar's revocation (§2.10) |
| Android's VPN service shares the app's process, so a compromise there reaches the sidecar role while the app is open | Medium | High | app work runs the service in a process of its own (18.15); forwarding's keys under their own alias and files (§5.9) |
| Phone-only burner users miss mail, as wakes are throttled or dropped | High | High | owner decision 12's copy via `GetReceiverCoverage`; mail indexers (owner decision 150); 18.7's deferred check (WK2) and per-slot reconcile; token projections in revision order, swept each pass (WK5) |
| Installed apps or the extension leave admin credentials agent-readable | Medium | Critical | D-SDK-11; §7.4's stages (owner decision 45) |
| An XSS or extension in ur.io reads decrypted views while it runs | Medium | High | key origin, exact-origin messages, CSP (D-SDK-18); disclosed (§2.10) |
| A rarely opened page Worker waits for a delivery to its new key before it shows new records (KF5), or finds itself revoked once a newer browser was let in after 90 days (§7.10's stale row) | Medium | Low | any holder that is awake delivers; re-enrollment through a consented device, or with self_admit off an admin's; sign-out revokes it |
| Phone users take possible matches for matches | Medium | Medium | labels; trigram-overlap ranking; confirmation on open (D-SDK-22); a designated indexer's verified hits where one is online (owner decision 178) |
| No indexer is designated, so phones download all | High (the default, owner decision 177) | Medium | owner decision 155's model; the app's indexer prompt names remote search; `ur indexer add --services search` |
| Members accept the notice without weighing it, and their team-repo words reach a team indexer's holder | Medium | Medium | own indexers first; the notice names the member, the device and the repos; per-device `own` and `off`; owner-bound repos never (D-SDK-26) |
| An indexer is offline when needed | Medium | Low | the foreground Hello; own failover; a fallback no worse than the default (D-SDK-27) |
| Remote search misses 18.4's targets on distant or congested links | Medium | Low | local buckets answer first; §22.8's netem runs; one step a reply |
| Search misses 18.4's targets on mid-range phones or in Safari's wasm | Medium | Medium | §22's gate on surrogates (owner decision 100); buckets answer first (D-SDK-25) |
| A phone's all partition crowds its storage | Low | Medium | 18.4's 256 MiB and 10% caps; 30-day eviction |
| Safari's 7-day storage cap deletes an occasional user's page Worker, keychain and token included, and on Community its island (owner decision 816) | Medium | Low; High for a Community island no export or store indexer keeps | re-enrollment through a consented device; persistent storage where granted; stale leaves removed after 90 days (18.8); the storage screen's clearing note, export and a store indexer (D-SDK-36) |
| A Community device's island is lost with its device where no OS backup, export or store indexer holds it, as with the backup switch off or an Android island past Auto Backup's 25 MB (owner decision 816; D-SDK-34) | Medium | High | the backup switch, on by default; the storage screen says where the data lives and what a restore needs; export to Files, the Storage Access Framework or a folder; a store indexer; the compute plans' and Team's hosted store |
| A restored island cannot be opened, no recovery binding standing and no keychain backup carrying the keys | Medium | Medium | `BackupRecovery` and the storage screen say so ahead of time; the recovery code's setup (§5.9) |
| On Community a policy narrowing signed on another device reaches a phone's forwarding only at its app's next run, and no gate covers the wait (D-SDK-35) | Medium | Medium | accepted for Community (owner decision 816), the trust page saying so; a revocation cuts off at once, the revoking device removing the revoked device's clients at api, which every gate refuses (§7.10, §8.9); the hand-off at every run of the sidecar role, desktops' through their daemons |
| A phone holding its island is closed, so the agents and servers it admitted, and the devices paired with it, wait | High | Low | queued writes; the bar and the storage screen offer a store indexer (owner decision 816) |
| A device paired with the mail receiver reads and sends mail only while the receiver is online, and a delayed or missed wake leaves the app waiting for its next foreground poll (D-SDK-41) | High | Medium | the sealed cache shows what was read, `on <Receiver>, offline`; unsent drafts kept; the app offers a store indexer, whose mail every device reads with wakes |
| The one-time invite in a cloud VM's startup metadata is read by anyone who can read that project's or account's metadata | Medium | Medium | single-use and expiring in minutes; the wizard proposes admission only for the sidecar the VM's own serial console names, which only the account's credential reads (D-CORE-26); admission still needs a member device's approval, an enclave's after its verified evidence (owner decision 817) |
| A revoked device keeps reaching the person's cloud VMs with its credential | Low | Medium | each credential-holding device removes the revoked device's identity from the resource's list at the revocation (18.5's revocation) |
| The only device holding a cloud credential is lost, so no app can stop, resize or delete the VMs it made | Medium | Medium | Sign in again on any device or use the cloud's own console (D-SDK-39) |
| The person's cloud account stops a store-holding VM, unpaid or over quota | Medium | High | an outage as any device's: caches and write queues carry on; `Status` and the storage screen name the cloud's reason; `Start` once the account is in order (owner decision 817) |
| Google's verification of the app's `cloud-platform` scope delays Google Cloud sign-in | Medium | Medium | AWS's quick-create meanwhile; §23.7's lead time |
| A provider store enclave stops for want of balance, and its store is lost with the volume the adapter deletes at the grace's end if it is neither moved nor paid for | Medium | High | the storage screen's countdown to `HolderEndMillis` and its plain words; the bar's wizard offering a move to a device or another indexer before the grace ends; caches and write queues meanwhile; exports (owner decision 816's addendum) |
| A phone's export over the Storage Access Framework, one call a file, is slow, as §11.13.1's export writes each object as its own file | Medium | Low | resumable exports writing only what the folder lacks (D-SDK-34) |

### 18.17 Phasing

The Android Developer override is debug-only. AN-2 supplies the SDK availability answer in any build. Enforce AN-34 and §5.9 before forwarding (§18.4).

**What is still missing from each app (owner decision 1148; 2026-12-23).** A person with any one app, or with `ur` alone, should be able to use the whole product. This list was read from the code, not tried in the apps. Work on a branch that hasn't joined counts as missing.

| What a person does | Where it's missing |
|---|---|
| Start a network | every app; only `ur login` does it (§7.9) |
| Hold the free plan's storage on this device | phones and ur.io (18.8) |
| See the devices that wait, and let one in | every app and `ur`; `ur` can let in a browser |
| Approve what an agent on this computer asks | the Windows, Linux and Mac apps; `ur` on Windows, and on Linux without a security key; the computer's own unlock is to do it (owner decision 1151) |
| Make a recovery code, and come back in with it | every app; `ur` has both |
| Replace lost keys on a device that is still in the network | everywhere |
| Bring an export back | everywhere (§11.13.1) |
| Take everything out | everywhere until owner decision 1497’s copy is joined (§11.13.1); it is written for every app, ur.io and `ur`, its tests not run (2026-12-27) |
| Remove a device | ur.io |
| Stop a site's charge | everywhere but Android |
| See the compute balance, buy credits or a compute plan | iPhone, Mac, Windows and Linux |
| Create or buy a Team | everywhere |
| Use programs, templates and skills; choose a model, its providers, a mentor or a reviewer | iPhone, Mac, Windows, Linux and ur.io, which only lists programs |
| Manage a Team, and use Bridge | iPhone, Mac, Windows, Linux and ur.io. On ur.io Bridge first shows devices, what they offer and the rules, and then adds a rule with the person's passkey (owner decision 1165). On ur.io a person is invited and removed in the key origin's own sheet, which says whom, as what and in which Team from the log that the browser verified: ur.io's page names ids, has the server do its half with the person's sign-in, and hears the outcome alone, never the passkey's question or an invite's link. Who may do either is the core's rule, the apps' own (`removalRefusal`, `CheckMemberInvite`). The Team's page is to have a switch “Members' own keys”, one extra name in the Team's list of allowed providers (DESIGN-COMPUTE.md §16.4), so that providers added later aren't switched off with it (owner decision 1210; not built yet) |
| Tune a model's settings (DESIGN-COMPUTE.md §55) | computers, a phone while its app is open, and ur.io while its page is open (owner decisions 1207, 1226, and 1430; DESIGN-COMPUTE.md §55.17; in no released app). From ur.io and every app a tuning on another computer of the person is to be possible (owner decision 1291; DESIGN-COMPUTE.md §55.16; not built to the end yet) |
| Rent a cloud computer from URnetwork | not on a free network: it keeps its own log, so our server can't check the approval. The page says so and offers the person's own Google Cloud or AWS (owner decision 1213; the refusal is written in the core, its test not run yet, 2026-12-25) |
| Join a Team by its invite | `ur`; on iPhone, Mac, Windows and Linux the invite opens ur.io |
| Turn mail off for the whole network | everywhere (§15.6; owner decision 1166) |
| Receive mail | every app, `ur` and ur.io: the device asks for the permission once, and it lasts until mail is turned off, the device is removed or an admin takes it back (§15.5; owner decision 1152). A phone receives only while its app is open and ur.io only while its page is, on the free plan as the network's one receiver, into the storage that the device keeps itself (§15.6; owner decisions 1150 and 1440) |
| Send mail to other people's addresses | nowhere, once the prover is built into every app and ur.io (§14, D-SMTP-18; owner decision 1214; being joined, 2026-12-25). Until then the mail of a phone and of ur.io waits for a computer of the network |
| Read, write, search and block mail; see a login's password | `ur` |
| Change the settings for approvals, privacy, disclosures, memory and devices | ur.io, which can't save what every agent follows either (below) |

The owner's own example is `ur`: from it alone a person should be able to make an address, send and receive (owner decision 1148).

Since 2026-12-26 (owner decision 1430; written, its tests not run yet) `ur` also makes, buys and deletes a Team, leaves one, makes and ends the keys that bring devices in, changes the account's name, deletes the account, lists and ends its sessions, API keys and connected apps, sets up an own domain's mail with the records and their values, changes the agents' settings, erases a support record, goes through the senders worth a look, tells which programs finished, answers the code of a `ur login --device` or `ur admin --device` in place of the page, and asks for an approval where the command waits for it. The server takes these acts on the account, on a Team's making and end and on a domain's mail host only from a signed-in person, so `ur` asks for the sign-in on the terminal, for that one command, keeps it in memory alone and ends it afterwards. An agent's program is refused.

Some limits stay. A phone or a browser holds storage and receives mail only while the app or the page is open (owner decisions 197, 1150), and a browser may clear what it holds. A web page can't open the computer's files by their path. An app from the Mac App Store, Flatpak or an AppImage carries no `ur` (DESIGN-UI.md), so alone it has no Burner, Bot or Storage until every desktop app runs the sidecar inside itself (§18.4; owner decisions 1218, 1227; not finished).

**What every agent follows, on ur.io (owner decision 1179; built, in no released app, 2026-12-29).** A page that saves the person's instructions, a changed memory or the defaults for agents asks for the person's passkey, once for each save.
- *Takes it:* the instructions, the text of something remembered, switching memory on again, and a default that raises a limit. A changed text takes it even when it is emptied, because it can hold limits the person set for their agents.
- *Takes none:* erasing something remembered or all of it, switching memory off, lowering a default, and a save that changes nothing.
- *What counts as raising a limit* is judged against the value stored at that moment. A value that can't be read counts as raised.
- *Without a passkey in that browser* a save that needs one is refused.
- *The limit, accepted by the lead for this release.* The passkey check binds the person's approval to the vault, the kind of save and the exact content that is saved; it doesn't prove what ur.io's page showed beside the browser's passkey window. The same holds for removing a device from the page, whose approval is bound to the revocation itself. Inviting and removing a person of a Team are outside this limit: the key origin's sheet shows them, and its yes names what was shown.

**Mentors, reviewers, programs and models, on ur.io (owner decisions 1183, 1185; built, in no released app, 2026-12-29).** These saves take the passkey in the same way, once for each save.
- *Takes it:* choosing or changing a mentor or a reviewer, taking a reviewer away, and saving any version of a program: its text, agents, models, limits, reviewer, or an import. Also saving which models the person's agents use, the `models` key of their config (DESIGN-COMPUTE.md §16.4).
- *Takes none:* taking a mentor away, marking a favorite, erasing a program, and a save that changes nothing.
- *A schedule* keeps the approval it has (DESIGN-COMPUTE.md §29.10).
- *A save nobody declared.* In a browser the core refuses every save of these files that wasn't declared as one of these.
- *Accepting a provider's disclosure (owner decision 1186; built, in no released app, 2026-12-29)* takes the passkey too, once for each acceptance: the disclosure says what that provider sees, and later runs go to it without asking. Withdrawing it takes none. One press that accepts and saves takes one passkey, whose sentence names both.
- *Two acts that count as one of these saves.* "Always use this other provider" in a run counts as saving the models, and going on with a paused check of a template counts as saving a program.

**After a card payment page was opened in the browser (owner decision 1184; built, in no released app),** every app's plans or credits sheet shows that payment alone. DESIGN-COMPUTE.md §48.18 holds the rule.

**ur.io/app in a narrow window (owner decision 1182; built, in no released app, 2026-12-29).** Below 760 px, which zooming to 300% or 400% reaches as well, the side menu of the app with five tabs becomes a rail of icons, 56 px wide, each with an accessible name. What stands under the menu goes behind one button at the rail's foot, and the beta line folds to its tag. No page scrolls sideways at 320 px. People without Sidecar keep today's menu.

- **v0, CLI hosts (M1-M4):** §5.17's daemon; 18.8's lease, reap predicate and close capability, with `POST /sidecar/close`, for §7's first ephemeral clients (MG1, M1); 18.7's credential rules, in the desktop app and extension releases, before §7.4's stage 2 (M3); M4's dark seam, posture, zone call and id refusal in `sidecar/device`, with the forwarding leg's file and descriptor rule; 18.9's host list with C8 (M4); `make size` from M4, at the budget owner decision 491 set.
- **v0, ur.io (M4, RS1):** ur.io/app's signed-out page, with owner decision 223's minimal page in it (owner decisions 223 and 820), and its `read_only` page Worker in its key origin (18.8), signing in by the ur.io session's hand-off (owner decision 219), on the `sidecar_http` leg (import rule from M1, size measured from M2) within 18.10's gate or miss rule; it opens a vault record in a hosted store, while a Community network's page reaches no store until M13a, which brings both C4's reach to its holder over `evs/store` (D-SOCK-18) and the page Worker's own island (18.8's Islands; owner decision 816).
- **v1 (M6, RS2):** `GetDiscovery` in the desktop apps beside `ur daemon` (§17.7.1; owner decision 778); the team console on that Worker, with the directory's read-only views; the `sdk.Sidecar` shell, dark, with `SignEdgeLogin` for §13's `members-device`, app hosts joining it at M8; the directory's seams (`SidecarDirectory`, `CreateRepo`'s `private`, access-request approvals; §16.11's announce entries), in app hosts from M8; after M8, §17.9's egress spec on app devices.
- **v0, app hosts (M8, BS1):** Android and iOS local mode; desktop remote mode with §5.8's pairing, the macOS app's included (owner decision 493); forwarding in every app's VPN component (owner decision 197): its keys, setup, the device handed at each start (owner decision 490), forwarding Delegation and forwarding clients, its own following, compile and signing, posture and private names on app paths, with §12.9.1's DNS-SD names owned there and answered NODATA (owner decision 778), hosting after C16 in the device client's network, iOS links after §22.9; Android's sidecar role only while the app is open; `SidecarApprovals` and alarms (owner decision 126), with the member's device list and revocation and, in team networks, revocation proposals' cosigns (D-SDK-30); wakes (owner decision 88), directory notices' included, and the directory view's policy; the receiver and coverage APIs and the indexer prompt; from M9, the send check and results (§14.5); the quick tools; the native companion (owner decision 26).
- **v1, M10 (owner decision 169):** 18.4's search policy and targets, `SidecarSearch`, conditions and 18.7's windows on app hosts, and remote search's requester side (modes, notice, `GetIndexers` and the Hello a search sends), at the later of M10's and M8's exits, in team networks at the later of those and M6's (§23); the page Worker's search operations, conditions and cache; the quick burner's in-memory buckets; remote mode's search stream; with format 2 (§11.7), `Write`'s versioning argument, the drop calls, `History`'s states and `EVS_DROPPED` (owner decisions 173, 183) and the console's drop view, and the directory's cards and index with phones' directory "search more".
- **M13a, ur.io as the apps (owner decisions 793, 794):** the page Worker a full member device, approval-capable and a config signer, approvals and admissions reaching it while a page is open; the apps' Harness in it, on 18.10's `sidecar_page` leg with the full connect client over C4, which comes forward for it, the platform admitting the key origin's Origin; the engine Worker, its CSP and its files under `/v1/engine/<version>/` in the signed sums, with local models in desktop browsers with WebGPU after the browser's spike; and the pages' own CSP, with no third-party script; from M14 its attach to the person's remote harnesses (DESIGN-COMPUTE.md §7.10).
- **Storage (owner decision 816's answer 17):** at M2, with §11.13.1's storage service and `ur storage`, the core's storage calls and §5.8's `storage` methods, so `ur daemon` holds its island and remote-mode apps may call them once they ship; at M5, with §9's sockets, the network store, which `ur daemon` may hold, a non-holder's cache and write queue, and island pairing in the core, `storage.pair` and its siblings, so `ur daemon` pairs (owner decision 816's answer 19); at M7, with mail, the core's remote mail for a daemon paired with the receiver and `MAIL_ON_RECEIVER` on an unpaired one; at M8, with app hosts, `Storage()` in local and remote mode, `Pairings()` and the pairing screens, `GetMailPlace` and the apps' Community mail, the migration bar, the wizard, the storage screen, the quiet sync status, the folder seam, phones' islands and their 2 GiB cache, Following's community hand-off for every VPN component, and Community wakes; at M13a, with ur.io's page Worker a full member device, browser islands and caches, the key origin's storage operations and Community's quick burner.
- **Cloud setup (owner decision 817):** at M8, with the app hosts and DESIGN-COMPUTE.md's enclave platform for Google Cloud and AWS, `CloudSetup()` in local and remote mode, its credential in the device's key store, the wizard and management screens' seams, and `Status`'s cloud holder, Google's verification of the app a lead time before it (§23.7).
- **Later:** [the extension's own Worker](DESIGN-DEFER.md#sdk-extension-worker), with its streams over C4, which ur.io's page Worker takes at M13a, [Firefox session mode](DESIGN-DEFER.md#sdk-firefox-session-mode), [C17](DESIGN-DEFER.md#repo-c17-js-connect-build) for the extension's streaming Worker if the spike needs it; [browser Workers and ephemeral CLI hosts as remote-search requesters](DESIGN-DEFER.md#sdk-remote-search-requesters), browsers after C4.
- **Deferred:** DESIGN-DEFER.md holds an entry for each Later item, linked above, and for [this section's v1 set](DESIGN-DEFER.md#sdk-v1) (owner decision 587).
- **Blocking:** §7.4's stage 1 blocks every host, stage 2 the first desktop sidecar beside the app or the extension (owner decision 45); the page Worker ships within the `sidecar_http` leg's gate or, at M4's entry, its miss rule, and from M13a ur.io's within the `sidecar_page` leg's measured gate (18.10); C16, device hosting, once M8's entry has measured its latch (owner decision 224).
