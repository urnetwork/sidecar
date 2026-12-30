# Handoff to the implementation developer: Go apps

*2026-12-24. For the developer who builds the Go toolchain, the wasm runner and the `ur` bridge. Changed the same day for CO-194 (each process gets its own device and sidecar), and for CO-203 and CO-204 (the last questions). The design is entry 4 of [DESIGN-THIRD-PASS.md](DESIGN-THIRD-PASS.md#4-go-apps-built-and-run-on-every-app-co-187), to become DESIGN-COMPUTE.md §55. No product code has changed. Line numbers are at 8441617e6, on the `sidecar` branch.*

**Part of this release (2026-12-24).** This note was written to wait for the third pass. The same day the owner decided: "include go apps in the release" ([owner decision 1192](DESIGN.md#od-1192)). So the work starts now, and WASM-1 to WASM-18 gate the release.

**The design is folded, and its numbers changed.** It is [DESIGN-COMPUTE.md §58](DESIGN-COMPUTE.md#58-go-apps-built-and-run-on-every-app) now. At the fold CO-187 became CO-193, CO-188 became CO-194, CO-189 became CO-195, CO-190 became CO-196, CO-191 became CO-197, CO-192 became CO-198, CO-193 became CO-199, CO-194 became CO-200, CO-195 became CO-201, and §55 became §58, since the old ones mean other work. The R-WASM, D-WASM, Q-WASM and WASM numbers stayed ([owner decision 1191](DESIGN.md#od-1191)). Below, the note keeps the numbers it was written with. Code cites section 58.

## In short

A person writes Go in any app, builds it there to one `.wasm` file, and runs that file on any of their devices. **Each time it runs, the app makes it a new device and a new sidecar, joins them to it by a pipe in memory, and closes both when it ends.** The file's own `main()` publishes a name at the TLS edge, and reads and writes EVS, through them. It holds no key and has only the permissions the person gave that file.

| Step | What | Design | Waits for |
|---|---|---|---|
| 1 | Prove the toolchain and one bridge call in a web view inside our iOS and Android apps, on real phones | §55.4, §55.14 | nothing: it starts now |
| 2 | The bridge on a desktop: the pipe, the two remotes, a real device and sidecar for each process, measured connected. Then `ListenTls`, EVS with `Watch`, permissions, the record | §55.5, §55.6 | step 1's numbers |
| 3 | `ur go build` and `ur go run`: the driver, modules, the toolchain in every app | §55.3 | step 2 |
| 4 | Phones and ur.io | §55.4 | step 3 |
| 5 | "Keep running on", and the acceptance test | §55.7 | step 4 |
| 6 | The remaining areas, then Go's own `net` | §55.5 | step 5 |

**Decided by the owner (CO-188, CO-190 to CO-195):**

- Every app builds and runs, phones included. Don't plan a version that builds only on desktops.
- The Go app sets itself up. Nothing outside it publishes on its behalf.
- It acts as itself, never as the person.
- **One new device and one new sidecar for each process,** reached by remotes over a pipe in memory, and closed together when the process ends (CO-194).
- A Team member who isn't an admin may approve a Go app, within what they could share themselves, and an admin can switch that off (CO-195).
- They are called Go apps, with `ur go build` and `ur go run`. `ur run` is taken.
- Agents may build and run them on a person's device, in the sandbox.
- The first version has "Keep running on". It has no sharing and no screens of a Go app's own.
- None of it goes in the network extension or Android's VPN service.
- A Go app can follow an EVS folder and is told which files changed (`ur.Watch`, §55.5.1). It is in the first version.

**Also decided (CO-203, CO-204; CO-209 and CO-210 in the other documents):**

- Modules come from Go's public proxy, through URnetwork, and are then kept in the person's EVS. The library ships prebuilt.
- **The desktop compiler is inside `ur`,** not a file beside it. `ur` starts itself again with a hidden command for each call. The desktop apps ship no `ur`, so each has the compiler inside its own package ([owner decision 1352](DESIGN.md#od-1352)).
- **`Watch` sends an app its own changes too,** marked `ev.Own`. What follows a folder is the process's device, and one device can hold many writers and readers. `ur.SkipOwn` leaves them out.
- The app remembers where it left off. Its sidecar joins the network at its first need. Running Go apps show under their device.
- **Apple isn't asked first** ([owner decision 1193](DESIGN.md#od-1193)). Build it, and App Review sees it in a release. Give the iPhone's part a build switch, so that a refusal doesn't hold up the release.

Nothing is open.

**Not proven:** a real phone, a web view inside our apps, a real sidecar or a connected device for each process, and Apple's view of it. Apple is not asked first (CO-203), so step 4's iOS work may be refused once it is done.

## Read first

1. Entry 4's "What was tried" and "What we have today", then §55.2 to §55.8.
2. DESIGN §13.7 (the TLS front), §13.9 (publish grants), §18.8 (the key origin), and §7.7 and §7.9 (ephemeral clients, Delegations).
3. DESIGN-COMPUTE §7.8 (approvals and taint), and §2.4's IC-36, which this changes.
4. `cmd/dist/buildtool.go` in the pinned Go release: how Go copies its own compiler.

## Build this

**The toolchain (steps 1 and 3)**

| What | Where |
|---|---|
| A script that copies the packages in `cmd/dist`'s `bootstrapDirs` that start with `cmd/` or `internal/`, leaves out `cmd/asm` and `cmd/cgo`, keeps the wasm backend alone, and rewrites the import paths | new, a module of its own, so that no leg of the root sees its 868 files. The copy is made by the release build and checked by hash, not committed |
| One program with two commands, `compile` and `link`, built natively and as wasm | the same module |
| The driver: picks files with `go/build`, reads `go.mod` with `golang.org/x/mod`, orders the packages, writes the import config, calls the two tools | root, since every app needs it |
| `ur go build`, `run`, `ls`, `stop`, `permissions` | `cli/` |
| Rows for the Go toolchain (BSD-3-Clause) and wazero (Apache-2.0) | `dependencies.yml`, `NOTICE` |

**The runner (steps 1, 2 and 4)**

| What | Where |
|---|---|
| wazero, compiled, on desktops and in enclaves, with the compiled form cached by the file's hash | new; not linked by the sdk's phone or page legs |
| A hidden web view with its own empty data store and no connections, speaking to the app by messages | the iOS and Android apps, behind an sdk interface |
| A sandboxed frame of an opaque origin, speaking to the page Worker over a `MessagePort` | ur.io; never the key origin's Worker, which holds keys |
| A small WASI host in JavaScript, with files in memory, shared by the phones and ur.io | new; a small one was enough to run the compiler and linker |

**The bridge (step 2), outside the sandbox**

| What | Starts from |
|---|---|
| A new device for the process, in the app and never in the VPN component | `newDeviceLocal` with `HostedIncompatible`, `device_local.go:2339` in sdk: many devices in one process, sharing only the network's settings. Its memory target is a setting, 20 MB by default. Use 8 |
| A new sidecar for it, in memory | `NewSidecar`, `sidecar_new_connect.go:294`, on `NewSidecarMemoryBackend` and `NewSidecarMemoryKeyStore` (`state_backend.go:185`, `:430`), with `Ephemeral` set |
| Joining the network, at the first call that needs it | `SidecarEnrollCredential.MintChild` (`identity_credential.go:63`), with the file's Delegation admitting it. A child admitted by a Delegation is new: DESIGN §7.9 |
| The end, in this order: the pipe, the sidecar, the close capability to api, the keys, the device | `Sidecar.CloseAndWait`; `POST /sidecar/close` (DESIGN §7.7, §18.8) |
| Handshakes signed by the host's sidecar | a `crypto.Signer` over the host's certificate, given to the process's TLS front (§13.8) |
| Calls: files, mail, calendars, search, web, agents, enclaves | the root's `HarnessTool` handlers, `harness_tool.go:32`, on the process's sidecar |
| `Watch` | `EvsRepo.Subscribe`, `evs_subscribe.go:329`; for names and kinds, the statement's changes, `EvsCheckedChange`, `evs_payload.go:352`, and `EvsRepo.List` |

**The bridge (step 2), inside the sandbox**

| What | Starts from |
|---|---|
| The pipe: streams as `net.Conn`, frames of `[stream, length, bytes]` | new, about 150 lines in the prototype. The SDK's own mux does this for two streams over one connection (`device_rpc_transport.go:119` in sdk) |
| The device remote | the messages of `DeviceRemote`'s protocol (`device_rpc.go`), moved to a package that links no engine |
| The sidecar remote: `ur.ListenTls`, `ur.Listen`, `ur.Dial`, `ur.ReadFile`, `ur.Open` (§58.5.2) and the rest | the calls of `NewSidecarRemote`, `sidecar_remote.go:73` on sdk's `sidecar` branch, for the process's own sidecar. `Sidecar.ListenTls` is `tls_component.go:856`; `socket_listen.go:1459`; `socket_dial.go:861` |
| `http.Get` and public addresses, in step 6 | the process's own device |

## Four things the prototypes had to solve

**1. The linker and the compiler clash over flags.** The linker claims flag names as the program starts, and the compiler then claims the same ones and stops. Give the compiler a fresh set:

```go
case "compile":
	flag.CommandLine = flag.NewFlagSet("compile", flag.ExitOnError)
	compile.Main()
```

Both tools keep global state and end by exiting. Use a new process, or a new wasm instance, for every call.

**2. `main()` blocks, but a web engine can't wait.** Build the file as a reactor (`-buildmode=c-shared`), start `main` on a goroutine, run until every goroutine waits, and return to the host:

```go
//go:linkname programMain main.main
func programMain()

//go:wasmexport ur_start
func start() { go programMain(); settle() }

//go:wasmexport ur_done // the host answers call id
func done(id uint32, code int32, n uint32) { /* hand it to the waiting goroutine */ settle() }
```

The prototype's `settle` yielded until `runtime/metrics` reported no runnable goroutine. Replace it with a hook in the runtime we ship, which also tells the host when the next timer is due. **`time.Sleep` and deadlines weren't tested, and need that hook.** Reaching `main.main` this way also needed the linker's `-checklinkname=0`.

**3. The file should say what it can use.** Give each area its own import module:

```go
//go:wasmimport ur.mail open
func mailOpen(stream uint32)
```

The pipe is shared, but each area opens its stream on it through its own import. Go's linker drops what isn't called, so an app that never sends mail has no `ur.mail` in its import list. One shared `open` would lose this.

**4. The app's one thread must never wait for the outside.** With a plain `net.Pipe` at the host, one slow visitor stopped the whole app, since a write held its only thread. Queue what the app writes for each stream outside, and past a limit make that goroutine wait, not the thread.

## Easy to miss

- **Don't link the sdk into the Go app.** `DeviceRemote` brings the whole engine: 61.7 MB for each app, where the prototype's small remotes added 0.7 MB.
- **Never order a certificate for a process.** Let's Encrypt gives five a week for one set of names. The host's sidecar signs for it.
- **Close from the outside.** The app may be in an endless loop, or its engine may have crashed. Nothing about the clean-up may need its help.
- **Don't reuse a device or a sidecar** for the next process, however alike.
- **A visitor can arrive before the app listens.** The prototype lost one that way. Hand connections over only after `ListenTls` has answered.
- **Don't use `mcp/` for the calls.** The sdk's test refuses the import (`dependency_boundary_test.go:1375`, in sdk), so phones would have none of it. DNS, sockets and TLS publishing have tools only there; move a handler to the root when its area is added.
- **`ListenTls` can answer `*ApprovalPendingError`.** Sidecar expects the same call again after the decision. The bridge does that itself, so the Go app's call simply waits, then returns a listener or a refusal.
- **ur.io can't listen.** Return an error that names the person's devices that can.
- **wazero has no compiled mode on iOS or Android.** It falls back to its interpreter without saying so: 36 s for work a web engine did in 0.6 s. Fail the build of a phone leg that links it.
- **A rebuilt file has no permissions.** They belong to the hash. Don't carry them over by name.
- **A publish is each device's own grant.** "Keep running on" needs one for the second device, asked on the same card.
- **A public Go app is a tainted run.** Outward acts and spending wait for the person while strangers can reach it.
- **An app an agent runs gets no more than the agent's run has,** taint included, until the person approves the file.
- **`Subscribe` names the followed folder, not the file.** `EvsRepoChange.Paths` holds the subscription's own paths. Match the statement's path tokens to the names this device can read, and tell a write from a removal with `WritesEntry()`. A statement whose list isn't inline gives only covering folders: send `Rescan`.
- **`Subscribe` starts from now after a restart.** Its marks are in memory. `ur.Since` has to read the log from the app's version itself.
- **An app that writes to the folder it follows can set itself off for ever,** each turn a signed push, now that it hears its own changes. Show `ev.Own` in the library's first example.
- **The linker claims flag names as a program starts,** and it is now linked into `ur`. Keep that away from `ur`'s own flags and those of everything it links, and measure `ur`'s start time and size with and without it.
- **`Watch` is one call that the host answers when something has changed.** The prototype did it this way, with no new callback. Merge by path at the host while the app is busy.
- **EVS writes can be refused.** Each is made on the version it read. Pass the conflict to the Go app as its own error; never merge or retry silently.
- **On Community, "Keep running on" may need the data moved.** A store that lives on the phone alone stops with the app.
- **The native compiler's output differed from the wasm compiler's** for the same program, first at byte 13,688. The cause is unknown, and may be only the source path each was given. WASM-3 needs them equal.
- **`sidecar.wasm` is already over its size goal** (D-SDK-19). The toolchain and the runner are separate downloads.

## Done when

- **WASM-1 passes, the acceptance test:** an API built on a phone publishes itself, stores a note in EVS and reads it back through the TLS edge. The same file then runs on a second device, the phone's app closes, and the note is still served at the same address.
- WASM-2 to WASM-18 pass. By step: WASM-4 to WASM-7, WASM-9, WASM-10 and WASM-15 to WASM-18 with step 2, on a desktop, and WASM-16 and WASM-18 again with step 4; WASM-3, WASM-13 and WASM-14 with step 3; WASM-2, WASM-8, WASM-11 and WASM-12 with step 4; WASM-1 with step 5.
- Step 2's report gives, for one process and for 50: the time from start to a name that answers, the memory of a connected device and its sidecar, and what is left after closing. In the prototype, with stand-ins, 100 processes stopped in 2 ms and left nothing; a real SDK device, not connected, took 0.1 MB.
- Step 1's report gives, for an older iPhone and a mid-range Android: time to load the compiler, to build the test program and one that uses `net/http`, to run them, and the peak memory. On the test Mac the builds took 0.6 to 0.8 s and 1.7 s, with 114 to 257 MB of wasm memory.
