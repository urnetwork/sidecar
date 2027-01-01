# Review of the ur tun helper

## Build 3 follow-up

**TR-01 through TR-18 are addressed on `sidecar`.** The helper reports build 3 and still speaks protocol 1. The [original review](#original-review-of-build-2) below preserves the build 2 reproductions and line numbers. This update records the fixes and the tests that cover each one.

Sidecar merged the fixes in [cceceae73](https://github.com/urnetwork/sidecar/commit/cceceae73987dc4fe619e186f3259501b5b0a8be) and the additional Linux withdrawal checks in [445c4f8f5](https://github.com/urnetwork/sidecar/commit/445c4f8f5a7f4d9e64e989c74cebd25703fab936). Connect’s tunnel failure table in `CODESTYLE.md` changed in [609b1df8](https://github.com/urnetwork/connect/commit/609b1df8aa16e93af2e34713e275496f7793bcac) and merged in [633ecd8a](https://github.com/urnetwork/connect/commit/633ecd8a92be0481615683d811327af3d2f150af). The Connect change documents failed repairs, address family coverage and Windows forwarding loss. The runtime changes are in Sidecar.

| Finding | Change and commit | Regression coverage |
|---|---|---|
| TR-01 | Verify required routes and rules on repair. Report a failed repair and retain surviving routes and client bindings for retry. Linux [8233d9d9f](https://github.com/urnetwork/sidecar/commit/8233d9d9f4b98081e6482f7fe7c826a9c3738c81), macOS [05ad7b4c3](https://github.com/urnetwork/sidecar/commit/05ad7b4c351b0de16f6bb76c73c3b3fd40b47a43), Windows [73553d157](https://github.com/urnetwork/sidecar/commit/73553d1572fe93998fc7b8e9e3a7959318f216a2), CLI [13cb358ec](https://github.com/urnetwork/sidecar/commit/13cb358ec410073d0147e3839336a3a0e3f856a0) | `TestFailedDefaultRepair`, `TestExplicitPartDoesNotConfirmDefault`, `TestRequiredHalvesBeforeAndAfterActivation`, `TestTunHelperRetainsCaptureOnRepairFailure` |
| TR-02 | Require IPv6 capture on capable systems even before an upstream IPv6 default appears. [8233d9d9f](https://github.com/urnetwork/sidecar/commit/8233d9d9f4b98081e6482f7fe7c826a9c3738c81) [05ad7b4c3](https://github.com/urnetwork/sidecar/commit/05ad7b4c351b0de16f6bb76c73c3b3fd40b47a43) [73553d157](https://github.com/urnetwork/sidecar/commit/73553d1572fe93998fc7b8e9e3a7959318f216a2) | `TestIpv6RuleRequiredBeforeNetworkArrives`, `TestDisabledIpv6RequiresOnlyIpv4`, `TestIpv6CaptureBeforeNetworkArrives`, `TestRequiredHalvesBeforeAndAfterActivation` |
| TR-03 | Transfer failed shared deletions to Linux recovery under the default lock. Discard the former owner’s authority to retry them. [8233d9d9f](https://github.com/urnetwork/sidecar/commit/8233d9d9f4b98081e6482f7fe7c826a9c3738c81) | `TestFormerOwnerCannotWithdrawSuccessorsRules` |
| TR-04 | Apply Linux suppression to the matched prefix length. Check the selected interface at each boundary. [802845739](https://github.com/urnetwork/sidecar/commit/802845739900167f8ce609d97c7f985a2e650192) [b4252f740](https://github.com/urnetwork/sidecar/commit/b4252f740686dc198ad22eccf5ddcb150f8de381) | `TestEarlierRuleSuppressesOnlyShortRoutes` |
| TR-05 | Acquire a host-wide Windows claim before reading the routing table. [73553d157](https://github.com/urnetwork/sidecar/commit/73553d1572fe93998fc7b8e9e3a7959318f216a2) | `TestConcurrentDefaultClaims` |
| TR-06 | Persist Linux ownership and check recorded entries against the live table before recovery or withdrawal. Leave replacements alone and retry when the table is unreadable. [8233d9d9f](https://github.com/urnetwork/sidecar/commit/8233d9d9f4b98081e6482f7fe7c826a9c3738c81) [b4252f740](https://github.com/urnetwork/sidecar/commit/b4252f740686dc198ad22eccf5ddcb150f8de381) [d4abbfb26](https://github.com/urnetwork/sidecar/commit/d4abbfb26aed132f94713584c3c1e2806989c732) | `TestRecoveryRequiresRecordedOwnership`, `TestRecoveryPreservesReplacementMetric`, `TestWithdrawalPreservesReplacementThrow`, `TestUnreadableThrowStaysRecorded` |
| TR-07 | Issue the macOS IPv6 delete ioctl while the interface is live and retry failed withdrawals. [05ad7b4c3](https://github.com/urnetwork/sidecar/commit/05ad7b4c351b0de16f6bb76c73c3b3fd40b47a43) [758b56267](https://github.com/urnetwork/sidecar/commit/758b562676fb5099e5eb639cb10d665faf078cd0) | `TestLiveIpv6Withdrawal`, `TestIpv6ReplacementRetriesWithdrawal` |
| TR-08 | Record bypass routes before installation. Keep failed cleanup entries and recheck ownership before deletion on macOS and Windows. [05ad7b4c3](https://github.com/urnetwork/sidecar/commit/05ad7b4c351b0de16f6bb76c73c3b3fd40b47a43) [73553d157](https://github.com/urnetwork/sidecar/commit/73553d1572fe93998fc7b8e9e3a7959318f216a2) [758b56267](https://github.com/urnetwork/sidecar/commit/758b562676fb5099e5eb639cb10d665faf078cd0) | `TestExternalRouteCleanupRetries`, `TestRecoveryRetainsFailedBypass`, `TestNoBypassWithoutRecoveryFile`, `TestNoBypassWithoutRecoveryWrite`, `TestClosePreservesReplacementBypass` |
| TR-09 | Keep the Linux resolver reset pending after a failed call. [802845739](https://github.com/urnetwork/sidecar/commit/802845739900167f8ce609d97c7f985a2e650192) | `TestRetryFailedResolverReset` |
| TR-10 | Serialize macOS resolver updates and publish a new claim only if the name is still free. [05ad7b4c3](https://github.com/urnetwork/sidecar/commit/05ad7b4c351b0de16f6bb76c73c3b3fd40b47a43) | `TestConcurrentResolverClaims` |
| TR-11 | Close the Windows pipe on terminal forwarding errors so the control loop wakes and releases the tunnel. [35db2fe51](https://github.com/urnetwork/sidecar/commit/35db2fe510e575823b85e12f81bc6006018e2f0c) | `TestForwardingFailureEndsCall` |
| TR-12 | Convert Windows registry pointers in the native call expression on both paths. [35db2fe51](https://github.com/urnetwork/sidecar/commit/35db2fe510e575823b85e12f81bc6006018e2f0c) | `TestRegistryPointersStayInCall`, native `TestVolatileRegistryHandles` |
| TR-13 | Use one macOS caller identity decision for the prompt, preview, staged helper check and plist. Abort on an inconclusive check. [28a325b2a](https://github.com/urnetwork/sidecar/commit/28a325b2a1d11e33713480fa7552ddbd729cb7e5) [e127b3c4d](https://github.com/urnetwork/sidecar/commit/e127b3c4d03caf127c962d4fc88d90d005d79aa7) | `TestTunHelperUsesOneCallerDecision`, `TestTunHelperPreviewFreezesCallerPolicy` |
| TR-14 | Check the Linux executable, both systemd templates and the manager’s loaded configuration. Verify the responding build after installation, including `--for`. [e127b3c4d](https://github.com/urnetwork/sidecar/commit/e127b3c4d03caf127c962d4fc88d90d005d79aa7) | `TestTunHelperLinuxRefusesShadowedPackage`, `TestTunHelperLinuxVerifiesActiveUnitsAndBuild`, `TestTunHelperChecksInstalledBuild` |
| TR-15 | Reject interrupted netlink data and terminators. Bound retries and discard all partial rows. [802845739](https://github.com/urnetwork/sidecar/commit/802845739900167f8ce609d97c7f985a2e650192) | `TestInterruptedDumpDiscardsEveryRow` |
| TR-16 | Propagate Windows interface inspection failures and require positive evidence before skipping IPv6 setup. [73553d157](https://github.com/urnetwork/sidecar/commit/73553d1572fe93998fc7b8e9e3a7959318f216a2) | `TestIpv6SetupRequiresPositiveEvidence` |
| TR-17 | Require a JSON object for control messages. End the session on `null` without acknowledging it. [086b81457](https://github.com/urnetwork/sidecar/commit/086b8145711507512961a391529f21d935130f00) | `TestSetRequiresAnObject`, `TestNullEndsTheTunnelWithoutAcknowledgment` |
| TR-18 | Correct the terminal and unattended authorization rules in [TUN.md](TUN.md). Fix its fuzz command working directory. [086b81457](https://github.com/urnetwork/sidecar/commit/086b8145711507512961a391529f21d935130f00) | Existing `TestTunHelperNeedsATerminalAndAnAdministrator`, `TestTunHelperIsNoAgentsToInstall`, `TestTunHelperWindowsOpensNoWindowForNobody` |

### Verification of build 3

- The shared protocol, macOS helper and portable Windows suites passed with the race detector. [f8010e41a](https://github.com/urnetwork/sidecar/commit/f8010e41a31f119ccabf3bfdedba186eb382f4dd) synchronizes test access to the fake Unix kernels across socket requests. Both shared fuzz targets passed separate 60-second runs.
- The Linux arm64 helper suite passed three times as UID 1000 in a Debian container with all capabilities dropped and networking disabled.
- The focused CLI tests passed on macOS arm64 and in the same unprivileged Linux environment. They used the fix branch at `e127b3c4d` with Connect at `609b1df8` and cached sibling dependencies. The subsequent Linux withdrawal fix is confined to the standalone helper. The merged CLI and shared protocol files match the tested versions.
- `make tun-helper` built darwin, linux and windows for amd64 and arm64. `go vet` passed for the shared package and all three helper targets on arm64. The Windows amd64 test binary cross-compiled.

### Operational limits

If a kernel refuses a required route, traffic in that range can still escape until the repair succeeds. The caller sees the failure and retains coverage for the other ranges. The Linux installer reports conflicting local and package units so an administrator can resolve them without silently changing another account’s installation. If `--for` cannot verify the target account’s helper, it reports that verification is outstanding.

**Release review remains open.** No privileged helper was installed. The tests did not change host routes or DNS. Signed installation, live kernel and resolver behavior, and native Windows tests including Wintun, service coordination and registry readback still need platform verification. Repeat the traffic and network-transition checks in [TUN.md](TUN.md) §§8–10 on the merged CO-293 implementation.

## Original review of build 2

**Build 2 recommendation at review time** — hold the release. All three helpers can report `default_traffic=on` after learning that a required route or rule is missing. The Linux and macOS test kernels then route an ordinary public destination through the host’s own interface. The Windows test system has no tunnel route for that destination. The client treats `on` as success even when the same reply reports a failed change.

I found **5 high, 11 medium and 2 low** issues. Start with TR-01 and TR-02 on all platforms, then isolate default-route ownership on Linux and Windows. I found no confirmed case of administrator access by an unauthorized account.

Reviewed 2026-12-31 against [TUN.md](TUN.md) §§2–4 and 6. **Every finding applies to `f8e969f83`**, the commit specified in §2, protocol 1, build 2. I compared the scoped files with local `sidecar` at `220edc6b5` and `origin/sidecar` at `b929d6cc3`. The production code matches both. The remote branch changes two Linux tests. Paths below start at `cli/ur-tun-helper/` unless they begin with `cli/` or `tunhelper/`.

**This is a pre-CO-293 review.** The release review described at the top of TUN.md still needs the merged implementation. The following gaps were already disclosed there and are separate from the findings below.

| Rule | What the reviewed code does | What still needs demonstration |
|---|---|---|
| R-1 | macOS and Windows split the default route. Linux consults more specific main-table routes first. | Public ranges stay inside when the network supplies a more specific route, both before and during a connection. |
| R-2, R-4 | Existing routes can preserve local reachability. There is no shared fixed exclusion list in the helper. | Test both edges of each local range, local destinations reached only by a default route, and Tailscale joining and leaving. |
| R-5 | The helper installs private zones and can keep host resolvers outside via `Keep`. | Observe DNS and traffic switching together, including loss of the exit, explicit local DNS, split DNS, and both `--route-local` choices. |
| R-6 | Windows already has a documented discovery and interface-order gap. | Compare unbound discovery and interface preference before, during and after a private-only tunnel. |

The independent elevated `ur tun` path is outside §2. Verify its planned migration before extending any conclusion to that path. The intended fallback when no exit exists, explicitly interface-bound sockets and pre-existing connections are excluded as specified in §§3–4.

## High severity

### TR-01 · A failed repair leaves default traffic marked on

**All systems · P-9, P-10 · Reproduced.** An authorized caller resynchronizes after a network change. All accounts relying on the tunnel are affected.

| System | Code | Deterministic regression case after a successful `Set` |
|---|---|---|
| macOS | `tunnel_darwin.go:151–189,259–307`, `setDefault`, `setRoutes` | Remove `128.0.0.0/1` from `testKernel.held`. Refuse its re-add. |
| Linux | `tunnel_linux.go:215–245,279–351`, `setDefault`, `setRoutes`, `setRules` | Remove the IPv4 rule at 32763 from `heldRules`. Refuse its re-add. |
| Windows | `windows/tunnel.go:145–179,243–292`, `setDefault`, `setRoutes` | Remove the adapter’s `128.0.0.0/1` from `testSystem.held`. Refuse its re-add. |

Repeating the same request returned `on` and `FailedCount=1` in all three fixtures. Lookup of `198.51.100.7` selected interface 4 on macOS and Linux. On Windows only the ordinary default covered it. Each loop copies a still-wanted entry from its old list into the new list **before** re-adding it. Failure leaves it there. The completeness check then consults that list. In `cli/tun_helper.go:214–216,343–350`, `SetExits` returns success for `on` and drops the change error.

On macOS I also replaced the tunnel’s `1.0.0.0/8` with the same prefix on interface 4. The add returned `EEXIST`, and the reply was `on` with **zero** failures. A separate ambiguity at `tunnel_darwin.go:146–148` makes that legal explicit /8 alone count as default traffic if the next table read fails.

**Fix and test.** Track cleanup obligations separately from verified coverage. Count only an exact live entry or a successful add. Re-read on an ambiguous collision. Store the confirmed mode explicitly. Extend the repair tests with refusal and replacement, and assert both the reply and the actual lookup. A lost mandatory entry must invalidate `on` while recovery runs. Preserve protection for the remaining traffic.

### TR-02 · IPv6 can appear outside an already active tunnel

**All systems · P-10 · Reproduced.** A user moves from an IPv4-only network to a dual-stack network. No special route from the new network is needed.

In `setDefault`, macOS `tunnel_darwin.go:172–180`, Linux `tunnel_linux.go:217–245` and Windows `windows/tunnel.go:162–170` forgive missing IPv6 coverage whenever the host currently lacks an IPv6 default. That also covers transient errors on a machine capable of IPv6.

Start with IPv4 only. Refuse the macOS `2000::/3`, the Linux IPv6 rule at 32763 or the Windows `::/1`. Each fixture returned `on` with `FailedCount=0` and an IPv6 refusal. Add a host `::/0` **before the next Set**. The only usable match for `2001:db8::7` is now the new host default. The existing network-change tests begin with both families already covered.

**Fix and test.** Distinguish a disabled family from an absent upstream route. Require working IPv6 capture or an effective block before reporting `on` on a capable host. Add the sequence above to each network-change test and check the interval before resynchronization.

### TR-03 · A former Linux tunnel can remove its successor’s rule

**Linux · P-7, P-9, P-10 · Reproduced.** Two authorized sessions share the host, possibly under different accounts.

`tunnel_linux.go:175–179,323–351,403–407` and `left_linux.go:18–45,68–81`. A failed deletion stays in `self.rules`, but `set` releases the default-traffic lock. A later `close` retries the deletion without owning the lock. The rule has no tunnel-specific identity.

I used two tunnels with indices 90 and 91 and one lock directory. Turn A on, fail only the deletion of IPv4 rule 32763 as A turns off, then clear the fault and turn B on. B cleans up and reinstalls the rule. Lookup went through 91. Closing A then switched lookup to 4 while B still held the lock.

**Fix and test.** Keep ownership through cleanup, or transfer outstanding work to recovery and discard A’s authority to retry shared deletions. Require the lock for every global rule and throw deletion. Assert that closing or resynchronizing A cannot change B’s routes or rules.

### TR-04 · Linux misses a higher-priority VPN route behind a suppression rule

**Linux · P-9 · Reproduced.** An authorized user already has another VPN using a separate routing table.

`kernel_linux.go:250–281` reduces the rule to `all=false` for any finite `FRA_SUPPRESS_PREFIXLEN`. `tunnel_linux.go:251–259` then ignores the entire table. [Linux rule semantics](https://man7.org/linux/man-pages/man8/ip-rule.8.html) apply the threshold to the selected prefix. A threshold of zero suppresses /0 and still admits /1.

In the fixture, parse a priority-100 lookup of table 52 with suppression 0. Give it `128.0.0.0/1` via interface 7. The helper returned `on` with zero failures, while `198.51.100.7` went via 7. The expected answer is `half_in_use`.

**Fix and test.** Preserve the suppression threshold separately from the packet selector and evaluate each candidate route against it. Test /0, /1 and /2 at thresholds 0 and 1, including the equality boundary.

### TR-05 · Two Windows tunnels can both claim the default routes

**Windows · P-7, P-9 · Reproduced in the portable model.** Two authorized instances start together. The same coordination problem spans per-account services.

`windows/helper.go:134–141` serves calls concurrently. `windows/tunnel.go:65–84,107–135,145–179` locks slot allocation alone. Both callers can read a table with no competing halves and then add the same prefixes on different adapters. The [route and interface metrics](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_row2) determine preference. Both adapters cannot have exclusive coverage.

I wrapped `testSystem.table` in a barrier that released both snapshots only after both had been copied. Both replies were `on` with zero failures, and both adapters held the same first half. `TestTwoTunnelsLeaveEachOtherAlone` finishes the first request before starting the second.

**Fix and test.** Coordinate default ownership across services for the lifetime of the claim. Inspect the live table under that ownership and unwind only the losing tunnel’s changes. Synchronize two requests at entry and assert that exactly one wins, the other reports `half_in_use`, and closing the loser preserves the winner.

## Medium severity

### TR-06 · Linux crash cleanup deletes routes the helper never creates

**Linux · P-7 · Reproduced.** Another network manager uses the same numeric table and protocol. Opening the authorized helper is enough to start cleanup.

`main_linux.go:101–109` calls `clearLeft` even for a version query. `left_linux.go:31–35,68–81` clears the table before testing whether it is in use. Every route in table `0x7572` with protocol `0x76` qualifies. In that table `tunnel_linux.go:202–209` only creates defaults and single-address throws.

I seeded the fake table with a unicast `10.60.0.0/16` via interface 7 bearing those numbers, with no prior tunnel. `clearLeft` deleted it. The lock coordinates helper processes but says nothing about who installed the route.

**Fix and test.** Refuse to take over an unrecognized table. Persist enough ownership information to recover only recorded entries and check their complete shape before deletion. Include an unrelated unicast prefix alongside a genuine stale throw. Only the throw should disappear.

### TR-07 · macOS reports successful IPv6 deletion without asking the kernel

**macOS · P-3, P-8 · Verified in the production removal branch.** A normal caller replaces or withdraws an IPv6 address while keeping the tunnel open.

`kernel_darwin.go:111–140`, `darwinKernel.address`, issues the IPv4 delete but immediately returns nil for an IPv6 delete. `tunnel_darwin.go:342–352` then forgets that address. IPv6 additions request infinite lifetimes. The mock in `helper_darwin_test.go:88–99` removes both families, masking the discrepancy. Even a removal with no interface name returned success in the production function.

Successive valid snapshots can leave more than ten addresses on a live utun. The descriptor also belongs to the caller when the helper closes. I did not enumerate addresses on a privileged utun.

**Fix and test.** Implement and verify the IPv6 delete operation. Keep failed deletions pending. At the ioctl boundary, replace one IPv6 address with another and then request none. Verify the two actual deletions and repeat on a real utun while the descriptor remains open.

### TR-08 · Failed cleanup can permanently lose the record of a route outside the tunnel

**macOS and Windows · P-8 · Reproduced.** The authorized session ends during an OS error. The route belongs to a physical interface and can survive tunnel destruction.

| System | Where recovery information is lost |
|---|---|
| macOS | `tunnel_darwin.go:356–360` unconditionally removes the recovery file after cleanup. `left_darwin.go:51–60,76–83` ignores write and truncate errors, then discards the file even if recovery fails. |
| Windows | `windows/tunnel.go:93–103,254–255,295–299` ignores `remember` errors and clears the record after the recovery attempt regardless of deletion results. |

I requested a bypass for `198.51.100.53`. On macOS I refused its deletion at close, restored normal behavior and ran recovery. On Windows I refused deletion at close and first recovery, then allowed a second recovery. The physical /32 survived both scenarios with no remaining record.

**Fix and test.** Require a successful, complete recovery write before installing an external route. On close and restart, keep failed entries until confirmed absent or removed. Check ownership again before retrying. Exercise the failure sequences above and fail the initial recovery write separately.

### TR-09 · A failed Linux DNS reset is never retried

**Linux · P-8, R-6 · Reproduced.** A caller removes its last private zone while the resolver is temporarily unavailable.

`tunnel_linux.go:393–400` sets `named=false` before `resolved_linux.go:53–58` completes `RevertLink`. A second empty request skips the call. With a successful install of `plum.ur.network` followed by one failed reset, the next empty request returned `Names=true`. The old zone remained, and the fake saw only two calls in total.

**Fix and test.** Track whether any resolver state might still be present. Clear that flag only after a successful reset, including after partial setup. Fail the first reset and require a third call that actually clears the zone before reporting success.

### TR-10 · Concurrent macOS writers can replace another tunnel’s resolver

**macOS · P-7 · Reproduced in a temporary directory.** Two authorized launchd instances request the same private zone.

`left_darwin.go:125–154`, `setNames`, checks the existing owner and later calls `os.Rename`. Each instance has its own staging name. I inserted a barrier just before the rename in a temporary source copy. Both owners finished staging `plum.ur.network` before I let A publish and then B. Both returned success. The file changed from A’s to B’s, then disappeared when B withdrew its zone while A was still active. Exclusive creation protects only the staging name.

**Fix and test.** Serialize ownership checks, publication and cleanup across helper processes. For a new zone use publication that refuses to replace an existing file. Use two distinct owners and a barrier at the first lookup. Exactly one claim should succeed. Closing the loser must preserve the winner’s contents and owner.

### TR-11 · Windows keeps acknowledging a tunnel after packet forwarding stops

**Windows · P-8 and the missing requirement that a failed packet path ends the session · Reproduced.** A caller keeps its control pipe open when the adapter reports a terminal receive error.

At `windows/helper.go:187–216` the receive goroutine returns on either a receive or write error. Only deferred teardown waits for `passed`. The control loop can keep reading and acknowledging changes indefinitely. `windows/system_windows.go:398–428` has terminal receive errors distinct from an empty ring.

I returned `io.ErrUnexpectedEOF` from a fake adapter on its first receive and used `testing/synctest.Wait` to let the goroutine finish. A later default request still returned `on` with zero failures. Packets entering the adapter now have no reader.

**Fix and test.** On terminal forwarding failure close or cancel the pipe to wake the control loop, then run teardown exactly once. Test both receive and write failure with the peer still open. Assert that the adapter, names and routes are released and the client observes the lost connection.

### TR-12 · Windows stores the registry output pointer as an integer across calls

**Windows · P-8 and native call correctness · Verified in compiled code.** Normal DNS and recovery writes use this path. No particular caller input is required.

`windows/system_windows.go:286–303`, `openVolatileKey`, converts both the UTF-16 name and `&key` to integers inside a `[]uintptr`. It may append to that slice before `create.Call(args...)`. [Go’s unsafe pointer rules, case 4](https://pkg.go.dev/unsafe#Pointer) require the conversions in the call expression so the compiler can preserve the objects.

In the Go 1.27.5 Windows arm64 binary, `go tool objdump -s 'main.openVolatileKey'` shows the address of `key` taken at stack offset 88, stored in the argument slice, then a possible `runtime.growslice` before `LazyProc.Call`. A stack move can invalidate the stored address. I verified the invalid lifetime pattern. I did not observe a Windows runtime failure.

**Fix and test.** Use typed wrappers or write the two native calls separately with inline pointer conversions. Add a source check against storing converted pointer arguments in a slice here. Exercise both registry paths on Windows and verify the returned handle by reading back the value.

### TR-13 · macOS can install a broader caller policy than the one approved

**macOS · P-2, P-13, P-14 · Reproduced in the installer fixture.** The person approves a normal signed install. An intermittent verification failure can change which programs of that account the service accepts.

`cli/tun_helper_install_darwin.go:169–186,209–247` treats every CLI verification error as proof that the user built the program. It checks separately to choose whether to verify the staged helper and to produce the plist. `cli/cmd_tun_helper.go:152–156` checks again to choose the warning. `main_darwin.go:185–192` relies on that plist to skip caller signature verification.

For a fresh install in `newTestTunHelperMac`, I let the first CLI verification succeed, returned an execution error only on the second, then let the third succeed. The resulting plist contained `own-build` and the prompt omitted the warning that any program of the account may call. By inspection, a transient failure on the first check instead skips verification of the staged helper.

**Fix and test.** Resolve the build identity once for the plan, distinguish an indeterminate check from an explicitly permitted local build, and abort on verification errors. Derive the staged check, plist and prompt from that same decision. Cover each failed call position with the command double, including the setup preview.

### TR-14 · A Linux package install can leave an older local helper active

**Linux · P-14 · Reproduced in the installer fixture.** An administrator moves from a manual install to a package and follows the instruction to install a newer helper.

`cli/tun_helper_install_linux.go:121–128,158–168,195–203,259–262` infers package use from the vendor executable and socket template alone. It then skips checking effective units and ownership and runs only enable and restart. An older `/etc/systemd/system/ur-tun-helper@.service` still points to `/usr/local/libexec/urnetwork/ur-tun-helper` and [takes precedence over the vendor unit](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html#Unit%20File%20Load%20Path). `cli/cmd_tun_helper.go:164–170` accepts any responding build after install and skips even that probe with `--for`.

I ran the Linux installer in isolation with unrelated CLI dependencies stubbed out. After a simulated manual install I added all three vendor files. `packaged` and `Fits` both returned true, `RootsAlone` returned nil and the plan contained only enable and restart. The local service file still selected the local executable. I did not start a service.

**Fix and test.** Resolve the active service and socket templates and check the effective executable. Report a conflict or explicitly migrate a recognized older local install. Require a compatible build before claiming a verified upgrade. Combine both installation fixtures in `cmd_tun_helper_linux_test.go`, keep the older build answering and assert that installation cannot report a successful upgrade. Include a missing vendor service template.

### TR-15 · An interrupted Linux route dump is accepted as complete

**Linux · P-7, P-9 · Reproduced with synthetic netlink replies.** An interface change can overlap the authorized caller’s table read.

`kernel_linux.go:289–305`, `dump`, checks the message type and body size but ignores `NLM_F_DUMP_INTR`, including on the final `NLMSG_DONE`. Go 1.27.5’s `syscall.NetlinkRIB` in `src/syscall/netlink_linux.go` returns those messages without rejecting that flag. [The kernel documentation](https://docs.kernel.org/userspace-api/netlink/intro.html) warns that an interrupted dump can omit entries. Missing a competing route undermines both ownership and coverage decisions. I did not induce such a dump on a live host.

In a temporary copy I substituted the result of `NetlinkRIB` with one route and a terminator. The unflagged control, a flagged data row and a flagged terminator all returned the same single route without error.

**Fix and test.** Validate the complete dump before using it. Discard and retry interrupted snapshots within a bounded deadline. If retries run out, use the existing table-read error path. Retain the three fixtures above and verify that neither flagged case produces a usable partial table.

### TR-16 · Windows treats an IPv6 inspection failure as permission to skip link setup

**Windows · P-4 · Static error path.** An ordinary open may encounter a transient OS failure while the adapter starts.

`windows/system_windows.go:98–105,127–159` maps every [GetIpInterfaceTable failure](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getipinterfacetable) to `hasIpv6=false`. `setUp` converts that result to `ERROR_NOT_FOUND`, which `open` accepts. A late adapter row can reach the same outcome after the retry limit. No later `Set` rechecks the adapter’s router discovery settings. This proves that the configuration check can be skipped. Whether a real adapter then accepts a route remains unverified.

**Fix and test.** Propagate enumeration errors separately from confirmed lack of IPv6. Require successful configuration before using an enabled family, including one that arrives late. Inject an enumeration error, an initially missing row that appears later, and a confirmed IPv6-disabled host. Only the last should proceed indefinitely without IPv6 setup.

## Low severity

### TR-17 · JSON null is accepted as a request to clear the tunnel

**All systems · P-3 and §6 · Reproduced.** An authorized caller sends a non-object in place of a `Set`.

`tunhelper/tunhelper.go:257–284` accepts a four-byte body containing `null`. [Go’s JSON decoder](https://pkg.go.dev/encoding/json#Unmarshal) leaves the fresh struct unchanged. Its zero value passes `Set.Check`. The helper can therefore remove the previous configuration and continue serving instead of rejecting the message and closing. The same caller can already request an empty configuration.

**Fix and test.** Require a top-level object on both decoding paths. Add `null` and whitespace-wrapped `null` to the refusal tests, keep `{}` valid for `Set`, and assert that an invalid frame ends the session without a `Done`.

### TR-18 · The terminal requirement omits the supported unattended path

**All systems · P-13 · Documentation.** `TUN.md:127,165` describes terminal approval as universal. `cli/cmd_tun_helper.go:200–221` permits an explicit `--yes` without a terminal using noninteractive authorization. `cli/tun_helper_install_windows.go:188–193` requires an already elevated process in that case. `DESIGN.md:27268` and `TestTunHelperNeedsATerminalAndAnAdministrator` explicitly allow this behavior.

**Correction.** State the interactive default and the unattended exception separately. Retain the tests for no terminal with and without `--yes`, harness refusal and Windows refusing to open a permission window in unattended mode.

## What held up in review

- **P-1, P-2, P-15.** Both Unix servers check the peer UID before opening a device. The Linux socket template restricts access to its owner. The macOS signed path rechecks the kernel token, identity, team, category and runtime flags after each decoded message. The Windows pipe rejects remote clients and the service ACL grants the named user query and start rights. These are source and unit-test observations. Real signed releases, simultaneous writers and a second Windows account still need platform testing.
- **P-3, P-5, P-11, P-12.** The length checks precede body allocation or slicing. The packet parser checks the length of each packet against the remaining frame. The zone grammar limits resolver filenames. The log deduplicates reasons and limits line counts. The tests exercise these boundaries. TR-07 and TR-17 qualify the conclusions about aggregate state and message shape. I could not confirm launchd’s eight-instance limit from the plist alone.
- **R-2, R-3, R-4, P-7.** The list in TUN.md matches `tunnel_local_routes.go` on the SDK’s `sidecar` branch at `de355334d`. The sequential helper fixtures preserve the tested existing routes and leave an exact shared-space conflict to the other interface. Check late overlap and remapping on actual networks as part of CO-293.
- **P-6, P-16.** The Unix helpers pass the descriptor with `SCM_RIGHTS` and close the sending copy immediately. The Windows packet path passes length-delimited bytes without interpreting IP payloads. I found no command execution or outward Internet connection in the serving loops.

## Answers to the two questions in §8

**Limit an in-progress Set.** Start an absolute deadline when the first header byte arrives. Leave idle time between messages unlimited. Bound the rest of the header, body and response write, including Windows packet frames sharing the pipe. Give OS changes an overall time budget and a separate cleanup budget. An expired call must not keep mutating state after another tunnel acquires ownership. Test a partial header, partial body, stalled reader and an idle healthy tunnel with a controlled clock. The hello deadline alone covers none of these later stalls.

**Reduce privileges where the helper can do without them.** On Linux, systemd 252.39 on Debian 12 reported **2.1 OK** for an offline copy of the shipped service template instantiated as `ur-tun-helper@1000.service`. The score describes the unit in isolation. It does not test effective access after startup. In particular, the explicit writable exception at `units/ur-tun-helper@.service:23–25` covers IPv6 settings for all links. The code only writes two settings on its own link. Test a narrower writer, `UMask=0077` and removal of unneeded resource and privileged syscalls against real startup, descriptor passing and resolved. Preserve access to host routing, the system bus and the tun device.

On macOS the installed SDK marks `sandbox_init` deprecated and unsupported. I would avoid making a custom profile using that API a release dependency. The root process needs utun and routing operations, peer verification, its recovery directory, resolver files and the inherited log. It has no apparent need for general file access, child processes or outbound Internet connections. Narrow filesystem authority with dedicated directories and directory-relative operations. Evaluate a supported confinement mechanism against the actual signed helper before relying on it.

## Original verification and limits

Go 1.27.5. The fixtures above were temporary tests against the pinned sources, using the existing `testKernel`, `testSystem` and installer doubles. They used synthetic route tables and injected failures. Their lookup results describe those models. No helper was installed and no host routing or DNS settings were changed.

| Check | Result |
|---|---|
| Shared protocol and log | 18 top-level tests and fuzz targets passed including seeds. Both fuzz targets also passed separate 60-second runs. |
| macOS 27.2.1 arm64 | 30 helper tests passed. The two privileged kernel tests skipped. |
| CLI on macOS | `go test -mod=readonly -count=1 -run 'TunHelper\|LostTun\|TunOffers' .` passed from `cli/` in a temporary checkout of the pinned commit with connect’s `sidecar` at `7c382539` and cached sibling dependencies. |
| Linux arm64, Debian 13.8 on LinuxKit 7.0.14 | 26 helper tests passed in a network-disabled container as UID 1000 with capabilities dropped. The two real kernel tests skipped because namespace creation was unavailable. |
| Windows 11 target | 21 portable tests passed on macOS. The Windows amd64 test binary cross-compiled. Native Windows, Wintun, UAC, service recovery, ACL enforcement and NRPT behavior remain untested here. |
| Builds and static checks | `make tun-helper` built amd64 and arm64 for each system. `go vet` passed for the shared package and each platform’s helper on arm64. |

**Correction to §9.** Go rejected both documented fuzz commands from `cli/` because `tunhelper` is outside that main module. Run these from the repository root.

```sh
CGO_ENABLED=0 go test -mod=readonly ./tunhelper -run '^$' -fuzz '^FuzzRead$' -fuzztime 60s -parallel 2
CGO_ENABLED=0 go test -mod=readonly ./tunhelper -run '^$' -fuzz '^FuzzReadFrame$' -fuzztime 60s -parallel 2
```

**Release decision at review time** — hold build 2 pending fixes and deterministic regression tests. The build 3 update above records the fixes. The signed deployments and live traffic, DNS and network-transition checks in §§8–10 are still required for CO-293.
