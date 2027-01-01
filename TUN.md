# Review: the tunnel helper of `ur tun`

**Review candidate for CO-293, helper build 5.** The new routes and resolver are ready for native qualification. Release still requires the platform reviews below. The earlier observations in part 10 refer to the builds named there.

For the person who reviews the helper. It takes Go, and knowing macOS, Linux or Windows well.

## 1. What it is, and what your review decides

`ur tun` gives a computer a network interface that leads into its URnetwork network. Only an administrator may make one, set its routes, or say which resolver answers which names, and `ur` runs as the person. So a second, small program does those few things: `ur-tun-helper`. It runs as root on macOS, as root with one capability on Linux, and as LocalSystem on Windows. The person allows it once.

A fault in it can give an attacker the whole computer. **The first release of `ur` waits for this review, on all three systems.** It decides whether the rules in part 3 and the promises in part 4 hold.

Read as if every message came from a program that wants an administrator's rights, or the computer's traffic without the person's yes. Trust no comment, and nothing that `ur` is said to do.

## 2. The scope

The original review covered `f8e969f83`. The earlier line numbers and size estimates below refer to that commit and helper build 2. [TUN-REVIEW.md](TUN-REVIEW.md) records the findings, fixes and regression tests for build 3. Include the daemon and its resolver when reviewing the changes in build 5.

Build 5 requires agreement on the private resolver before reporting default traffic. A new daemon checks the helper build before sending `tunnel_dns`. With a build 4 helper, it asks for an update and keeps the device routes. Build 4 introduced the network's own ranges. A helper older than build 4 cannot open a tunnel for this daemon. A build 5 helper declines default traffic from a daemon without that signal. Reinstall the matching helper before enabling default traffic. Device-only operation still uses the private zones. Direct privileged operation without the helper is limited to device routes.

Read `tunhelper/routes.go` with `sdk/tunnel_local_routes_test.go` in the sibling project. Follow `cli/tun_device.go` into `cli/tun_dns.go`, `device/bridge_resolver.go` and `device/bridge_route.go`. Inspect the helper's platform code as well as the first review's files. The historical route cleanup also covers objects left by a previous helper.

```sh
git diff --stat f8e969f83 HEAD -- tunhelper cli/ur-tun-helper 'cli/tun*.go' 'cli/cmd_tun_helper*.go' device/bridge_resolver.go device/bridge_route.go
```

| System | Runs as | Files | Lines |
|---|---|---|---:|
| all | | `tunhelper/tunhelper.go`: the messages and their bounds | 284 |
| all | | `tunhelper/log.go`: what holds the log | 94 |
| macOS | root | `cli/ur-tun-helper`: `main_darwin.go`, `caller_darwin.go`, `tunnel_darwin.go`, `left_darwin.go`, `kernel_darwin.go` | 1,133 |
| macOS | the person, but root does what it writes | `cli/tun_helper_install_darwin.go`: launchd's file and each `sudo` step | 323 |
| Linux | root with `CAP_NET_ADMIN` alone | `cli/ur-tun-helper`: `main_linux.go`, `tunnel_linux.go`, `left_linux.go`, `kernel_linux.go`, `resolved_linux.go` | 1,334 |
| Linux | systemd | `cli/ur-tun-helper/units`: the service's template and the socket's | 53 |
| Linux | the person, but root does what it writes | `cli/tun_helper_install_linux.go`: each `sudo` step | 319 |
| Windows | LocalSystem, and an administrator while it installs | `cli/ur-tun-helper/windows`: `helper.go`, `tunnel.go`, `main_windows.go`, `install_windows.go`, `system_windows.go` | 1,605 |
| Windows | LocalSystem | `tunhelper/packets.go`: the packets on the pipe | 65 |
| Windows | the person, who asks for the permission window | `cli/tun_helper_install_windows.go` | 329 |

The helpers share only `tunhelper`, so each can be reviewed by itself. They import the standard library, `golang.org/x/sys`, `golang.org/x/net/route` (macOS) and `golang.zx2c4.com/wintun` (Windows).

**Outside, and why that is safe:**

| What | Why |
|---|---|
| `ur`'s own side: the other `cli/tun_helper*.go`, `cli/tun_own_address*.go` | It runs as the person, and the helper believes none of it |
| `cli/cmd_tun_helper.go`: the question and the yes | `sudo` and Windows give the right. Only P-13 rests on this |
| Direct privileged fallback in `cli/tun_darwin.go`, `tun_linux.go` and `tun_windows.go` | Check that the fallback can connect devices only. Default traffic requires the helper. |
| `uninstall.sh`, packages and signing, in other repositories | A person starts them. Packages put the same files in place, switched off |
| Wintun 0.14.1: `wintun.dll` and its driver | WireGuard LLC's own, signed and unchanged, held to its SHA-256 |
| `try` folders, `try-on-*` scripts, tests | They never ship |

## 3. What goes into the tunnel

These are the rules that your review holds the code against. R-1 to R-5 are for the time while `ur tun` carries all of the computer's traffic.

While no exit is there, it doesn't: that traffic goes by the computer's own routes (owner decision 606). So a network that blocks the way to the exits gets it directly. With `ur tun --route-local=off` it is refused until an exit is there. Both are so today: `urTunPlanDefault`, `TestTunPlansDefaultTrafficForEveryCombination`.

**R-1. Every address goes into the tunnel but the local ones, and a local network can't change that:** not by the routes that DHCP hands out (option 121 and its like, RFC 3442), not by IPv6 router advertisements (RFC 4191), not by calling a public range its own subnet. These attacks are known: CVE-2024-3661 (TunnelVision) and CVE-2023-36672 (LocalNet, a part of TunnelCrack).
*Build 5.* The helper computes the public coverage independently of the addresses the daemon supplies. On Linux a rule selects the tunnel table before the main table. Only the fixed local ranges fall through to the host. A rule for destination port 53 runs first. Earlier policy rules still take precedence, including a separate VPN's routing table. Check both families in the real kernel test.

On the other desktops, changes to the host's routes trigger another comparison. A 30 second refresh also covers missed notifications.
- *Windows.* While default traffic is active, `windows/policy.go` and `windows/policy_windows.go` install connection rules in a [dynamic filtering session](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineopen0). The helper uses the pipe client's program identity for its transport exception. The [sublayer](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_sublayer0) holds separate rules for each family, using [host order for IPv4](https://learn.microsoft.com/en-us/windows/win32/api/fwptypes/ns-fwptypes-fwp_v4_addr_and_mask). Check native connections and the effect of existing firewall policy. Treat guest systems and containers as separate qualification cases.
- *macOS.* In `tunnel_darwin.go` the helper keeps the platform's default lookups for bound sockets and installs more specific parts of public ranges. A conflicting host route can prevent complete coverage. The helper must report the conflict. There is a time window before a new host route is observed and covered. The service experiment in part 10 is historical.
- *Bounds.* A comparison on Windows or macOS covers at most 512 distinct competing public prefixes. Beyond that the helper reports incomplete coverage. Exercise that response during initial setup and repair. Refresh is coalesced at the daemon's sync interval.

**R-2. Local is a fixed list, never what the network claims.** All our apps use the same one, `tunnel_local_routes.go` in our `sdk` repository: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 224.0.0.0/4 and 255.255.255.255; fe80::/10, fc00::/7 and ff00::/8. Traffic to them always bypasses the tunnel, but for DNS (R-5).
*Build 5.* `tunhelper.LocalRoutes` is checked against the SDK. Inventory can still exclude a destination from a requested device route. It cannot expand the list of local ranges for default traffic.

**R-3. The one exception is a forwarding rule in sidecar for a local network.** Then its range goes into the tunnel, to the device that serves it. Where the computer itself is on that range, the local network wins until the range is remapped (DESIGN.md, 17.7).
*The code today:* does it. `takenByOther`, `TestWhatOthersHaveStaysTheirs`.

**R-4. Tailscale's addresses bypass the tunnel.** The list has them: Tailscale takes its IPv4 addresses from 100.64.0.0/10, the shared address space of RFC 6598, and its IPv6 range fd7a:115c:a1e0::/48 lies in fc00::/7 (RFC 4193). `ur`'s own addresses are from 100.64.0.0/10 too, and go into the tunnel by narrower routes of their own.
*Build 5.* The fixed list covers these ranges even when no other interface has a route for them. The tunnel's own private routes remain separate.

**R-5. DNS goes through the tunnel.** The computer's DNS server is a stand-in address, which the tunnel catches and answers itself by encrypted DNS, as in our apps. No DNS server that the network names gets a way past the tunnel. While default traffic is in the tunnel and no exit answers, a query gets no answer, and the network's server is never asked. DNS follows the traffic: while default traffic goes directly, names go to the computer's own servers again, and with `ur tun --route-local=off` they are refused with the rest. DNS and the routes switch in one step, both ways. Names of `ur`'s own zones are answered in both states. A program that itself asks a local DNS server, such as 192.168.1.1, is answered through the tunnel or refused on Linux and Windows. On macOS it reaches the server directly. Each is what our app does there. On Linux, a program of the person's own account that binds itself to the network's interface can still ask a server there, as with its other traffic; other accounts can't. Names that another VPN answers stay with it, by its more exact rule: Tailscale's `ts.net`, and what a network of its adds, which it answers at 100.100.100.100.
*Build 5.* The daemon starts the encrypted upstream before asking the helper to cover ordinary names. It retires that upstream after a successful return to split DNS. No exit with local routing disabled gives a refusal. A failed resolver update cannot produce a successful default status. The operating systems perform several operations during a switch. Verify the intervals between them on real hosts as well as the final state.

- Linux publishes the root routing domain on the tunnel link via systemd-resolved. The separate port 53 rule also covers direct queries. The isolated kernel test uses a simulated resolver bus. Check the host's real resolver selection separately.
- Windows uses the root suffix in the adapter's name resolution policy. The connection rules cover direct DNS and leave the more specific overlay resolver available. Check group policy, reconnect and service exit.
- macOS publishes a separate default DNS service for the life of a [temporary dynamic store session](https://github.com/apple-oss-distributions/configd/blob/main/SystemConfiguration.fproj/SCDynamicStore.h#L259-L275). See Apple's [DNS configuration](https://github.com/apple-oss-distributions/configd/blob/main/Plugins/IPMonitor/dns-configuration.c#L252-L302) and [service handling](https://github.com/apple-oss-distributions/configd/blob/main/Plugins/IPMonitor/ip_plugin.c#L4673-L4694). Check more specific zones, a configd restart, and that ending the session leaves the previous services in place.

**R-6. While `ur tun` connects only the person's own devices,** the computer's routes, its DNS and its order of networks stay as they are. Into the tunnel go the network's own addresses, the ranges of R-3, and questions for its private names.
*The code today:* does it, but for Windows' order of networks (part 10). A `Set` without `default_traffic`, `TestTunnelFromOpenToEnd`.

| For example | Goes | By | Build 5 check |
|---|---|---|---|
| 198.51.100.7, a host of the internet | into the tunnel | R-1 | yes |
| the same, where DHCP hands out a route to 198.51.100.0/24 | into the tunnel | R-1 | verify during setup and repair |
| 192.168.1.20, a printer beside the computer | directly | R-2 | yes, but a search for it may fail (part 10) |
| 10.4.0.9, where only the default route reaches it | directly | R-2 | verify during setup and repair |
| 10.20.0.9, where a device of the network serves 10.20.0.0/16 | into the tunnel | R-3 | yes |
| the same, where the computer is on 10.20.0.0/16 itself | directly | R-3 | yes |
| 100.101.5.6, a computer in the person's Tailscale | by Tailscale | R-4 | yes |
| 100.72.0.9, a device of the person's URnetwork network | into the tunnel | R-4 | yes |
| a name that a browser looks up, whichever DNS server DHCP names | into the tunnel | R-5 | verify during setup and repair |
| `host.example.ts.net`, a name of the person's Tailscale | to Tailscale | R-5 | test the separate overlay policy |
| the DNS server 192.168.1.1, asked by a program itself | on macOS directly; on Linux and Windows into the tunnel, or refused | R-5 | verify native resolver and direct port 53 separately |

## 4. Who is trusted with what

| Who | May | Must never be able to |
|---|---|---|
| The person's account, after the yes | send the computer's traffic into the tunnel, other accounts' too (part 3); give the tunnel private addresses; answer names under `ur.network` | get an administrator's rights, read or write a file or start a program by them, change another program's interface, route or name |
| Another program of that account | Linux and Windows: the same, since it could put its code into `ur`'s process. macOS: nothing by itself, since only an `ur` that we signed is heard | the same |
| Another account | use the tunnel's routes, as with any VPN | call the helper, end or change a tunnel, read its packets |
| URnetwork's servers, providers, other members | send packets, and tell `ur` what the network looks like | reach the helper, or get more through `ur` than part 6's bounds |
| Somebody on the local network | be reached at local addresses | reach the helper, or have traffic go round the tunnel (R-1 and R-5, with CO-293) |

**What the helper doesn't do.** These are facts of the design and no findings:
- *A program of the person's can use `ur`,* and so the tunnel, as the person does, on macOS too.
- *A program that binds itself to an interface goes by that interface.* `ur`'s own connections do so on purpose. A connection that was open before may stay where it was.
- *Nothing holds the traffic back* once `ur` or the helper ends: it goes its ordinary way again. `ur tun --route-local=off` refuses it only while `ur` runs and no exit is there.
- *Linux may still follow an IPv4 redirect that comes out of the tunnel,* where its settings for all interfaces allow it, as on Ubuntu. It moves one address from the local router to another host of that network for some minutes, and leads nothing into the tunnel or out of it.
- *Windows' permission window names the program, not the account that the service is for.* By such a yes another account could get the helper, nothing more.

### The promises

`git grep -n 'func TestName'` finds a test. "mac", "linux" and "win" say whose it is where not all three have it.

| | Promise | Kept by | Shown by |
|---|---|---|---|
| P-1 | Another account can't open the socket or the pipe, and is refused by the kernel's word where it could | the socket's mode and owner; `accountOf`; Linux `personOf`; Windows `pipeAccess` | `TestAnotherAccountIsNotHeard` (mac, linux), `TestSocketSaysWhoseItIs` (linux). Windows: no test, only the script's part 3 |
| P-2 | macOS: only an `ur` that URnetwork signed is heard, asked anew after each message. One's own build is heard only where root's own file says so | `signatureOf`, `ours`, `read` | `TestOnlyOurUrIsHeard`, `TestOurSignatureIsAllOfIt`, `TestKernelNamesTheOneWhoWroteLast` |
| P-3 | No message puts on more than part 6's bounds allow | `Read`, `Decode`, `Check` | `TestAddressBounds`, `TestRouteBounds`, `TestZoneBounds`, `TestCheckCounts`, `FuzzRead`, `TestOutOfBoundsEndsTheTunnel` |
| P-4 | No packet that comes out of the tunnel gives it an address or a route | Linux `settle`, before the interface is up, 5 s later and with each `Set`; Windows `setUp`; macOS takes none on a utun | `TestLinkHasItsSettingsBeforeItIsUp`, `TestLinkGetsItsSettingsOnceMoreByItself`, `TestNoTunnelWithoutTheLinksSettings`, `TestSettingsOfTheLink`, as root `TestRealKernelTakesNoSettingsFromPackets` (linux); `TestRealWindowsTakesEachChange` (on a real Windows alone). macOS: no test, but its source, named in DESIGN.md §17.11.1 |
| P-5 | No message names an interface, a gateway, an account, a path or a command, or holds free text | the types in `tunhelper.go` | `TestReadRefusesWhatIsNoMessage` |
| P-6 | The helper starts no program, opens no network connection and listens on no network | its imports | `TestImportsAreTheListed` |
| P-7 | Another program's routes, names and addresses stay as they were, and so do another tunnel's. *Exception, designed, not built:* on macOS, a route to a single public IPv6 address that a router advertised or that somebody added by hand. macOS puts ours in its place | `takenByOther`, `setRoutes`, `setAddresses`, `setNames`, `nameOwner`; Linux `ours`, `carry` | `TestWhatOthersHaveStaysTheirs`, `TestAddressTakesNoHostsPlace` (mac, win), `TestFilesFollowNoLink`, `TestPlantedFileTakesNoRouteOff` (mac), `TestTwoTunnelsLeaveEachOtherAlone` (win), `TestOneTunnelCarriesDefaultTraffic` (linux) |
| P-8 | When either side ends, all that was put on comes off. What a helper that was killed left, the next one takes off. *Exception, designed, not built:* the route that P-7 excepts is missing after `ur tun`, until the Mac joins that network again or it is added again. That is read in configd's source and not tried. The traffic goes by the default route meanwhile | `close`, `clearLeft` | `TestTunnelFromOpenToEnd`, `TestStopTakesEverythingOff` (win), `TestNextRunTakesOffWhatACrashLeft` (mac, linux), `TestNextStartTakesOffWhatACrashLeft` (win) |
| P-9 | `on` means that the default traffic of each family that the computer has goes into the tunnel, but for the narrower routes of R-1, until CO-293. Where another VPN carries it ahead of the tunnel, or a part of it wider than /8, none goes in and the answer says so | `setDefault`, `PartOfDefault`; Linux `defaultOfOthers`; Windows `partOfOthersDefault` | `TestDefaultTrafficIsAllOrNothing`; `TestDefaultTrafficOfAnotherVpnStaysItsOwn`, `TestRulesThatTakeAll` (linux) |
| P-10 | Once on, it stays on while one network goes and another comes, until `ur` asks it off | `carries`, `setDefault`; Linux `ruleProtocol` | `TestNothingLeavesBesideTheTunnelBetweenTwoNetworks`, `TestTablesThatDoNotReadLeaveTheTunnelAsItIs` (linux), `TestNothingLeavesBesideTheTunnelWhenNetworkdStarts` (linux) |
| P-11 | The log names no address, range, name or interface, and no caller can fill the disk with it | each log line, `Why`, and the errors that end a run; `tunhelper/log.go`, for one run. macOS and Linux start a run for each connection: there `boundLog`, or the journal's own limits, hold the whole. Windows `logMaxByteCount` | `TestLogNamesNothingOfTheNetwork`, `TestLogSaysEachReasonOnce`, `TestLogHasAMostForATunnel`, `TestLogHasAMostForAnHour`; `TestLogHasEachReasonOnce` (mac, linux), `TestLogBeginsAnewWhereItIsLong` (mac), `TestCallerCannotFillTheLog` (win) |
| P-12 | A caller can't hold much: 64 KiB for a message, 128 KiB for packets, 10 s to say hello, 8 tunnels for each account | `Read`, `ReadFrame`, `helloTimeout`, `tunnelMaxCount`; launchd's `Instances`, systemd's `MaxConnections` | `TestReadStopsAtTheMostBytes`, `FuzzReadFrame`; `TestHelloAloneHasADeadline`, `TestTunnelsHaveAMost` (win). macOS and Linux: no test for the 10 s and the 8, and launchd.plist(5) doesn't name `Instances` |
| P-13 | Interactive installation asks at a terminal. Explicit `--yes` also permits unattended installation with noninteractive authorization. The agent harness is refused in either case. `--dry-run` shows the steps | `runUrTunHelper`, `runUrTunHelperSteps` | `TestTunHelperAsksOnceAndInstalls`, `TestTunHelperNoLeavesEverything`, `TestTunHelperIsNoAgentsToInstall`, `TestTunHelperDryRunShowsTheVerySteps`, `TestTunHelperWindowsOpensNoWindowForNobody` |
| P-14 | What is installed is the helper that came with that `ur`, and only an administrator can change it, from the check on | `InstallSteps`, `rootsFolders`, `rootsAlone`; Windows `ownProgram`, `driver` | `TestTunHelperUsesNoCopyThatChanged`, `TestTunHelperLinuxTrustsRootAlone`, `TestTunHelperWindowsIsAdministratorsAlone`, `TestRealWindowsInstallsNoOtherFile` (on a real Windows alone) |
| P-15 | Windows: the person can start the service and change nothing of it, and no program without an administrator's rights can answer in its place | `serviceAccess`, `pipePrefix`, `FILE_FLAG_FIRST_PIPE_INSTANCE` | no test, only the script's part 3 |
| P-16 | The helper looks into no packet. On macOS and Linux it closes its descriptor as soon as `ur` has one | `serve`; Windows `receive`, `send` | no test |

## 5. How it runs

**macOS.** launchd starts one run for each connection to `/var/run/network.ur.tun-helper.<uid>.sock`, as root, with the connection as its standard input. The program is `/Library/PrivilegedHelperTools/network.ur.tun-helper`. Its file for that person, `/Library/LaunchDaemons/network.ur.tun-helper.<uid>.plist`, gives it the person's number, and `own-build` where URnetwork didn't sign the `ur` that installed it.

1. It asks the kernel whose account calls, and ends for any but the person's or root's.
2. It takes off what a dead run of that person's left.
3. It reads the hello, asks the kernel which program sent it, and refuses any but our `ur`.
4. It makes a locked file in `/var/run`, opens a utun, hands the descriptor to `ur` and closes its own.
5. For each `Set` it asks again who sent it, checks the bounds, reads the routing table, and changes what differs: addresses, routes, then names, each a file in `/etc/resolver`. It notes the routes in the locked file first, and puts the ways round the tunnel on before the default route's parts.
6. When the connection ends, it takes everything off in the opposite order.

*Default traffic* is eight IPv4 and ten IPv6 routes beside the computer's own default route, which stays. They leave out 0.0.0.0/8 and ::/10, where no host of the internet is: at 0.0.0.0 and :: macOS looks for the way of a socket bound to an interface, as `ur`'s are. *If it is killed,* the utun goes once `ur` closes the descriptor. The ways round and the files of names stay until the next run, which `ur` starts. *Log:* `/var/log/network.ur.tun-helper.<uid>.log`.

**Linux.** systemd listens on `/run/ur-tun-helper/<uid>.sock` and starts one run of `ur-tun-helper@.service` for each connection: root with `CAP_NET_ADMIN` alone, a file system that is read-only but for `/run/ur-tun-helper`, no device but `/dev/net/tun`, no sockets but Unix and netlink. It may write IPv6's settings of the interfaces, `/proc/sys/net/ipv6/conf`, since netlink can't set all of them.

1. It ends unless the account that calls, by the kernel's word, is the one in the socket's name, or root.
2. It takes off what a dead run left, if no tunnel holds the lock.
3. It reads the hello, opens a tun that belongs to root, has it follow no router and no redirect before it is up, hands the descriptor over and closes its own.
4. For each `Set` it checks the bounds, reads all routes and rules over netlink, and changes what differs: addresses, routes, rules, then names, by D-Bus to systemd-resolved.
5. When the connection ends, it takes off the rules and the routes, frees the lock, and deletes the interface.

*Default traffic* is a table of its own, `0x7572`, and two rules for each family: priority 32762 looks into the main table but not at its default route, 32763 into the helper's table. An address that keeps its way is a `throw` there. One tunnel on the computer has it at a time, by the lock `default-traffic.lock` beside the sockets. The rules say that they are the kernel's, since systemd-networkd removes others'. *If it is killed,* the interface goes with `ur`'s descriptor. The rules and the throws stay until the next run, and lead nowhere. *Log:* the journal.

**Windows.** `ur` starts the service `ur-tun-helper-<SID>`: LocalSystem with `SeLoadDriverPrivilege` alone, from `%ProgramFiles%\URnetwork Tunnel Helper`. One service serves up to 8 tunnels of its person, and ends 30 s after the last.

1. It takes off what a crash left, then makes the pipe `\\.\pipe\ProtectedPrefix\Administrators\ur-tun-helper\<SID>`. Only an administrator may make one there, and only that person may open it.
2. For each call it reads the hello, opens a Wintun adapter, turns off its search for routers, and answers with its name.
3. Packets go both ways over the same pipe, between the messages, since an adapter can't be handed over.
4. For each `Set` it checks the bounds, reads the routing table, and changes addresses, routes and names, one rule of Windows' DNS client (NRPT). It first notes the ways round in a registry key that a restart empties.
5. When the connection ends, everything comes off and the adapter closes.

*Default traffic* is 0.0.0.0/1, 128.0.0.0/1, ::/1 and 8000::/1. *If it is killed,* the adapter goes with it. The ways round and the rule for names stay until the service starts again, by itself after a second or when `ur` calls. Wintun's driver stays on purpose, since other programs share it. *Log:* beside the program.

**Installing.** On macOS and Linux `ur` runs fixed `sudo` steps. The program goes through a pipe, so root opens no file of the person's, and root's copy is compared before it takes its place. On Windows `ur` starts `ur-tun-helper.exe install <SID>` through the permission window, and the program installs itself. `ur tun helper install --dry-run` only prints the steps. By default a person approves at a terminal. With `--yes` and no terminal, Unix uses `sudo -n` and Windows requires an already elevated process. The agent harness cannot install or remove the helper, even with `--yes`.

## 6. The wire

One connection is one tunnel. A message is its length, 4 bytes, big-endian, and a JSON object of at most 64 KiB. An unknown field, anything behind the object, a longer message or a value out of bounds ends the connection, and the tunnel with it. All in `tunhelper/tunhelper.go`: `Read` 257–271, `Decode` 274–284, `Check` 218–242.

| Message | Field | Bounds |
|---|---|---|
| `Hello`, to the helper, once | `protocol` | 1 or more |
| | `open` | false only asks for the helper's number, and takes off what a crash left |
| `Welcome`, back | `protocol`, `build` | Protocol 1. Build 2 at `f8e969f83`, build 3 with the first review fixes, build 4 for the network’s own ranges, build 5 for tunnel DNS |
| | `device` | the interface's name. On macOS and Linux its descriptor comes beside the message (`SCM_RIGHTS`) |
| | `errno` | Windows: why no adapter opened |
| | `refused` | macOS: the caller isn't our `ur` |
| `Set`, to the helper, as often as the tunnel changes: always all that is wanted | `addresses` | at most 10, in 100.64.0.0/10, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or fd00::/8 |
| | `routes` | at most 1,024, without host bits. IPv4: /8 or narrower, none that begins with 0, 127, 169.254 or 224 and up. IPv6: in fd00::/8, /48 or narrower |
| | `own` | up to 32 ranges for the network’s own devices, subject to the same bounds as routes |
| | `zones` | at most 8: one label under `ur.network`, or the reverse zone of a private /16 |
| | `resolver` | an address as in `addresses` for split zones or default traffic |
| | `default_traffic` | whether the computer's default traffic goes in too |
| | `tunnel_dns` | true for default traffic. The helper also checks the private resolver and its route. |
| | `keep` | accepted for compatibility with older callers, at most 256 addresses. These addresses grant no exceptions. |
| | `mdns` | Linux: whether systemd-resolved searches the tunnel for hosts |
| `Done`, back | `left_count`, `failed_count` | routes left to others who have them; changes that the system refused |
| | `names` | whether every zone resolves |
| | `default_traffic` | `on`, or why not: `no_default_route`, `half_in_use` (another VPN has it), `refused` |
| | `refused` | what the system refused: kind, family, error number, how many. Never which |

`routes` takes public IPv4 ranges on purpose: the person's one yes covers the computer's default traffic, so a part of it is no more than they allowed.

**Packets, on Windows alone** (`tunhelper/packets.go`): a frame whose length has its highest bit set holds packets, at most 128 KiB of them, each behind its own length of 2 bytes. A packet of no bytes, or one longer than its frame, ends the connection.

## 7. In what order to read

First the wire, 284 lines. Then one system, from its caller to its kernel. Numbers behind a function are its lines. The tests run against a stand-in, `testKernel` or on Windows `testSystem`: read it before you trust a test.

| | macOS, `cli/ur-tun-helper` | Lines |
|---|---|---:|
| 1 | `main_darwin.go`: `run`, `serve` 125–182, `read` | 203 |
| 2 | `caller_darwin.go`: `ours`, `askPeer`, `accountOf`, `signatureOf` 81–106 | 106 |
| 3 | `tunnel_darwin.go`: `set` 113–143, `setDefault` 151–189, `waysRound`, `takenByOther`, `setRoutes` 259–308, `setAddresses`, `close` | 361 |
| 4 | `left_darwin.go`: `createLeft`, `clearLeft` 63–88, `nameOwner`, `setNames` 125–155 | 165 |
| 5 | `kernel_darwin.go`: `open`, `address`, `ioctl`, `routeMessage`, `parseRoute` | 298 |
| 6 | `cli/tun_helper_install_darwin.go`: `urTunHelperPlist`, `InstallSteps` 209–249, `rootsAlone` | 323 |

| | Linux, `cli/ur-tun-helper` | Lines |
|---|---|---:|
| 1 | the two files in `units` | 53 |
| 2 | `main_linux.go`: `run`, `personOf`, `serve` 101–157, `accountOf` | 186 |
| 3 | `tunnel_linux.go`: `set` 143–182, `setDefault` 185–246, `takenByOther`, `setRoutes`, `setRules` 323–352, `close` | 408 |
| 4 | `left_linux.go`: `carry`, `clearTable`, `tableInUse` | 101 |
| 5 | `kernel_linux.go`: `open` 45–75, `routeBody`, `ruleBody`, `dump`, `parseAttributes`, `ask` 329–373 | 396 |
| 6 | `resolved_linux.go`: `setResolved`, `call`, `read` 164–208 | 243 |
| 7 | `cli/tun_helper_install_linux.go`: `InstallSteps` 195–236, `rootsFolders` | 319 |

| | Windows, `cli/ur-tun-helper/windows` | Lines |
|---|---|---:|
| 1 | `tunhelper/packets.go` | 65 |
| 2 | `helper.go`: `run`, `serve` 146–244 | 244 |
| 3 | `main_windows.go`: `pipeAccess`, `Execute`, `accept` 125–157, `waitForCall` | 206 |
| 4 | `install_windows.go`: `serviceAccess`, `personOf`, `installSteps` 111–149, `ownProgram` 183–212, `driver`, `makeService` 253–298 | 352 |
| 5 | `tunnel.go`: `set`, `setDefault` 145–179, `partOfOthersDefault`, `waysRound`, `setRoutes`, `clearLeft` | 352 |
| 6 | `system_windows.go`: `open`, `setUp`, `route`, `table`, `names` 309–354, `receive` | 451 |
| 7 | `cli/tun_helper_install_windows.go`: `Run`, `urTunHelperRun`, `urTunHelperAdministratorsAlone` | 329 |

## 8. What to try to break

| All three: try | Where | You would notice |
|---|---|---|
| Messages, in any order, that put on something outside part 6's bounds | `Check`, `RouteAllowed`, `ZoneAllowed`, `set` | the system's own lists |
| A message without end: a length and no body, 64 KiB of brackets, a number as long as the message | `Read`, `Decode`, `serve` | the process grows, or stays after its caller ended |
| Two connections at once, or one that dies in the middle of a `Set` | `clearLeft`, `setRoutes`, `close` | something is left after both ended, or the living one's is gone |
| Taking off or covering another program's route: another VPN's part, a host of the local network | `takenByOther`, `waysRound`, `setDefault`, `setAddresses` | the routing table before, during and after |
| R-1: a network that claims a public range by DHCP's option 121, by a route in a router advertisement, or as its own subnet | `setDefault`; CO-293 | `route -n get`, `ip route get` or `Find-NetRoute` names the network's interface while the answer says `on` |
| R-2: the edges of the list, such as 172.15.255.255, 172.32.0.0 and 100.128.0.0; a local address written as IPv6, such as ::ffff:192.168.1.1 | CO-293 | the same |
| R-3: a forwarding rule for the range that the computer is on, or joins later | `takenByOther`, `setRoutes` | the printer is out of reach |
| R-4: Tailscale started before `ur tun`, started after it, and ended while it is on | `takenByOther` | `tailscale ping` fails, or an address of `ur`'s goes to Tailscale |
| R-5: a DNS server that the network names, with a public address and with a local one; a query while no exit answers, with `--route-local` on and off; a lookup while the two switch | `waysRound`; CO-293 | a capture of port 53 on the network's interface |
| R-5: a `ts.net` name, with Tailscale started before `ur tun`, started after it, and ended while it is on | CO-293 | the name doesn't resolve, or its query goes into the tunnel |
| `ur`'s own connections that fail while the answer says `on` | `waysRound`; macOS `parts4`, `parts6` | a socket bound to the interface reaches nothing |

| macOS: try | Where | You would notice |
|---|---|---|
| Being heard without being `ur`: a descriptor that `ur` gave or was given, `exec` over a connection, two programs on one | `signatureOf`, `read` | a `Welcome` without `refused` |
| A file, link or folder in `/etc/resolver` or `/var/run`, where the group `daemon` may write, that has it write, remove or read elsewhere | `clearLeft`, `nameOwner`, `setNames`, `writeNew` | a file changed elsewhere, or a route gone that the helper didn't put on |
| Memory that the kernel writes past: the only `unsafe` | `askPeer`, `signatureOf`, `open`, `address`, `ioctl` | compare the structs with the SDK's `net/if_utun.h`, `netinet6/in6_var.h`, `sys/un.h`, and xnu's `bsd/sys/codesign.h`. A wrong size can work by luck |
| R-1 and R-5: a route or a resolver for one interface alone | `usable`; CO-293 | the flag `I` in `netstat -rn`; `scutil --dns` |
| An address that is gone and still serves as a sender | `setAddresses`, `leanMessage` | `route -n get` names it |

| Linux: try | Where | You would notice |
|---|---|---|
| Another program's rule or route with our priority, table or protocol, which the helper removes or takes for its own | `ours`, `clearTable`, `tableInUse` | `ip rule`, `ip route show table all` |
| R-1: a route in the main table, which our first rule reads before the tunnel's; a rule ahead of ours | `setDefault`, `setRules`; CO-293 | `ip rule`, `ip route get` |
| R-5: another link's DNS server, which systemd-resolved asks by itself; a computer without systemd-resolved | `setResolved`; CO-293 | `resolvectl status` |
| Rules that stay after `on` was taken back, or a lock that nobody holds | `carry`, `letGo`, `set` | `ip rule` |
| A netlink answer cut short, or not the kernel's; a message that differs from its Go struct | `dump`, `parseAttributes`, `ask` | `ip monitor` |
| A bus that lies about its lengths, or answers another call | `read`, `call` in `resolved_linux.go` | a panic, or it grows |
| A holder of the descriptor that makes the interface stay, or hands it to another account | `open`, `remove` | `ip link` after the end |

| Windows: try | Where | You would notice |
|---|---|---|
| Another account, another computer, or a page in a browser that opens the pipe | `pipeAccess`, `accept` | `try.exe other <SID>` from another account gets in |
| A program that answers in the service's place, so that `ur` gives it the packets | `pipePrefix`; `urTunHelperDial` in `cli` | a pipe of that name, made without an administrator's rights |
| Another file in the program's place between the yes and the copy; another DLL beside it | `ownProgram`, `openHeld`, `driver`, `replace` | `Get-FileHash` of the installed files isn't the release's |
| A service that its person can turn into another program; a SID that is a group's | `makeService`, `serviceAccess`, `personOf` | `sc.exe config` or `sc.exe sdset` works; a service named for S-1-5-32-545 |
| Two frames read as one, a packet longer than its frame | `ReadFrame`, `NextPacket`, `serve` | a panic, or it grows |
| Memory that Windows writes past, or uses after it was given back | `route`, `address`, `table`, `setUp`, `openVolatileKey`, `waitForCall`, `makeService` | compare the structs with netioapi.h, ws2ipdef.h and winsvc.h, and see who frees each call's memory |
| R-1: DHCP's option 249, Microsoft's own form of 121 | CO-293 | `Find-NetRoute` |
| R-5: Windows asks the DNS servers of every adapter at once | `names`; CO-293 | `pktmon`, port 53 |
| Something left after both ends are killed | `clearLeft`, `remember`, `names` | `Get-NetRoute`, `Get-DnsClientNrptRule` |

Two questions for you. Which rights has the helper that it doesn't need: would a sandbox profile take them on macOS (Apple calls `sandbox_init` deprecated), and what does `systemd-analyze security` say on Linux? Should a `Set` that has begun have a deadline, as the hello has?

## 9. Build it, test it, try it

You need Go 1.27.5 and a Unix shell. `go.mod` looks for five of our repositories in folders beside this one: `connect`, `glog` and `operator-core` on their `sidecar` branches, `quic-go` on `main` and `gvisor` on `go`.

**Build** for all three systems from the repository root.

```sh
(cd cli && make tun-helper OUT=/tmp/ur-tun-helper)
```

**Test** from the repository root on both macOS and Linux. The helper tests select the local platform. These commands require no administrator privileges.

```sh
export CGO_ENABLED=0 GOFLAGS=-mod=readonly
go test ./tunhelper
(cd cli && go test ./ur-tun-helper ./ur-tun-helper/windows && go test -run 'TunHelper|LostTun|TunOffers' .)
go test ./tunhelper -run '^$' -fuzz '^FuzzRead$' -fuzztime 60s
go test ./tunhelper -run '^$' -fuzz '^FuzzReadFrame$' -fuzztime 60s
```

**Try it on a real computer.** Each script names its steps as root, ends with what passed and what didn't, and undoes itself, also after Ctrl-C. After a crash, `undo` does it. For seconds at a time the internet traffic goes into a tunnel that leads nowhere, so not over ssh.

*A Mac,* where your account is an administrator's:

```sh
sh cli/ur-tun-helper/try-on-a-mac.sh             # asks what to leave out, then for your password
sh cli/ur-tun-helper/try-on-a-mac.sh internet    # default traffic alone, less than a minute
sh cli/ur-tun-helper/try-on-a-mac.sh undo
```

It installs the helper as `network.ur.tun-helper-try`, with files in `/Library/PrivilegedHelperTools`, `/Library/LaunchDaemons` and `/var/log`. One part installs and removes `ur`'s own helper as a person would.

*Linux with systemd,* as yourself:

```sh
sh cli/ur-tun-helper/try-on-linux.sh             # asks what to leave out, then for your password
sh cli/ur-tun-helper/try-on-linux.sh all         # asks nothing, for a virtual machine
sh cli/ur-tun-helper/try-on-linux.sh undo
make -C cli try-linux OUT=/tmp/ur-try-linux ARCH=amd64    # a folder to copy to a computer without Go
```

`TRY_NETWORK` names a command that turns the network off and on, by the words `off` and `on`. The helper is `ur-tun-helper-try` in `/usr/local/libexec/urnetwork`, with units in `/etc/systemd/system`.

*Windows 11.* Make a folder with Go on any system, for `amd64` or `arm64`, and copy it over:

```sh
cd cli
out=/tmp/ur-try-windows; arch=amd64; mkdir -p $out
export CGO_ENABLED=0 GOFLAGS=-mod=mod GOOS=windows GOARCH=$arch
go build -trimpath -o $out/ur.exe ./ur
go build -trimpath -ldflags "-w -s" -o $out/ur-tun-helper.exe ./ur-tun-helper/windows
go build -trimpath -o $out/try.exe ./ur-tun-helper/windows/try
go test -c -o $out/real.exe ./ur-tun-helper/windows
cp ur-tun-helper/windows/try-on-windows.ps1 $out/
curl -fsSLo $out/wintun.zip https://www.wintun.net/builds/wintun-0.14.1.zip
unzip -p $out/wintun.zip wintun/bin/$arch/wintun.dll > $out/wintun.dll
```

Then in PowerShell, in that folder, not as administrator:

```powershell
powershell -ExecutionPolicy Bypass -File .\try-on-windows.ps1
powershell -ExecutionPolicy Bypass -File .\try-on-windows.ps1 -Undo
```

Windows asks for permission three times. `ur`'s own helper must not be installed yet. The folder `C:\Users\Public\ur-tun-try` and the account `ur-tun-try-2` come and go.

## 10. What has been shown, and what has not

**The tests of this commit ran on 2026-12-30,** on a Mac (macOS 27.2.1, Apple silicon) and in a Linux container on arm64 that had no root, no rights and no way out to a network. They run on stand-ins that answer as the systems did when we asked them.

| Tests | On | Passed | Skipped, and why |
|---|---|---:|---|
| `cli/ur-tun-helper` | the Mac | 30 | `TestRealKernelTakesWhatTheTunnelNeeds` and `TestRealKernelLetsBoundSocketsGoRound` need root |
| the same | Linux | 26 | `TestRealKernelTakesWhatTheTunnelNeeds` and `TestRealKernelTakesNoSettingsFromPackets` need rights |
| `cli/ur-tun-helper/windows` | both | 21 | none. Its tests of a real Windows, `TestRealWindows…`, are built, not run |
| `tunhelper` | both | 18 | none. The two fuzz tests ran on their seeds alone |
| `ur`'s own side in `cli`, all tests of the tunnel | the Mac | 168 | 4 open a real device and need root |
| the same | Linux | 113 | 12 change the computer's network and need rights |
| connect's, which bind `ur`'s sockets | Linux | all | that a socket really carries the mark takes rights: not seen |
| `uninstall.sh`'s | the Mac | 14 | 3 need PowerShell |

`ur`'s own tests for Windows (`cli/tun_helper_windows_test.go`, `cli/tun_windows_test.go`) pass the type checker and haven't run on this commit. `go vet` finds nothing on the three systems, and the helper builds for each of them on arm64 and amd64.

One test failed, once in 52 runs: `ur tun down` didn't come back within the daemon's limit (`TestTunBringsUpABridgeOverEachNetworksFollower`). That is `ur`'s side, not the helper's. The cause isn't known yet, and the test now prints what every part of the program waits for.

On the systems themselves, **every run was of a commit before the one under review:**

| System | When, and which helper | Shown |
|---|---|---|
| macOS (Darwin 27.2, Apple silicon) | 2026-12-29, `30b19f9fd` | the internet traffic of both families in and back, the ways round, bound sockets, nothing left. One check, of a layout that the helper no longer uses, met another error number than it expected; it has been mended and not run again |
| the same | 2026-12-29, before `189a17554`, with a default route in halves | another account, either side killed, the network gone and back, sleep, `ur`'s own install and removal, a program that isn't `ur` |
| Linux in virtual machines on arm64: Ubuntu 26.04 with systemd-networkd, Fedora 44 with NetworkManager and SELinux enforcing | 2026-12-30, `2d827ab11` | the internet traffic of both families in and back, bound sockets, another account, either side killed, the network gone and back, a name, nothing left |
| Windows 11 on arm64 in a virtual machine | 2026-12-29 and 30, up to `629d4c710` | the program's own install and removal, a tunnel without an administrator's rights, what the person may not do, the internet traffic of both families in and back, either side killed. Each passed by itself; the whole script has not yet passed in one run |

**Changed in the helper after those runs, and run on no real system yet:**

- *All three:* default traffic stays on between two networks (P-10), and the log has a limit (P-11).
- *macOS and Linux:* the helper looks for another VPN's default traffic in narrower parts too, and on Linux behind a rule of its own (P-9).
- *macOS:* where one of the tunnel's IPv4 addresses goes and another stays, the change of its routes names the tunnel as its scope (`leanMessage`). Without it, macOS would change the network's default route where the tunnel's own route is gone. The lookup was seen on macOS 27.2; the change itself hasn't run on a real kernel (`TestAChangeStaysOnTheTunnel`).
- *Linux:* the tunnel's link takes its settings from the helper alone, which the unit lets it write (P-4; `TestRealKernelTakesNoSettingsFromPackets` is for that), and the two rules have their place and say that they are the kernel's.

**Known, and not mended yet:** on Windows a search for a printer or a TV may go into the tunnel and find nothing, also with own devices alone. On Linux it may while `ur tun` carries all traffic. It is a search by multicast or broadcast from a program that names no interface. The fix is designed, not built.

**macOS' part of CO-293 has had two trials,** by a test program and not by the helper, on macOS 27.2 on 2026-12-30:

- *Held:* macOS chose the tunnel for both families, and what a program sent arrived in it. Bound sockets went by the network. Local addresses kept their way, one of them multicast. DNS was asked in the tunnel.
- *IPv6 failed in the first trial,* because the tunnel's own address was named as IPv6's router, which macOS refuses. It holds with another address of the tunnel's range, and also with two halves of IPv6 beside it.
- *A network that hands out routes to public addresses,* played by a second tunnel: three before the tunnel was up and five while it was. All eight ended in the tunnel, and macOS put none back by itself in the moment that was watched. One that comes while the tunnel is up can lead beside it for at most about 150 ms. That was under heavy load, and is a bound from the looks taken, not a measured time.
- *After the end* the default routes and DNS were as before. Routes that the program had covered with two halves were the network's again at once. Those that it had deleted were missing; the design no longer deletes any.
- *Not tried:* the network's ranges named in our service, as the design has it now, since the trial used the system's `route` command for them. Nor a real network that hands out such routes, internet traffic itself, and the helper's own code for this part, which isn't in this commit.

**Not shown either:**

| System | What |
|---|---|
| all | signed programs from a release's own packages. A counter that sees whether anything leaves beside the tunnel while the network switches |
| macOS | Intel, and the macOS before this one. Everything but the internet traffic with today's parts of the default route. How System Settings names the helper, and what `ur` sees once it is switched off there. Whether launchd holds back a helper that starts again within 10 s |
| Linux | a computer that isn't virtual, x86-64, sleep, `ur`'s own install, Debian, Arch, WSL2. Whether firewalld's IPv6 filter on Fedora Workstation lets answers through to `ur`'s bound sockets |
| Windows | x64, the permission window, a standard account, Administrator protection, sleep, bound sockets over UDP and IPv6, WSL2 in its NAT and its mirrored mode |

The release waits for these too: INTEGRATION.md, TUN-11 to TUN-13.

## 11. How to report a finding

Send each to whoever gave you this file, not into a public issue:

```text
Title:      what an attacker gets, in one sentence
Severity:   critical | high | medium | low
System:     macOS | Linux | Windows | all, with its version
Commit:     the one you read
Place:      file, function, line
Promise:    which of R-1 to R-6 or P-1 to P-16 it breaks, or "none, and there should be one"
Who:        which row of part 4's first table can do it
To show it: the steps or a program, what you saw, what you expected
Mend:       your idea, if you have one
```

*Critical:* an administrator's rights, or a file written or a program started by them. *High:* another account gets a tunnel, its packets or a change to it, or a rule of part 3, P-9 or P-10 doesn't hold. *Medium:* another program's route or name is lost, or something of ours stays. *Low:* the rest, also wrong words in this file.

Every finding gets a mend and a test that fails without it, in a commit that names the finding. It is closed when you say so. Say, too, what you read and found sound.

## For those who build it

The design is [DESIGN.md §17.11.1](DESIGN.md#17111-the-tunnel-helper), and `ur setup`'s part DESIGN-COMPUTE.md §38.7 to §38.16. Owner decisions 1718 to 1722: there is a helper; one yes covers all it can do; the first release waits for a review in house; nothing replaces an installed helper without a password; Windows' brings `wintun.dll` with its license.

- `ur update` doesn't bring an installed helper along yet (DESIGN-COMPUTE.md §45.8). `ur tun helper` and `ur doctor` name an older one. A mend from this review reaches a person once they run `ur tun helper install` again.
- Neither a Linux package nor winget removes an installed helper with `ur`: `ur tun helper remove` has to run first.
- `sudo ur tun` has its own copy of the macOS calls, in `cli/tun_darwin.go`. `cli/testdata/tun_darwin_messages.txt` holds both to the same bytes, so a mend in one belongs in the other.
- Each change to the helper raises `Build` in `tunhelper/tunhelper.go`, by which `ur` knows an older one.
