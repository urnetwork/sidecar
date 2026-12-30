# Handoff: `ur tun`'s root helper

2026-12-29. The design is [DESIGN.md §17.11.1](DESIGN.md#17111-the-tunnel-helper), with `ur setup`'s part in DESIGN-COMPUTE.md §38.7 to §38.16. The owner decided for the helper (1700, CO-258), that one yes covers all it can do (1701), and that the whole first release of `ur` waits for its review, which we do in house (1702). It isn't replaced without a password (1703), and brings `wintun.dll` once counsel has read its license (1704).

**Built for macOS,** on `feature/tun-helper` in sidecar, mmm and build: the helper, with the check that `ur` is ours; the daemon's side; `ur tun helper`; the row in `ur install` and so in `ur setup`; `ur doctor`'s check; uninstall.sh; the release's signing and packing. The helper ran as root on the owner's Mac four times on 2026-12-29, by `cli/ur-tun-helper/try-on-a-mac.sh`, and all of its parts have passed. Not all with the same routes: until the third run the default route went on in halves, which hid the way from `ur`'s own sockets. The fourth ran with today's parts, and tried the internet traffic and those sockets alone. The rest is on the list for the release's own try (INTEGRATION.md, TUN-11).

## The way to the release

All three systems stand before the first release, each with its tries on real computers and then its review. Sizes are lines of Go without tests, estimates but for macOS.

| # | Part | Where | Lines | Its review can start |
|---|---|---|---:|---|
| 1 | macOS: the helper and the wire | `cli/ur-tun-helper`, `tunhelper` | 1,367, built | now |
| 2 | macOS: the daemon's side, `ur tun helper`, the question, setup and doctor | `cli/tun_helper_darwin.go`, `cli/tun_own_address_darwin.go`, `cli/tun_helper_install_darwin.go`, `cli/cmd_tun_helper.go`, `cli/cmd_tun_helper_setup.go` | 1,170, built | the plist and root's steps go with 1 |
| 3 | Linux with systemd: the same program over netlink, two unit templates; `ur`'s side; connect's sockets bound to an interface | `cli/ur-tun-helper/*_linux.go`, `units`; `cli/tun_helper_linux.go`, `cli/tun_helper_install_linux.go`; connect's `egress_linux.go` | 1,201 and 636, built | now: it runs in guests with Ubuntu and Fedora |
| 4 | Windows: the service, the packets' pipe, installing itself | sidecar | 1,300 | once it runs on Windows 11 |
| 5 | uninstall.sh; the packages and signing | mmm, build | macOS built; 150 for the others | not under review: nothing of it runs as root by itself |

The order is Mac, Linux, Windows. Windows is the longest and sets the date.

## For the reviewer

The Mac's review can begin. Read `96227db5d` or a later commit of `feature/tun-helper`.

Two folders, 1,367 lines: `cli/ur-tun-helper` and `tunhelper`. `go list -deps` shows the standard library, `golang.org/x/net/route` and `golang.org/x/sys/unix`. No code of `ur`'s is in the program. Read `tunhelper.go` first (259 lines), then `main_darwin.go` (188), `caller` (106), `tunnel` (353), `left` (165) and `kernel` (296). The Linux and Windows helpers are other files. Of these they change `tunhelper.go` alone, by a few lines each.

You know the project, so some questions won't come up by themselves. Please read as if the caller were an enemy: assume that every message was written by a program that wants root, or wants the computer's traffic without the person's yes. Trust no comment, and nothing that `ur` is said to do.

### What to try to break

| Try | Where | How you would notice |
|---|---|---|
| A message, or an order of them, that puts on what the bounds refuse: a public route, a name outside ur.network, a /0 | `tunhelper.go` 165 to 222, `Check`; `tunnel_darwin.go`, `set` | `netstat -rn`, `scutil --dns`, `ls /etc/resolver` show it while the tunnel is up |
| A message that has it read or hold without end: a length and no body, 64 KiB of brackets, a number as long as the message | `tunhelper.go` `Read`; `main_darwin.go` `serve`, whose hello alone has a deadline | the process grows, or stays after its caller ended: `ps -axo pid,rss,etime,command` |
| Being heard without being `ur`: from another account, with a descriptor that `ur` was given or gave, by `exec`, by two programs on one connection | `caller_darwin.go`; `main_darwin.go` `read` | `Welcome` without `refused`. §17.11.1's table says which ways are known to work. Any other is a finding |
| Two connections at once, or one that dies in the middle of a `set`, so that one's things are taken off by the other, or stay | `left_darwin.go` `createLeft`, `rememberLeft`, `clearLeft`; `tunnel_darwin.go` `setRoutes` | after both ended, a route by the real interface to an address of `keep`, or a file in `/etc/resolver`, is left. Or the living one's is gone |
| A file, link or folder in `/etc/resolver` or `/var/run` that has it write, remove or read elsewhere. Both are root's; the group `daemon` may write to `/var/run` | `left_darwin.go` `clearLeft`, `nameOwner`, `setNames`, `writeNew` | a file changed outside the two folders, or a route gone that the helper didn't put on |
| Taking off, or covering, another program's route: another VPN's half, a carrier's range in 100.64.0.0/10, a LAN host's address | `tunnel_darwin.go` `takenByOther`, `waysRound`, `setDefault`, `setAddresses` | compare `netstat -rn` from before the tunnel, with it, and after |
| Memory that the kernel writes past, or a struct of a wrong size: this is the only `unsafe` | `kernel_darwin.go` `open`, `address`, `ioctl`; `caller_darwin.go` `askPeer`, `signatureOf` | compare each struct and number with the SDK's `net/if_utun.h`, `netinet6/in6_var.h`, `sys/un.h` and xnu's `bsd/sys/codesign.h`. No test can show a size that is wrong and happens to work |
| IPv6, or a program's traffic, that leaves beside the tunnel while the answer says `on`. Two ways are known: 0.0.0.0/8 and ::/10, where nobody is, and a program that binds itself to the interface | `tunnel_darwin.go` `parts4`, `parts6`, `setDefault`, `ownDefaults` | `route -n get -inet6 2001:db8::1` names another interface than the utun |
| `ur`'s own connections that fail while the answer says `on` | `tunnel_darwin.go` `parts4`, `parts6`: none may hold 0.0.0.0 or :: | `route -n get -ifscope en0 8.8.8.8` finds no route |
| An address that is gone and still serves: macOS goes on having programs use the one there was when a route went on | `tunnel_darwin.go` `setAddresses`, `waysRound`; `kernel_darwin.go` `leanMessage` | `route -n get` an address of the network and one of `keep`, and compare its `interface` with `ifconfig`: `nc -v` shows from where it calls |
| Many connections, to fill the process table or `/var/run` | the plist's `Instances`, 8, in `tun_helper_install_darwin.go`. Apple's `ssh.plist` has the key, launchd.plist(5) doesn't | more than 8 helpers in `ps` |
| Something in the log that names a network, an address or an interface | every `log.` in `main_darwin.go`, and each error that ends `run` | `/var/log/network.ur.tun-helper.<uid>.log` |
| Installing: a program of root's that isn't ours, or a unit that others can change | `tun_helper_install_darwin.go` `InstallSteps`, `rootsAlone` | the next section, step by step |

Two questions of ours:
- Should the helper leave root's rights that it doesn't need, by a sandbox profile? Apple calls `sandbox_init` deprecated, and we haven't tried one.
- `set` has no deadline, since a tunnel may be quiet for days. Is one needed for the rest of a message that has begun?

### What root does

**Once, when it's installed.** `ur tun helper install --dry-run` prints these, and no others run. From a build of one's own:

```text
sudo mkdir -p /Library/PrivilegedHelperTools
ur checks that only root can write to the folders of the program and the unit
sudo tee /Library/PrivilegedHelperTools/network.ur.tun-helper.new   (4640498 bytes from ur)
ur checks that root's copy is this ur's helper
sudo chmod 755 /Library/PrivilegedHelperTools/network.ur.tun-helper.new
sudo mv -f /Library/PrivilegedHelperTools/network.ur.tun-helper.new /Library/PrivilegedHelperTools/network.ur.tun-helper
sudo tee /Library/LaunchDaemons/network.ur.tun-helper.501.plist   (978 bytes from ur)
sudo launchctl bootstrap system /Library/LaunchDaemons/network.ur.tun-helper.501.plist
```

`ur` reads the program as the person and sends its bytes through the pipe, so root opens no file of the person's. The two checks are `ur`'s, without root: nobody else may be able to write to the folders, and root's copy has to be the same bytes, with our signature where `ur` has it. Between that check and `mv` only root can change the copy. The plist names the program, the person's number, their socket, and `own-build` where URnetwork didn't sign this `ur`.

**Each time a tunnel opens.** launchd starts the program for the connection, as root, with the connection as its input. In this order it:
1. asks the kernel whose account calls, and ends for any but the person's or root's
2. takes off what a run of the same person's that died left, by the files in `/var/run` that no living run holds locked
3. reads the hello, asks the kernel which program sent it, and tells one that isn't `ur` so, and ends
4. makes its own locked file in `/var/run`, opens a utun, sets its MTU and brings it up
5. hands the descriptor over and closes its own
6. for each `set`: reads the message, asks the kernel again who sent it, checks its bounds, reads the routing table, and changes addresses, routes and files of names. A new address goes on before an old one comes off, and the ways round go on before the default route's parts. What macOS refuses goes into the answer and the log, with the kernel's reason
7. when the connection ends, by whichever side, or launchd ends it: takes the default route's parts off, then the ways round, the other routes, the names and the addresses, removes its file, and ends

It never opens a file that the person can write, except to see whether one in `/etc/resolver` is its own.

### What the tests show, and what they don't

`go test ./ur-tun-helper` in `cli`, and `go test ./tunhelper`, take seconds and need no root.

- **Shown:** every bound, at its edge and past it; the order in which things go on and off; that only the difference is changed; what a crash leaves and the next run takes off; that links aren't followed; each part of the signature by itself; that the real kernel names the program that wrote last; the imports; the log. `FuzzRead` ran 20 seconds with no crash.
- **Shown on a real Mac, by the owner, with the helper as it is:** default traffic, IPv4 and IPv6, with the ways round; `ur`'s own bound sockets round the tunnel; asked for twice, given back, and nothing left.
- **Shown there with the default route in halves, before `189a17554`:** a tunnel as root, its packets in the person's process, an address, a route and a name; a program that isn't `ur` not heard; `ur tun helper install` and `remove` for real; a second account; either side killed; the network's return; sleep. What takes the routes off is the same code, for 18 routes now where there were 4.
- **Not shown by anything yet:** an `ur` with our signature being heard, since no Mac of ours has one; Intel; the macOS before this one; what System Settings calls the helper; a program signed with somebody's own certificate that names our team.
- **Never shown by these tests:** that the kernel's answers are right, or that the numbers copied from Apple's headers are. They run on a kernel that writes down what it is asked and refuses what we know xnu to refuse. The second and the third run are what that costs: the test's kernel took a route that macOS doesn't, and never asked where a bound socket goes, so every test passed and the Mac didn't. It now does both as xnu does. For the second, xnu's own `rt_lookup_common` and `radix.c`, compiled as a program, gave the same answers as the test's kernel for every address in `TestBoundSocketsGoRoundTheTunnel`, with the halves and with our parts. `TestRealKernelTakesWhatTheTunnelNeeds` asks macOS itself, by the helper's own calls, when root runs it: it is the script's first part.

## For whoever builds the rest

**How the macOS part is made,** and why it differs from the first draft: the helper has its own kernel calls, about 200 lines that `cli/tun_darwin.go` has too. A shared package would put `ur`'s code, and its settings and logger, under review. `launchd` starts one run for each connection, so the program has no listening, no idle timer and nothing shared between tunnels. The daemon chooses in `urTunHelperSystem.Open`: root opens its own tunnel, as before.

**Linux.** Its files stand beside the Mac's in `cli/ur-tun-helper`, with `_linux` in their names, and can be read without them. Read `main`, `tunnel`, `left`, `kernel` and `resolved`, then the two units. `go list -deps` shows the standard library and `golang.org/x/sys/unix`, and there is no `unsafe`. What differs from the Mac, and why:

- *Whose socket was called* it reads from the socket's own name. With `Accept=yes` systemd names each run itself and passes no instance. `SO_PEERCRED` is asked as well.
- *No check of a signature,* since a program of the same account can put its code into `ur`'s process.
- *Default traffic* is a table with two rules for each family, not parts of a default route, so a bound socket needs nothing special. One tunnel of all has it at a time, by a lock beside the sockets.
- *Names* go to systemd-resolved over D-Bus, by about 230 lines of its own, held in a test against the library that `ur` uses. That library would be the largest thing in the program.
- *The tun belongs to root* (`TUNSETOWNER`), and is deleted at the end: a holder of the descriptor can make it stay, and one with no owner is anybody's to take over.

Try to break, beside the table above: the rules that stay while the answer says `on` was taken back; another program's rule or route with our priority, table or protocol; `resolved_linux.go` reading an answer that lies about its lengths; a message to the kernel that says something else than its Go struct.

**Windows.** `wintun.dll` loads in the helper alone, from the helper's own folder, against the pins in `cli/tun_wintun.go`. The pipe is made with `FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS`, and `ur` opens it with `SECURITY_IDENTIFICATION`. Packets go in batches of up to 64, each with a 2-byte length before it. If TUN-13 measures too little, a shared ring of our own replaces the pipe, never Wintun's own rings, whose license allows its API alone. With Administrator protection the elevated program is another account, so the SID is an argument.

**Merging.** `feature/ur-help` goes in first. This branch then brings the help of `ur tun helper`, `install` and `remove` as files in `urhelp/texts`, and one sentence of `urhelp/texts/tun.txt` has to change there, since a Mac's `ur` no longer has to run as root. After "Only root may make an" it goes on:

```text
interface: ur asks once to install a small helper that does it, and
sudo asks for your password. So it does on a Linux that systemd runs. On other
Linuxes ur has to run as root; it says so where it may not.
```

**`ur update`** doesn't bring an installed helper along yet (DESIGN-COMPUTE.md §45.8). Until it does, an older one goes on working, and `ur tun helper` and `ur doctor` say that this `ur` has a newer.

## For whoever tests

- INTEGRATION.md, TUN-1 to TUN-13, all of which gate the release. Each names its functions.
- The daemon's side and setup are in package `cli`: `-run 'TunHelper|LostTun|TunOffers'`. Its tests have no helper unless they make one, so that no checklist's Enter starts `sudo` on the computer that runs them.
- `sh cli/ur-tun-helper/try-on-a-mac.sh` needs a Mac and a password, once. It asks first which parts to leave out, then asks macOS for each address and route by itself, and goes on to the internet traffic only where macOS takes them. Its last lines say what passed, what didn't and what was left out. It undoes itself, also after Ctrl-C, and `try-on-a-mac.sh undo` does that alone. `try-on-a-mac.sh internet` asks nothing but the password, and tries only where bound sockets go and the internet traffic, in less than a minute.
- `sh cli/ur-tun-helper/try-on-linux.sh` is the same for a Linux with systemd. `all` behind it asks nothing, for a guest: the network goes and comes back by the command in `TRY_NETWORK`. The programs may lie beside it, for a computer with no Go.
- A daemon that runs as root itself (`sudo ur tun`) has its own copy of these calls. `testdata/tun_darwin_messages.txt` holds both to the same bytes, so what the script shows of one holds for the other's routes.
- The first release that is signed: `ur tun` is heard, on both kinds of Mac.

## For whoever packages

- build, `all/ur`: `make tun-helper` in `sidecar/cli` builds it for both Macs. `bundle.zsh` signs it as `network.ur.tun-helper`, with the hardened runtime and no entitlement, before the bundle around it, and it lies beside `ur` in `Contents/MacOS`. A release without it stops. Homebrew's cask removes an installed one with `--zap` alone, since a cask's uninstall runs before each upgrade too. The cask still says macOS 12, and Go 1.27 needs 13, as the helper's check does.
- Linux: `make tun-helper` builds it for both kinds of processor. The tar has it beside `ur`. The deb, rpm and Arch packages have to put it at `/usr/libexec/urnetwork/ur-tun-helper`, mode 755, and `cli/ur-tun-helper/units/*` into `/usr/lib/systemd/system`, switched off, and still need no maintainer script. That isn't done yet.
- mmm: uninstall.sh removes it for every account on a Mac. For Linux it has to do what `ur tun helper remove --dry-run` prints, for every `ur-tun-helper@*.socket` in `/etc/systemd/system/sockets.target.wants`. That isn't done yet.

## Not known yet

| What | Where it shows |
|---|---|
| What macOS calls the background item, and what `ur` sees once it's switched off | TUN-11 |
| Whether launchd holds a helper back that is started again within 10 seconds, as it does other programs | `try-on-a-mac.sh`, which starts several in a row |
| Whether firewalld's IPv6 path filter on Fedora Workstation drops the answers to `ur`'s bound IPv6 sockets while the tunnel has the default traffic. IPv4 has no such rule there | TUN-12, on a real Fedora |
| Whether systemd-resolved still takes names from a daemon that has CAP_NET_ADMIN by file capability, as `cli/bridge_dns_linux.go` says. Its current source names root and its own account alone | a try of its own; it concerns today's way alone |
| What Windows' window calls the program, whether an administrator's ssh session needs none, and how fast packets go through the pipe | TUN-13 |
