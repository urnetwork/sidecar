# Handoff: `ur tun`'s root helper

2026-12-29. The design is [DESIGN.md §17.11.1](DESIGN.md#17111-the-tunnel-helper), with `ur setup`'s part in DESIGN-COMPUTE.md §38.7 to §38.16. The owner decided for the helper (1700, CO-258), that one yes covers all it can do (1701), and that the whole first release of `ur` waits for its outside review (1702). It isn't replaced without a password (1703), and brings `wintun.dll` once counsel has read its license (1704).

**Built:** the macOS helper, the daemon's side, `ur tun helper` and the one question, on `feature/tun-helper`. Its tests need no root and pass. Nobody has run it as root yet: `sh cli/ur-tun-helper/try-on-a-mac.sh` is the first thing to do, on any Mac.

## The way to the release

All three systems stand before the first release, each with its tries on real computers and its review. Sizes are lines of Go without tests, estimates but for the first.

| # | Part | Where | Lines | Its review can start |
|---|---|---|---:|---|
| 1 | macOS: the helper, the wire, private addresses and default traffic | `cli/ur-tun-helper`, `tunhelper` | 1,090, built | once `try-on-a-mac.sh` passes |
| 2 | macOS: the daemon's side, `ur tun helper`, the question | `cli/tun_helper_darwin.go`, `cli/tun_helper_install_darwin.go`, `cli/cmd_tun_helper.go` | 945, built | the plist and root's steps go to the reviewer with 1 |
| 3 | Linux with systemd: the same program over netlink, two unit templates; connect's sockets bound to an interface | sidecar, connect | 700 | once it runs on Ubuntu and Fedora |
| 4 | Windows: the service, the packets' pipe, installing itself | sidecar | 1,300 | once it runs on Windows 11 |
| 5 | The row in `ur install`, `ur doctor`, `ur uninstall`; uninstall.sh and install.sh | sidecar, mmm | 500 | not under review: nothing of it is root's |
| 6 | The packages and signing | build | 100 | the packaged program is what TUN-11 to TUN-13 try |

- **The order:** 1 and 2 to review now, while 3 is built; then 4, the longest, which sets the date; 5 and 6 beside them. 3 needs nothing of 4.
- **The reviewer** should be found now. They read each system's part when it's ready, not all three at the end.
- **For less in the way,** the owner could let the release wait for macOS alone, where a person has no other way, since Linux has `setcap` and Windows an elevated daemon. They haven't been asked that.

## What the reviewer gets

- `cli/ur-tun-helper` and `tunhelper`, their tests, and `go list -deps`: the standard library, `golang.org/x/net/route`, `golang.org/x/sys/unix`. No code of `ur`'s is in the program.
- The plist, and `ur tun helper install --dry-run`'s output, which is what root runs.
- DESIGN.md §17.11.1, above all its bounds and its worst case, and this list of what to try to break:
  - a message, or an order of messages, that puts on what the bounds refuse, or stops the program without taking its things off
  - a file or link in `/etc/resolver` or `/var/run` that has it write, remove or read elsewhere. Both folders are root's, and the group `daemon` may write to `/var/run`. It follows no link in either
  - many connections at once. launchd starts 8 at most by `Instances`, a key that Apple's `ssh.plist` has and launchd.plist(5) doesn't
  - another account's process that is heard, by a race or a passed descriptor
  - routes or names left behind, or another program's taken off
- Two questions of ours:
  - Is the check of our signature on macOS worth its code (17.11.1's "Our `ur`")? Since one yes covers all, any program of the person's can take the computer's traffic through the helper. With the check it could still start the real `ur`, on a network of its own.
  - Should the helper leave root's rights that it doesn't need, by a sandbox profile? Apple calls `sandbox_init` deprecated, and we haven't tried one.

## For whoever builds the rest

**How the macOS part is made,** and why it differs from the first draft: the helper has its own kernel calls, about 200 lines that `cli/tun_darwin.go` has too. A shared package would put `ur`'s code, and its settings and logger, under review. `launchd` starts one run for each connection, so the program has no listening, no idle timer and nothing shared between tunnels. The daemon chooses in `urTunHelperSystem.Open`: root opens its own tunnel, as before.

**Linux.**

```text
wire        add mdns to Set (17.7.1's MulticastDNS for the link), in the first release that has a Linux helper
units       ur-tun-helper@.socket: ListenStream=/run/ur-tun-helper/%i.sock, SocketUser=%i, SocketMode=0600,
            DirectoryMode=0755, Accept=yes. Find out how the service's instance then learns the person's number:
            with Accept=yes systemd names each instance itself. Else the program takes it from SO_PEERCRED and
            checks that a unit for it is enabled
limits      17.11.1's, with RuntimeDirectory=ur-tun-helper and RuntimeDirectoryPreserve=yes for the left files
device      TUNSETIFF with ur%d, TUNSETOWNER the person; tun.CreateUnmonitoredTUNFromFD in the daemon, which sets
            no MTU; at the end delete the device where TUNSETPERSIST, which takes no right, made it stay
connect     egress_linux.go: SO_BINDTODEVICE by the interface indexes, beside the mark. Its comment that the
            binding needs CAP_NET_RAW holds only before Linux 5.7 or for a socket already bound
```

**Windows.** `wintun.dll` loads in the helper alone, from the helper's own folder, against the pins in `cli/tun_wintun.go`. The pipe is made with `FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS`, and `ur` opens it with `SECURITY_IDENTIFICATION`. Packets go in batches of up to 64, each with a 2-byte length before it. If TUN-13 measures too little, a shared ring of our own replaces the pipe, never Wintun's own rings, whose license allows its API alone. With Administrator protection the elevated program is another account, so the SID is an argument.

**`ur setup`'s row** goes through `urTunHelperPlatform` and `runUrTunHelperSteps`, without their question: the checklist's one approval is the yes, so the words about all internet traffic stand in its preview (DESIGN-COMPUTE.md §38.8).

**Merging:** `feature/ur-help` gives every command its help and lists those without. `ur tun helper` is new to it.

## For whoever tests

- INTEGRATION.md, TUN-1 to TUN-13, all of which gate the release. Each names its functions where they're written.
- `go test ./tunhelper`, and in `cli` `go test ./ur-tun-helper`, take seconds. The daemon's side is in package `cli`: `-run 'TunHelper|LostTun|TunOffers'`.
- `cli/ur-tun-helper/try-on-a-mac.sh` needs a Mac and a password. It undoes itself, also after Ctrl-C, and `try-on-a-mac.sh undo` does that alone.

## For whoever packages

- build, `all/ur`: the helper is built with `CGO_ENABLED=0` and signed as `network.ur.tun-helper`, with the hardened runtime and no entitlement, before `ur`'s bundle, as `ur-engine` is. It goes beside `ur` in `ur.app`'s `Contents/MacOS`. The deb, rpm and Arch packages gain one program and two unit templates, switched off, and still no maintainer script.
- The `.pkg`'s postinstall and install.sh replace an installed helper from the release, and install none.

## Not known yet

| What | Where it shows |
|---|---|
| A utun opened as root reads and writes in a person's process. xnu's source has a check only where it is opened | `try-on-a-mac.sh` |
| What macOS calls the background item, and what `ur` sees once it's switched off | TUN-11 |
| That launchd gives the log to `StandardErrorPath` and not to the connection. The program works either way | `try-on-a-mac.sh`, which prints the log |
| `SocketUser=%i` with a number, and SELinux on a passed tun descriptor | part 3 |
| Whether systemd-resolved still takes names from a daemon that has CAP_NET_ADMIN by file capability, as `cli/bridge_dns_linux.go` says. Its current source names root and its own account alone | part 3; it concerns today's way too |
| What Windows' window calls the program, whether an administrator's ssh session needs none, and how fast packets go through the pipe | TUN-13 |
