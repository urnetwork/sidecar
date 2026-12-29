# Handoff: `ur tun`'s root helper

2026-12-29. The design is [DESIGN.md §17.11.1](DESIGN.md#17111-the-tunnel-helper), with `ur setup`'s part in DESIGN-COMPUTE.md §38.7 to §38.16 (owner decision 1700, CO-258). Nothing is built. Four questions are the owner's (Q-BRIDGE-12 to Q-BRIDGE-15), and the design is written to the recommended answer to each, which holds until the owner says otherwise (owner decision 1380).

## For whoever builds it

Each part lands by itself. Sizes are estimates of new Go lines without tests, which take about as many again.

| # | Part | Where | About | Done when |
|---|---|---|---:|---|
| 1 | macOS, the network's own addresses: the split, the wire, the helper, `ur tun helper`, the question in `ur tun` | sidecar | 1,300, and 1,300 moved | on a Mac, a first `ur tun` asks once and the second doesn't; TUN-1 to TUN-3, TUN-5 to TUN-8, TUN-10 |
| 2 | macOS, default traffic with its own yes, and the signature check | sidecar | 350 | TUN-4, the macOS half of TUN-3 |
| 3 | The row in `ur install`, `ur doctor`, `ur uninstall`; uninstall.sh and install.sh; the `.pkg` | sidecar, mmm, build | 500 | TUN-9, then TUN-11 by hand |
| 4 | Linux with systemd, and sockets bound to an interface | sidecar, connect, build | 500 | TUN-12 |
| 5 | Windows: the service, the packets' pipe, installing itself | sidecar, build | 1,300 | TUN-13 |
| 6 | The outside review, for each system before it ships | `cli/ur-tun-helper` and what it imports | | Q-BRIDGE-15 |

**The split.** Today the platform's half of the tunnel is in `cli/tun_<system>.go` and `cli/bridge_dns_<system>.go`, behind `urTunSystem` and `urTunInterface` (`cli/tun_device.go`).

- `cli/tundevice/` takes what needs the right: opening the device, addresses, routes, names, default routes, the carve's host routes. A daemon with its own right calls it as it is, so nothing that works now changes.
- `cli/tunhelper/` has the wire, the bounds and the daemon's end: one more `urTunSystem`, whose `Open` answers a device made from the descriptor and whose setters send `set`.
- `cli/ur-tun-helper/` is the program, beside `cli/ur-unlock`.
- Reading stays in the daemon and needs no right: `RoutedElsewhere`, `LocalAddresses`, `WatchLocal`. So does binding connect's sockets, which now sits inside `SetExits`. It moves out: bind, then ask for default traffic; default traffic off, then let go. The helper must not import connect.
- The daemon chooses in `tunUpWithLock`: its own right, then the helper, then `errUrTunPrivilege`, on which `ur tun` asks, installs and sends `tun.up` again. A connection that ends closes the tunnel, and `owedTun` brings it back.
- `urTunDarwinPrivilegeText` and `urTunWindowsPrivilegeText` change to name `ur tun helper install`. Linux' text keeps `setcap` and gains it.

**macOS.**

```text
plist       Label network.ur.tun-helper.501; ProgramArguments: the program, --uid, 501; Sockets, Listener:
            SockPathName, SockPathOwner 501, SockPathMode 384, which is 0600 since a plist has no octal;
            KeepAlive, Crashed true; RunAtLoad true; StandardErrorPath;
            AssociatedBundleIdentifiers network.ur.cli
crash       launchd counts a signal as a crash, and a Go panic exits with 2: debug.SetTraceback("crash")
idle        launchd starts a job once in 10 s at most, and never ends one: the helper leaves after 30 s
socket      launch_activate_socket through purego, as cli/unit_darwin.go has it for the gateway
device      tun.CreateTUNFromFile(file, 0) in the daemon: with an MTU it would set one, which takes root
routes      a routing socket has its right from when it was made (xnu's rtsock.c): never pass one out
copy        codesign --verify --strict -R '=anchor apple generic and identifier "network.ur.tun-helper" and
            certificate leaf[subject.OU] = "6BGU69Q742"' on root's copy
bundle      no entitlement: ur's own need the bundle's profile, and a program copied out of it with them is
            killed at its start
```

**Linux.** `urTunLinuxCreate` stays with the opener. The daemon takes the descriptor by `tun.CreateUnmonitoredTUNFromFD`, which sets no MTU. The opener sets `TUNSETOWNER` to the person and, as a tunnel ends, deletes the device where it outlived the descriptor (`TUNSETPERSIST` takes no right).

```text
ur-tun-helper@.socket    ListenStream=/run/ur-tun-helper/%i.sock, SocketUser=%i, SocketMode=0600,
                         DirectoryMode=0755, WantedBy=sockets.target
ur-tun-helper@.service   ExecStart=<program> --uid %i, Restart=on-failure, Wants= and After=modprobe@tun.service,
                         RuntimeDirectory=ur-tun-helper, RuntimeDirectoryPreserve=yes, and 17.11.1's limits
connect                  egress_linux.go: SO_BINDTODEVICE by the interface indexes, beside the mark. Its comment that
                         the binding needs CAP_NET_RAW holds only before Linux 5.7 or for a socket already bound
```

**Windows.** `cli/tun_windows.go` loads `wintun.dll` in the helper alone, from the helper's own folder, against the same pins. Installing copies it there after the check. The pipe is made with `FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS`, and `ur` opens it with `SECURITY_IDENTIFICATION`. Packets go in batches of up to 64, each with a 2-byte length before it. If TUN-13 measures too little, a shared ring of our own replaces the pipe, never Wintun's own rings, whose license allows its API alone. With Administrator protection the elevated program is another account, so the SID is an argument.

**Root's steps** are a list in code, which `--dry-run` prints and the installation runs, so they can't differ. Each is `sudo` with one plain system command, and the plist, unit and grant go in by `tee` from its input.

## For whoever tests

- INTEGRATION.md, TUN-1 to TUN-13. The first ten are Go tests: the recorders in `cli/tun_darwin_test.go`, `cli/tun_linux_test.go` and `cli/tun_windows_test.go` already stand in for each kernel. TUN-3, TUN-5 and TUN-8 also run as root in a container.
- TUN-11, TUN-12 and TUN-13 are lists for a person at real computers. Write down what the system shows, since these words aren't known yet.

## For whoever packages

- build, `all/ur`: the helper is built and signed before `ur`'s bundle, as `ur-engine` is. The deb, rpm and Arch packages gain one program and two unit templates, switched off, and still no maintainer script.
- The `.pkg`'s postinstall and install.sh replace an installed helper from the release, and install none.
- install.sh and uninstall.sh are in mmm.

## Not known yet

| What | Where it shows |
|---|---|
| A utun descriptor passed to a person's process reads and writes. xnu's source has a check only where it is opened | part 1's first hour |
| What macOS calls the background item, and what `ur` sees once it's switched off | TUN-11 |
| Whether `SecCodeCheckValidity` takes `LOCAL_PEERTOKEN`'s token as Apple's engineer says it does, and how narrow the race is | part 2 |
| `SocketUser=%i` with a number, and SELinux on a passed tun descriptor | part 4 |
| Whether systemd-resolved still takes names from a daemon that has CAP_NET_ADMIN by file capability, as `cli/bridge_dns_linux.go` says. Its current source names root and its own account alone | part 4; it concerns today's way too |
| What Windows' window calls the program, and whether an administrator's ssh session needs none | TUN-13 |
| How fast packets go through the pipe | TUN-13 |
