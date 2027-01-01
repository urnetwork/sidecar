# Linux mDNS packet test

The test covers Linux packet isolation from [INTEGRATION.md §6.4](../../INTEGRATION.md#64-service-discovery-across-hosts) and [DESIGN.md §17.7.1](../../DESIGN.md#1771-service-discovery-across-hosts-dns-sd), owner decision 778. It enrolls a device in the in-process signed test network. The normal Unix daemon commands bring up a native Linux TUN. A synthetic peer view arrives at the production discovery callback and the native Linux proxy generates the packets.

The fixture's own systemd-resolved must report mDNS enabled on the TUN. An independent DNS decoder checks unsolicited IPv4 PTR, SRV, TXT and A records and their TTL-zero withdrawals there. Loopback and both ends of a private veth pair must see control questions. Both veth ends also receive a legacy-form question for the registered service while the proxy is active. The captures forbid the service's instance, host and TXT markers on every other fixture interface in either IP family. Every capture must report zero kernel drops.

The fixture supplies its config generation key to the daemon's real follower so it can open and compile the signed IPv4 assignment. The device's assigned IPv4 address and its IPv6 link-local address each send a valid PTR browse to their link's mDNS multicast group. Each query uses its own DNS ID and a device-bound UDP socket on an ephemeral port. The TUN capture must show the outgoing question and the incoming unicast reply with the same ID and question, the resolver's source, and the exact PTR, SRV, TXT, A and translated AAAA records. The socket must receive those captured reply bytes. Both browse questions must stay on the TUN. This covers legacy-form browse responses on IPv4 and IPv6.

Ordinary mDNS coverage sends DNS ID-zero PTR and SRV questions from a fixture socket on port 5353 in each family. The TUN must capture the local question before the multicast response. A PTR answer carries SRV, TXT, A and translated AAAA additionals. An SRV answer carries A and translated AAAA additionals. The proxy's unsolicited announcements put their records only in the Answer section, which keeps them distinct from either response. The socket must receive the captured response bytes on the TUN's interface and group. This exercises the Linux packet requirements of §17.7.1 that support the discovery use case in [S8](../../DESIGN.md#227-scenarios-privacy-revocation). The full S8 exercise still needs Darwin LocalOnly and the real device workflow.

The native proxy reads a synthetic `/etc/avahi/avahi-daemon.conf` from the fixture's read-only private mount. It starts with `enable-reflector=no`, then restarts on the same open TUN with the setting enabled. The usual `ur bridge devices --json` command must give the Avahi reason while the proxy still has the fixture service as input. The capture must see both IPv4 and IPv6 PTR questions on the TUN and fresh controls on loopback and both veth ends. It must see no proxy records or replies through the announcement window and proxy stop. A final restart with the setting disabled must restore announcements, socket replies in both families and withdrawals. This fixture uses a synthetic config file and private systemd-resolved. A running Avahi reflector remains a separate test.

## Run

From the Sidecar repository root, run as an ordinary account on Linux.

```sh
./sidecartest/mdns/run.sh
```

To also check config rereads on the same running proxy, use the bounded two-minute profile.

```sh
./sidecartest/mdns/run.sh --reflector-poll
```

This profile keeps the daemon, proxy, TUN and service input in place across two native one-minute polls. Writing `enable-reflector=yes` must produce the daemon reason, disable the TUN's mDNS setting in private systemd-resolved and suppress replies to captured IPv4 and IPv6 questions. Writing `enable-reflector=no` must restore that link setting, fresh announcements and both families' legacy and ordinary multicast socket replies.

Use the optional workspace argument to find the six sibling Git checkouts listed in [source-pins.txt](source-pins.txt). It defaults to the parent of this checkout. Packet and watch profiles use the same candidate. The launcher archives each commit into scratch and builds the CLI with its own test sources, Go 1.27.5, and a populated offline module cache. The packet test uses the kernel's IPv4 and IPv6 TUN support.

On Linux, `make check` runs `make check-mdns` to compare the source lists, checksums and package names in this checkout. To verify the pinned sources, compile the tests, check the selectors and run just the decoder without creating a network namespace, run both commands below.

```sh
./sidecartest/mdns/run.sh --build-only
./sidecartest/mdns/run.sh --build-only --watch-lifecycle
```

When the candidate changes, update the source list and compile its CLI tests with CGO disabled before refreshing the two manifests. Recheck both lists against the archived candidate. Collect fresh receipts from all five native profiles before recording qualification.

To reproduce the earlier qualification, export the whole Sidecar tree at `e05822d1c0122374732f11d122f68fd0a5836187` to a separate directory. Use its launcher, its manifests, the original Go 1.27.4 toolchain and an explicit workspace containing its pinned revisions. Keep those receipts separate.

Use an executable scratch filesystem outside `/run`, selected by `TMPDIR` if needed. The private namespace replaces `/run` with its own filesystem. The namespace phase requires the Linux TUN clone device, noninteractive sudo, util-linux mount and namespace tools, iproute2, D-Bus and systemd-resolved with `resolvectl`. The launcher runs the decoder check before starting the bounded private network, mount, PID and UTS namespaces. The namespace has its own resolver files and bus and creates only the loopback and veth fixtures before Sidecar opens the TUN.

The launcher prints the fresh receipt directory. It holds the compiled test's logs, source pins, namespace identities and raw IP pcaps. A successful run also writes `packet-evidence.sha256`. The packet test skips in an ordinary CLI test run. Its unprivileged companion `TestLinuxMdnsCaptureUsesUdpLength` runs normally and covers complete, truncated and inconsistent-length packets.

## Peer watch and OS resolver

```sh
./sidecartest/mdns/run.sh --watch-lifecycle
```

The watch profile enrolls two devices in the signed fixture network. A fixture gatherer supplies the host's synthetic LAN service and the normal CLI confirms its share. A separate approved subnet already occupies part of the network's exposed address pool. The viewer receives the share through its peer watch and asks private systemd-resolved for PTR, SRV, TXT, A and AAAA records on the receiving TUN. The test queries the IPv4 and IPv6 service endpoints separately.

Each resolved address carries application traffic to a TCP port and a QUIC port chosen by the fixture service. The daemon mints child clients and signs window delegations. The private fixture supplies the contract issuer and verifies an issued delegated data contract. QUIC verifies the fixture's TLS certificate and uses a 1200-byte Initial payload on the 1280-byte TUN. Separate UDP exchanges check both addresses with 16-byte and 1200-byte payloads.

The same OS browse verifies withdrawal after unshare and after a signed policy change. An independent service stays visible through both. The watch profile writes `watch-evidence.sha256` after a pass.

```sh
./sidecartest/mdns/run.sh --watch-peer-loss
```

The peer-loss profile stops the advertiser after the viewer resolves its service over the peer watch. A third enrolled device supplies the control service, which stays visible on the same resolver and TUN after the target withdraws. The profile waits for the production watcher and can take about two minutes after compilation.

```sh
./sidecartest/mdns/run.sh --watch-partition
```

This profile drops traffic between the viewer and advertiser in the in-process exchange, including the viewer's authenticated bridge windows. It verifies a routed TCP exchange before the cut and a read timeout at the advertiser during the cut. The advertiser keeps its signed share and stays online as the native OS browse withdraws the target and still lists a third peer's control service. Healing restores both resolved addresses and the authorized TCP exchange. A full run can take about three minutes after compilation because the production watcher can hold its first request after healing.
