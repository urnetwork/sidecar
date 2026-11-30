//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

const (
	linuxMdnsTun         = "ur-mdns"
	linuxMdnsLan         = "mdns-lan"
	linuxMdnsPeer        = "mdns-peer"
	linuxMdnsBus         = "unix:path=/run/dbus/system_bus_socket"
	linuxMdnsGuard       = "/run/ur-mdns-packet/guard"
	linuxMdnsInstance    = "Ur-Tun-Only-Printer"
	linuxMdnsHost        = "ur-tun-only-peer"
	linuxMdnsTarget      = "ur-tun-only-target"
	linuxMdnsTxt         = "fixture=ur-tun-only"
	linuxMdnsService     = "_ipp._tcp"
	linuxMdnsServiceName = linuxMdnsService + ".local."
	linuxMdnsCatalogName = "_services._dns-sd._udp.local."
	linuxMdnsBefore      = 0x5151
	linuxMdnsChallenge   = 0x5152
	linuxMdnsAfter       = 0x5153
	linuxMdnsReflector   = 0x515a
	linuxMdnsPollControl = 0x515b
	linuxMdnsPort        = 5353
)

var (
	linuxMdnsGroup     = netip.MustParseAddr("224.0.0.251")
	linuxMdnsAddress   = netip.MustParseAddr("100.80.1.33")
	linuxMdnsResolver  = netip.MustParseAddr("100.80.0.53")
	linuxMdnsLanSource = netip.MustParseAddr("192.0.2.1")
	linuxMdnsLoopback  = netip.MustParseAddr("127.0.0.1")
)

// The private Linux launcher runs this test in a new network, mount and PID namespace with its own resolved.
func TestLinuxDiscoveryProxyPacketsStayOnPrivateTun(t *testing.T) {
	if os.Getenv("UR_MDNS_PACKET_TEST") != "1" {
		t.Skip("requires the private Linux mDNS packet fixture")
	}
	requireLinuxMdnsPacketScope(t)
	expectLinuxMdnsReflectorFile(t, "no")
	links := linuxMdnsLinks(t, "lo", linuxMdnsLan, linuxMdnsPeer)

	nativeGkm := urDaemonGkmClient
	t.Cleanup(func() { urDaemonGkmClient = nativeGkm })
	world := newTestUrFollowWorld(t, 1)
	configKey := useLinuxMdnsBrowseConfigKey(t, world)
	settings := testUrTunSettings()
	log := newUrStderrLogger(os.Stderr)
	world.bridges = newUrBridgeDaemon(world.ctx, &urBridgeDaemonArgs{
		Instance: "mdns",
		System:   newUrTunLinuxSystem(settings, log),
		Settings: settings,
		Build: newUrBridgeBuild(&urBridgeBuildArgs{
			StateDirectory: t.TempDir(),
			Settings:       sidecar.DefaultSidecarSettings(),
			Log:            log,
		}),
	})
	t.Cleanup(world.bridges.close)
	network := world.networks[0]
	running := world.host(network, nil)
	world.saveBlock(network, 80)
	world.standing(running, network)
	assignLinuxMdnsBrowserAddress(t, world, running, configKey)
	daemon := world.daemon(running)
	for _, method := range urBridgeDiscoveryMethods(&urDaemonNetwork{bridges: world.bridges}) {
		if err := daemon.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	selector := "--network=" + network.NetworkId().String()
	status := func() *sidecar.DaemonBridgeDevicesReply {
		stdout.Reset()
		stderr.Reset()
		ctx, cancel := context.WithTimeout(world.ctx, 2*time.Second)
		defer cancel()
		if code := cli.main(ctx, []string{"ur", "bridge", "devices", "--json", selector}); code != urExitOk {
			t.Fatalf("ur bridge devices exited %d: %s", code, stderr.String())
		}
		var reply sidecar.DaemonBridgeDevicesReply
		if err := json.Unmarshal(stdout.Bytes(), &reply); err != nil {
			t.Fatalf("decoding ur bridge devices: %v", err)
		}
		return &reply
	}
	if code := cli.main(world.ctx, []string{"ur", "tun", "ip", selector}); code != urExitOk {
		t.Fatalf("ur tun ip exited %d: %s", code, stderr.String())
	}
	built := world.heldBridges()[network.NetworkId()]
	if built == nil || built.discovery == nil {
		t.Fatal("the daemon did not build its discovery bridge")
	}
	world.awaitEnforcing(built)
	if code := cli.main(world.ctx, []string{"ur", "tun", selector}); code != urExitOk {
		t.Fatalf("ur tun exited %d: %s", code, stderr.String())
	}
	if status := world.bridges.tunStatus(); status == nil || status.Device != linuxMdnsTun ||
		status.NetworkId != network.NetworkId() || status.Block != "100.80.0.0/16" ||
		!slices.Contains(status.Addresses, linuxMdnsBrowserIpv4.String()) {
		t.Fatalf("the carried bridge: %+v", status)
	}
	allLinks := linuxMdnsLinks(t, "lo", linuxMdnsLan, linuxMdnsPeer, linuxMdnsTun)
	tun := allLinks[linuxMdnsTun]
	if tun.Flags&net.FlagPointToPoint == 0 {
		t.Fatalf("%s is not a point-to-point TUN: %s", tun.Name, tun.Flags)
	}
	waitLinuxMdnsResolver(t, world.ctx, tun, "yes")
	t.Logf("private systemd-resolved reports mDNS enabled on %s", tun.Name)

	captures := []*linuxMdnsCapture{}
	for _, name := range []string{"lo", linuxMdnsLan, linuxMdnsPeer} {
		if links[name].Index != allLinks[name].Index {
			t.Fatalf("private link %s changed identity", name)
		}
		captures = append(captures, newLinuxMdnsCapture(t, links[name]))
	}
	tunCapture := newLinuxMdnsCapture(t, tun)
	allCaptures := append(slices.Clone(captures), tunCapture)
	for _, capture := range captures {
		destination := linuxMdnsGroup
		if capture.name == "lo" {
			destination = linuxMdnsLoopback
		}
		capture.controlDestination = destination
	}

	sendLinuxMdnsControl(t, linuxMdnsLan, linuxMdnsLanSource, linuxMdnsGroup, linuxMdnsBefore, linuxMdnsCatalogName)
	sendLinuxMdnsControl(t, "lo", linuxMdnsLoopback, linuxMdnsLoopback, linuxMdnsBefore, linuxMdnsCatalogName)
	awaitLinuxMdnsPackets(t, world.ctx, allCaptures, "pre-registration controls", func() bool {
		return captures[0].queries[linuxMdnsBefore] && captures[1].queries[linuxMdnsBefore] && captures[2].queries[linuxMdnsBefore]
	})

	// The signed test network, follower, daemon, platform proxy and TUN are real. Only the data arriving from a
	// watched peer is supplied here, at the same callback used by the production discovery component.
	view := []*sidecar.BridgeDiscoveryViewInstance{{
		HostSidecarId: sidecar.NewId(),
		HostName:      linuxMdnsHost,
		Name:          linuxMdnsInstance,
		Service:       linuxMdnsService,
		Port:          8631,
		Txt:           append([]byte{byte(len(linuxMdnsTxt))}, linuxMdnsTxt...),
		HostLabel:     linuxMdnsTarget,
		Address:       linuxMdnsAddress,
		Expires:       world.net.Clock().Now().Add(time.Minute),
	}}
	built.discovery.onView(view)
	awaitLinuxMdnsPackets(t, world.ctx, allCaptures, "native IPv4 PTR/SRV/TXT/A announcement", func() bool {
		return tunCapture.announcements == linuxMdnsAllRecords && built.discovery.proxyStatus().RegisteredCount == 1
	})
	sendLinuxMdnsControl(t, linuxMdnsLan, linuxMdnsLanSource, linuxMdnsGroup, linuxMdnsChallenge, linuxMdnsServiceName)
	awaitLinuxMdnsPackets(t, world.ctx, allCaptures, "same-service question on both veth endpoints", func() bool {
		return captures[1].queries[linuxMdnsChallenge] && captures[2].queries[linuxMdnsChallenge]
	})
	// Keep the service registered and drain every capture while a multicast answer could be deferred.
	responseEnd := time.Now().Add(2 * time.Second)
	awaitLinuxMdnsPackets(t, world.ctx, allCaptures, "same-service response window", func() bool {
		return !time.Now().Before(responseEnd)
	})
	if status := built.discovery.proxyStatus(); status.RegisteredCount != 1 {
		t.Fatalf("the proxy lost its registration during the LAN question: %+v", status)
	}

	checkLinuxMdnsTunBrowses(t, world.ctx, tun, built.bridge, allCaptures, 0x5154)
	if reply := status(); !reply.Proxy || reply.ProxyStatus == nil ||
		reply.ProxyStatus.RegisteredCount != 1 || reply.ProxyStatus.RefusedCount != 0 || reply.ProxyStatus.Note != "" {
		t.Fatalf("normal daemon discovery proxy status: %+v", reply.ProxyStatus)
	}
	built.discovery.onView(nil)
	awaitLinuxMdnsPackets(t, world.ctx, allCaptures, "native IPv4 PTR/SRV/TXT/A goodbyes", func() bool {
		return tunCapture.goodbyes == linuxMdnsAllRecords
	})
	checkLinuxMdnsReflectorGate(t, world.ctx, tun, built, view, allCaptures, tunCapture, status)
	tunCapture.checkDrops(t)
	if code := cli.main(world.ctx, []string{"ur", "tun", "down"}); code != urExitOk {
		t.Fatalf("ur tun down exited %d: %s", code, stderr.String())
	}
	linuxMdnsLinks(t, "lo", linuxMdnsLan, linuxMdnsPeer)
	sendLinuxMdnsControl(t, linuxMdnsLan, linuxMdnsLanSource, linuxMdnsGroup, linuxMdnsAfter, linuxMdnsCatalogName)
	sendLinuxMdnsControl(t, "lo", linuxMdnsLoopback, linuxMdnsLoopback, linuxMdnsAfter, linuxMdnsCatalogName)
	awaitLinuxMdnsPackets(t, world.ctx, captures, "post-withdrawal controls", func() bool {
		return captures[0].queries[linuxMdnsAfter] && captures[1].queries[linuxMdnsAfter] && captures[2].queries[linuxMdnsAfter]
	})
	drainEnd := time.Now().Add(time.Second)
	awaitLinuxMdnsPackets(t, world.ctx, captures, "post-withdrawal capture window", func() bool {
		return !time.Now().Before(drainEnd)
	})
	for _, capture := range captures {
		capture.checkDrops(t)
		if capture.browseQuestionEscaped {
			t.Errorf("a private TUN browse question appeared on %s", capture.name)
		}
		marker := "no proxy marker"
		if capture.proxyMarkerSeen {
			marker = "a proxy marker"
		}
		t.Logf("%s received its capture controls and %s (%d IP packets)", capture.name, marker, capture.ipPackets)
	}
	t.Log("the native TUN carried the complete IPv4 PTR/SRV/TXT/A announcement and TTL-zero withdrawal")
}

func requireLinuxMdnsPacketScope(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 || os.Getppid() != 1 || os.Getenv("DBUS_SYSTEM_BUS_ADDRESS") != linuxMdnsBus ||
		os.Getenv("UR_MDNS_CAPTURE_DIR") == "" {
		t.Fatal("missing private namespace parent, capture directory or system bus")
	}
	guard, err := os.ReadFile(linuxMdnsGuard)
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(guard))
	kinds := []string{"net", "mnt", "pid", "uts"}
	if len(fields) != 3*len(kinds) {
		t.Fatal("incomplete private namespace record")
	}
	for i, kind := range kinds {
		deviceKind, host, fixture := fields[3*i], fields[3*i+1], fields[3*i+2]
		current, err := os.Readlink("/proc/self/ns/" + kind)
		if err != nil || deviceKind != kind || host == fixture || fixture != current {
			t.Fatalf("unverified private %s namespace: %v", kind, err)
		}
	}
	info, err := os.Stat("/run/dbus/system_bus_socket")
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("private system bus socket: %v, %v", info, err)
	}
}

func linuxMdnsLinks(t *testing.T, names ...string) map[string]net.Interface {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]net.Interface, len(ifaces))
	for _, iface := range ifaces {
		if !slices.Contains(names, iface.Name) || iface.Flags&net.FlagUp == 0 {
			t.Fatalf("unexpected private interface %s (%s)", iface.Name, iface.Flags)
		}
		got[iface.Name] = iface
	}
	if len(got) != len(names) {
		t.Fatalf("private interfaces: %v; expected %v", got, names)
	}
	return got
}

// Waits for the private resolved to report mode on iface. Each read is a request to resolved over the system bus, as
// tls_acme_pebble_test.go's polls are, and the context's deadline fails a run that never gets there: no timer paces it.
func waitLinuxMdnsResolver(t *testing.T, parent context.Context, iface net.Interface, mode string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	want := fmt.Sprintf("Link %d (%s): %s", iface.Index, iface.Name, mode)
	var output []byte
	var err error
	for ctx.Err() == nil {
		output, err = exec.CommandContext(ctx, "/usr/bin/resolvectl", "mdns", iface.Name).CombinedOutput()
		if err == nil && strings.TrimSpace(string(output)) == want {
			return
		}
	}
	t.Fatalf("private resolved did not report mDNS=%s on %s: %s (%v)", mode, iface.Name, output, err)
}

func packLinuxMdnsControl(t *testing.T, id uint16, question string) []byte {
	t.Helper()
	name, err := dnsmessage.NewName(question)
	if err != nil {
		t.Fatal(err)
	}
	message := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id},
		Questions: []dnsmessage.Question{{
			Name: name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET,
		}},
	}
	wire, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

// Ordinary RFC 6762 questions provide positive capture controls without ever containing a proxy marker.
func sendLinuxMdnsControl(t *testing.T, link string, source, destination netip.Addr, id uint16, question string) {
	t.Helper()
	wire := packLinuxMdnsControl(t, id, question)
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.IPPROTO_UDP)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.BindToDevice(fd, link); err != nil {
		t.Fatal(err)
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: source.As4()}); err != nil {
		t.Fatal(err)
	}
	if destination.IsMulticast() {
		if err := unix.SetsockoptInet4Addr(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_IF, source.As4()); err != nil {
			t.Fatal(err)
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_TTL, 255); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Sendto(fd, wire, 0, &unix.SockaddrInet4{Addr: destination.As4(), Port: linuxMdnsPort}); err != nil {
		t.Fatalf("sending a control on %s: %v", link, err)
	}
}

const (
	linuxMdnsPtrRecord = 1 << iota
	linuxMdnsSrvRecord
	linuxMdnsTxtRecord
	linuxMdnsARecord
	linuxMdnsAaaaRecord
	linuxMdnsAllRecords = linuxMdnsPtrRecord | linuxMdnsSrvRecord | linuxMdnsTxtRecord | linuxMdnsARecord
)

type linuxMdnsCapture struct {
	name                  string
	fd                    int
	file                  *os.File
	controlDestination    netip.Addr
	ipPackets             int
	byteCount             int
	queries               map[uint16]bool
	announcements         int
	goodbyes              int
	browses               []*linuxMdnsBrowse
	multicastProbes       []*linuxMdnsMulticastProbe
	browseQuestionEscaped bool
	proxyMarkerSeen       bool
	reflectorQuiet        bool
	reflectorResponse     bool
}

func newLinuxMdnsCapture(t *testing.T, link net.Interface) *linuxMdnsCapture {
	t.Helper()
	// Zero does not receive any traffic until bound to this exact private link.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	all := binary.NativeEndian.Uint16([]byte{0, byte(unix.ETH_P_ALL)})
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Ifindex: link.Index, Protocol: all}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(os.Getenv("UR_MDNS_CAPTURE_DIR"), link.Name+".pcap")
	fileFd, err := unix.Open(path, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_TRUNC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fileFd), path)
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	})
	// The cooked socket supplies IP datagrams without a link header. Write classic pcap with LINKTYPE_RAW.
	var header [24]byte
	binary.LittleEndian.PutUint32(header[:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(header[4:6], 2)
	binary.LittleEndian.PutUint16(header[6:8], 4)
	binary.LittleEndian.PutUint32(header[16:20], 65535)
	binary.LittleEndian.PutUint32(header[20:24], 101)
	if _, err := file.Write(header[:]); err != nil {
		t.Fatal(err)
	}
	return &linuxMdnsCapture{name: link.Name, fd: fd, file: file, queries: map[uint16]bool{}}
}

func awaitLinuxMdnsPackets(t *testing.T, parent context.Context, captures []*linuxMdnsCapture, what string, done func() bool) {
	t.Helper()
	awaitLinuxMdnsPacketsFor(t, parent, captures, 8*time.Second, what, done)
}

// Drains the captures until done holds, and fails the test at limit if it never does. No timer paces the loop: each
// pass drains every capture and asks done again, as each read is a request in tls_acme_pebble_test.go's polls, and
// yields before the next, so a packet, a window done measures by the clock or a daemon status it reads ends the wait
// as soon as it holds, and the context's deadline fails a run that never gets there. A quiet wait costs a core while it
// lasts, within its limit.
func awaitLinuxMdnsPacketsFor(t *testing.T, parent context.Context, captures []*linuxMdnsCapture, limit time.Duration, what string, done func() bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, limit)
	defer cancel()
	packet := make([]byte, 65535)
	for {
		for _, capture := range captures {
			capture.drain(t, packet)
		}
		if done() {
			return
		}
		if err := ctx.Err(); err != nil {
			for _, capture := range captures {
				t.Logf("%s: %d IP packets, controls %v, announcements %x, goodbyes %x",
					capture.name, capture.ipPackets, capture.queries, capture.announcements, capture.goodbyes)
				if capture.name == linuxMdnsTun {
					for _, browse := range capture.browses {
						t.Logf("TUN browse %x from %s: captured question %t, reply %t", browse.id, browse.client,
							browse.sawQuestion, browse.reply != nil)
					}
					for _, probe := range capture.multicastProbes {
						t.Logf("TUN multicast %v from %s: captured question %t, reply %t", probe.question.Type,
							probe.client, probe.sawQuestion, probe.reply != nil)
					}
				}
			}
			t.Fatalf("timed out waiting for %s: %v", what, err)
		}
		runtime.Gosched()
	}
}

func (capture *linuxMdnsCapture) drain(t *testing.T, packet []byte) {
	t.Helper()
	for {
		n, address, err := unix.Recvfrom(capture.fd, packet, unix.MSG_TRUNC)
		if errors.Is(err, unix.EAGAIN) {
			return
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n <= 0 || len(packet) < n {
			t.Fatalf("capturing %s: packet length %d, %v", capture.name, n, err)
		}
		data := packet[:n]
		if capture.name != linuxMdnsTun || capture.reflectorQuiet {
			lower := bytes.ToLower(data)
			for _, marker := range []string{linuxMdnsInstance, linuxMdnsHost, linuxMdnsTarget, linuxMdnsTxt} {
				if bytes.Contains(lower, []byte(strings.ToLower(marker))) {
					capture.proxyMarkerSeen = true
					t.Errorf("proxy marker %q appeared on %s", marker, capture.name)
				}
			}
		}
		if data[0]>>4 != 4 && data[0]>>4 != 6 {
			continue
		}
		capture.ipPackets++
		capture.byteCount += n
		if capture.byteCount > 4<<20 {
			t.Fatalf("private capture on %s exceeded its 4 MiB IP limit", capture.name)
		}
		now := time.Now()
		var header [16]byte
		binary.LittleEndian.PutUint32(header[:4], uint32(now.Unix()))
		binary.LittleEndian.PutUint32(header[4:8], uint32(now.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(header[8:12], uint32(n))
		binary.LittleEndian.PutUint32(header[12:16], uint32(n))
		if _, err := capture.file.Write(header[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := capture.file.Write(data); err != nil {
			t.Fatal(err)
		}
		linkHeader, ok := address.(*unix.SockaddrLinklayer)
		if !ok {
			t.Fatalf("%s packet is missing its kernel interface metadata", capture.name)
		}
		capture.observe(data, linkHeader.Pkttype)
	}
}

func (capture *linuxMdnsCapture) checkDrops(t *testing.T) {
	t.Helper()
	stats, err := unix.GetsockoptTpacketStats(capture.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil || stats.Drops != 0 {
		t.Fatalf("%s packet capture statistics: %+v, %v", capture.name, stats, err)
	}
}

type linuxMdnsPacket struct {
	source, destination netip.AddrPort
	hopLimit            byte
	payload             []byte
}

func parseLinuxMdnsPacket(raw []byte) (linuxMdnsPacket, bool) {
	var packet linuxMdnsPacket
	var udp []byte
	if len(raw) < 28 {
		return packet, false
	}
	switch raw[0] >> 4 {
	case 4:
		if raw[0] != 0x45 || raw[9] != unix.IPPROTO_UDP ||
			int(binary.BigEndian.Uint16(raw[2:4])) != len(raw) || binary.BigEndian.Uint16(raw[6:8])&0x3fff != 0 {
			return packet, false
		}
		packet.source = netip.AddrPortFrom(netip.AddrFrom4([4]byte(raw[12:16])), binary.BigEndian.Uint16(raw[20:22]))
		packet.destination = netip.AddrPortFrom(netip.AddrFrom4([4]byte(raw[16:20])), binary.BigEndian.Uint16(raw[22:24]))
		packet.hopLimit, udp = raw[8], raw[20:]
	case 6:
		if len(raw) < 48 || raw[6] != unix.IPPROTO_UDP || int(binary.BigEndian.Uint16(raw[4:6])) != len(raw)-40 {
			return packet, false
		}
		packet.source = netip.AddrPortFrom(netip.AddrFrom16([16]byte(raw[8:24])), binary.BigEndian.Uint16(raw[40:42]))
		packet.destination = netip.AddrPortFrom(netip.AddrFrom16([16]byte(raw[24:40])), binary.BigEndian.Uint16(raw[42:44]))
		packet.hopLimit, udp = raw[7], raw[40:]
	default:
		return packet, false
	}
	if int(binary.BigEndian.Uint16(udp[4:6])) != len(udp) {
		return packet, false
	}
	packet.payload = udp[8:]
	return packet, true
}

func (capture *linuxMdnsCapture) observe(raw []byte, direction uint8) {
	packet, ok := parseLinuxMdnsPacket(raw)
	if !ok || packet.source.Port() != linuxMdnsPort && packet.destination.Port() != linuxMdnsPort {
		return
	}
	var message dnsmessage.Message
	if err := message.Unpack(packet.payload); err != nil {
		return
	}
	for _, browse := range capture.browses {
		if capture.name == linuxMdnsTun {
			if capture.reflectorQuiet && direction != unix.PACKET_OUTGOING && message.Response && packet.source == browse.resolver {
				capture.reflectorResponse = true
			}
			browse.observe(packet, &message, direction)
		} else if !message.Response && browse.questionMatches(&message) {
			capture.browseQuestionEscaped = true
		}
	}
	for _, probe := range capture.multicastProbes {
		if capture.name == linuxMdnsTun {
			probe.observe(packet, &message, direction)
		} else if probe.matchesQuery(packet, &message) {
			capture.browseQuestionEscaped = true
		}
	}
	if !packet.source.Addr().Is4() || packet.destination.Port() != linuxMdnsPort {
		return
	}
	if capture.name != linuxMdnsTun {
		expectedSource := linuxMdnsLanSource
		if capture.name == "lo" {
			expectedSource = linuxMdnsLoopback
		}
		if capture.name == linuxMdnsLan && direction != unix.PACKET_OUTGOING ||
			capture.name == linuxMdnsPeer && direction != unix.PACKET_MULTICAST {
			return
		}
		if packet.source.Addr() != expectedSource || packet.destination.Addr() != capture.controlDestination ||
			message.Response || len(message.Questions) != 1 {
			return
		}
		question := message.Questions[0]
		var expectedName string
		switch message.ID {
		case linuxMdnsBefore, linuxMdnsAfter, linuxMdnsReflector, linuxMdnsPollControl:
			expectedName = linuxMdnsCatalogName
		case linuxMdnsChallenge:
			expectedName = linuxMdnsServiceName
		}
		if strings.EqualFold(question.Name.String(), expectedName) && question.Type == dnsmessage.TypePTR &&
			question.Class == dnsmessage.ClassINET {
			capture.queries[message.ID] = true
		}
		return
	}
	if direction == unix.PACKET_OUTGOING || packet.source != netip.AddrPortFrom(linuxMdnsResolver, linuxMdnsPort) ||
		packet.destination.Addr() != linuxMdnsGroup || packet.hopLimit != 255 || !message.Response || !message.Authoritative {
		return
	}
	for _, record := range message.Answers {
		matched := linuxMdnsRecordKind(record, netip.Addr{})
		if record.Header.TTL == 0 {
			capture.goodbyes |= matched
		} else {
			capture.announcements |= matched
		}
	}
}

func linuxMdnsRecordKind(record dnsmessage.Resource, translated netip.Addr) int {
	// mDNS sets the top class bit on SRV/TXT/address records to replace stale cached data.
	if record.Header.Class&0x7fff != dnsmessage.ClassINET {
		return 0
	}
	name := record.Header.Name.String()
	instance := linuxMdnsInstance + "." + linuxMdnsServiceName
	target := linuxMdnsTarget + "." + linuxMdnsHost + ".local."
	switch body := record.Body.(type) {
	case *dnsmessage.PTRResource:
		if strings.EqualFold(name, linuxMdnsServiceName) && strings.EqualFold(body.PTR.String(), instance) {
			return linuxMdnsPtrRecord
		}
	case *dnsmessage.SRVResource:
		if strings.EqualFold(name, instance) && strings.EqualFold(body.Target.String(), target) &&
			body.Port == 8631 && body.Priority == 0 && body.Weight == 0 {
			return linuxMdnsSrvRecord
		}
	case *dnsmessage.TXTResource:
		if strings.EqualFold(name, instance) && slices.Equal(body.TXT, []string{linuxMdnsTxt}) {
			return linuxMdnsTxtRecord
		}
	case *dnsmessage.AResource:
		if strings.EqualFold(name, target) && body.A == linuxMdnsAddress.As4() {
			return linuxMdnsARecord
		}
	case *dnsmessage.AAAAResource:
		if strings.EqualFold(name, target) && translated.Is6() && body.AAAA == translated.As16() {
			return linuxMdnsAaaaRecord
		}
	}
	return 0
}

func TestLinuxMdnsCaptureUsesUdpLength(t *testing.T) {
	wire := packLinuxMdnsControl(t, linuxMdnsBefore, linuxMdnsCatalogName)
	packet := urMdnsProxyUdpPacket(
		netip.AddrPortFrom(linuxMdnsLanSource, 40000),
		netip.AddrPortFrom(linuxMdnsGroup, linuxMdnsPort),
		wire,
	)
	if length, checksum := binary.BigEndian.Uint16(packet[24:26]), binary.BigEndian.Uint16(packet[26:28]); length == checksum {
		t.Fatal("fixture needs different UDP length and checksum fields")
	}
	badLength := slices.Clone(packet)
	binary.BigEndian.PutUint16(badLength[24:26], uint16(len(wire)+7))
	for _, test := range []struct {
		name string
		data []byte
		want bool
	}{
		{name: "complete-question", data: packet, want: true},
		{name: "truncated-capture", data: packet[:len(packet)-1]},
		{name: "inconsistent-udp-length", data: badLength},
	} {
		capture := linuxMdnsCapture{
			name:               linuxMdnsLan,
			controlDestination: linuxMdnsGroup,
			queries:            map[uint16]bool{},
		}
		capture.observe(test.data, unix.PACKET_OUTGOING)
		if observed := capture.queries[linuxMdnsBefore]; observed != test.want {
			t.Errorf("%s: capture recorded the fixture question: %v, expected %v", test.name, observed, test.want)
		}
	}
}
