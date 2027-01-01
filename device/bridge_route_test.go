// The sender's router (bridge_route.go) on a bridge enforcing a fixture's rules, its links on FakeBridgeHost and its
// clock fake: the default route untouched, a link entry's packet refused while its link builds and carried once it is
// built, unassigned and service addresses rejected, TCP/25 to a link rejected and to the default route untouched, a
// carve taking the default route, an entry whose advertiser is revoked rejecting for 600 s and then leaving, the egress
// spec's exits and none, IPv6 under exits answered through the rejects within its source's bucket, dropped past it,
// counted either way and reaching neither an exit nor the overlay, and counted nowhere else (owner decision 482,
// QD-970), and RouteBurst's order, sameness and ownership.

package device_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// When the route tests start: a synthetic time, ms since the epoch.
const routeTestTimeMs = 1_900_000_000_000

// The posture fixture's network, which a state's links sign for and their targets' bindings name.
var routeTestNetworkId = bytes.Repeat([]byte{0x01}, 16)

// The rules the route tests run on: the block with its services and unassigned addresses, a host with one link, a host
// with two advertisers, and a subnet route.
func routeTestFixture() *sidecartest.BridgeRulesFixture {
	return &sidecartest.BridgeRulesFixture{
		Block:     "100.80.0.0/16",
		Addresses: []string{"100.80.1.2"},
		Entries: []sidecartest.BridgeRulesFixtureEntry{
			{Prefix: "100.80.0.0/16", Kind: bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_UNASSIGNED},
			{Prefix: "100.80.0.0/24", Kind: bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_SERVICE},
			{Prefix: "100.80.1.4", Links: []sidecartest.BridgeRulesFixtureLink{{Target: 4}}},
			{Prefix: "100.80.1.5", Links: []sidecartest.BridgeRulesFixtureLink{{Target: 5}, {Target: 6}}},
			{Prefix: "192.0.2.0/24", Links: []sidecartest.BridgeRulesFixtureLink{{Target: 7, Route: 1}}},
		},
	}
}

// A local reach refusal narrows the actual restored router even when its next state fails to install. Unrestricted
// target routes keep working, and a new state cannot lift the refusal by itself.
func TestBridgePairedLocalReachRefusalHoldsRestoredRules(t *testing.T) {
	fixture := routeTestFixture()
	fixture.Entries = append(fixture.Entries,
		sidecartest.BridgeRulesFixtureEntry{Prefix: "198.51.100.0/24", Links: []sidecartest.BridgeRulesFixtureLink{{Target: 4, Route: 2}}})
	fixture.Egress = &sidecartest.BridgeRulesFixtureEgress{Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS,
		Exits: []sidecartest.BridgeRulesFixtureLink{{Target: 7, Route: 3}}, RequireDefaultEgress: true}
	test := newRouteTest(t, fixture, nil)
	peer := connect.Id(sidecartest.BridgeFixtureSidecarId(4))
	sibling := connect.Id(sidecartest.BridgeFixtureSidecarId(7))
	peerPrefixes := []netip.Addr{netip.MustParseAddr("100.80.1.4"), netip.MustParseAddr("198.51.100.23")}
	ordinary := netip.MustParseAddr("192.0.2.23")
	check := func(wantPeer, wantSibling []connect.Id) {
		t.Helper()
		for _, address := range peerPrefixes {
			if got := test.bridge.RouteTargets(address); !slices.Equal(got, wantPeer) {
				t.Fatalf("%s targets %v, want %v", address, got, wantPeer)
			}
		}
		if got := test.bridge.RouteTargets(ordinary); !slices.Equal(got, wantSibling) {
			t.Fatalf("%s targets %v, want %v", ordinary, got, wantSibling)
		}
	}
	check([]connect.Id{peer}, []connect.Id{sibling})
	test.bridge.SetLocalReachRefusals(1, []connect.Id{peer}, false)
	installed := test.bridge.Decision().BridgeState
	bad := proto.CloneOf(installed)
	bad.HasDocument = !installed.HasDocument
	if err := test.bridge.SetState(bad, nil); err == nil || test.bridge.Decision().BridgeState != installed {
		t.Fatalf("the test's damaged state was not refused: %v", err)
	}
	check(nil, []connect.Id{sibling})
	if err := test.bridge.SetState(proto.CloneOf(installed), nil); err != nil {
		t.Fatal(err)
	}
	check(nil, []connect.Id{sibling})
	test.bridge.SetLocalReachRefusals(2, nil, true)
	test.bridge.SetLocalReachRefusals(1, nil, false)
	check(nil, nil)
	for _, address := range append(slices.Clone(peerPrefixes), ordinary) {
		packet := routeTestPacket(17, "100.80.1.2", address.String(), make([]byte, 8))
		if _, ok := test.bridge.Route(packet).(*device.BridgeRejectClient); !ok {
			t.Fatalf("%s could escape via the tun's default route while the posture's rows were unknown", address)
		}
	}
	if route := test.bridge.Route(routeTestPacket(17, "100.80.1.2", "203.0.113.20", make([]byte, 8))); route == nil {
		t.Fatal("required default egress fell through while the posture's rows were unknown")
	}
	test.bridge.SetLocalReachRefusals(3, nil, false)
	check([]connect.Id{peer}, []connect.Id{sibling})
}

// Cached DNS data follows the paired reach refusal even after the last live link is removed from the old posture.
func TestBridgePairedDnsAnswersRespectLiveReach(t *testing.T) {
	fixture := routeTestFixture()
	fixture.Entries = append(fixture.Entries,
		sidecartest.BridgeRulesFixtureEntry{Prefix: "198.51.100.0/24", Links: []sidecartest.BridgeRulesFixtureLink{{Target: 4, Route: 2}}})
	test := newRouteTest(t, fixture, nil)
	state := proto.CloneOf(test.bridge.Decision().BridgeState)
	state.NameZones = []string{"acme.ur.example"}
	state.Names = map[string]uint32{"local": 0x64500102, "peer": 0x64500104, "ordinary": 0x64500105}
	if err := test.bridge.SetState(state, nil); err != nil {
		t.Fatal(err)
	}
	peer := connect.Id(sidecartest.BridgeFixtureSidecarId(4))
	sibling := connect.Id(sidecartest.BridgeFixtureSidecarId(5))
	printerAddr := netip.MustParseAddr("198.51.100.12")
	if targets := test.bridge.RouteTargets(printerAddr); !slices.Equal(targets, []connect.Id{peer}) {
		t.Fatalf("the printer's accepted subnet route reaches %v, want %v", targets, peer)
	}
	if dropped := test.bridge.SetDiscoveryView([]*device.BridgeDiscoveryInstance{
		{HostSidecarId: peer, Name: "Peer Printer", Service: "_ipp._tcp",
			HostLabel: "printer", ClientName: "peer", Port: 631, Ipv4: printerAddr},
		{HostSidecarId: sibling, Name: "Ordinary SSH", Service: "_ssh._tcp",
			HostLabel: "shell", ClientName: "ordinary", Port: 22, Ipv4: netip.MustParseAddr("100.80.1.5")},
	}); dropped != 0 {
		t.Fatal("the fixture's cached discovery source was refused")
	}
	reverse := []string{"4", "1", "80", "100", "in-addr", "arpa"}
	discovery := []struct {
		name []string
		kind uint16
	}{
		{[]string{"_ipp", "_tcp", "acme", "ur", "example"}, 12},
		{[]string{"Peer Printer", "_ipp", "_tcp", "acme", "ur", "example"}, 33},
		{[]string{"Peer Printer", "_ipp", "_tcp", "acme", "ur", "example"}, 16},
		{[]string{"printer", "peer", "acme", "ur", "example"}, 1},
	}
	ask := func(name []string, kind uint16) []byte {
		t.Helper()
		packet := connect.MessagePoolCopy(resolverTestUdp(5353, discoveryTestQuery(7, name, kind, 0)))
		client := test.bridge.Route(packet)
		if client == nil || !client.SendPacket(connect.TransferPath{}, protocol.ProvideMode_Network, packet, 0) {
			connect.MessagePoolReturn(packet)
			t.Fatal("the bridge did not accept the local DNS query")
		}
		responses := test.takeReceived()
		if len(responses) != 1 {
			t.Fatalf("%v returned %d packets", name, len(responses))
		}
		transport := resolverTestReply(t, responses[0], 17)
		return transport[8:]
	}
	// Private A records point back to the question. DNS-SD and reverse records carry whole names.
	checkPrivate := func(name string, want ...netip.Addr) {
		t.Helper()
		message := ask([]string{name, "acme", "ur", "example"}, 1)
		answer := resolverTestReadAnswer(t, message)
		if extra := binary.BigEndian.Uint16(message[10:12]); extra != 0 || !slices.Equal(answer.addresses, want) {
			t.Fatalf("%s answered %v with %d additional records, want %v and no additionals", name, answer.addresses, extra, want)
		}
	}
	checkPrivate("peer", netip.MustParseAddr("100.80.1.4"))
	if names := discoveryTestNames(discoveryTestRead(t, ask(reverse, 12)).answers); !slices.Equal(names, []string{"peer.acme.ur.example"}) {
		t.Fatalf("the peer's reverse record names %v", names)
	}
	for _, query := range discovery {
		if response := discoveryTestRead(t, ask(query.name, query.kind)); len(response.answers) == 0 {
			t.Fatalf("the unrefused peer did not answer %v", query.name)
		}
	}
	checkDenied := func(name []string, kind uint16) {
		t.Helper()
		response := discoveryTestRead(t, ask(name, kind))
		if response.flags&0x0400 == 0 || response.rcode != 3 || len(response.answers) != 0 || len(response.additionals) != 0 {
			t.Fatalf("%v needed a local denial, got %+v", name, response)
		}
	}

	// Both peers remain reachable as their labels change hands. The cached printer still belongs to the
	// first host, so it cannot be published below the second host's name.
	renamed := proto.CloneOf(state)
	renamed.Names["peer"], renamed.Names["ordinary"] = state.Names["ordinary"], state.Names["peer"]
	if err := test.bridge.SetState(renamed, nil); err != nil {
		t.Fatal(err)
	}
	checkPrivate("peer", netip.MustParseAddr("100.80.1.5"))
	checkPrivate("ordinary", netip.MustParseAddr("100.80.1.4"))
	if targets := test.bridge.RouteTargets(printerAddr); !slices.Equal(targets, []connect.Id{peer}) {
		t.Fatalf("the printer's subnet changed with the labels: %v", targets)
	}
	for _, query := range discovery {
		checkDenied(query.name, query.kind)
	}
	if err := test.bridge.SetState(state, nil); err != nil {
		t.Fatal(err)
	}
	checkRefusal := func(nameOwned bool) {
		t.Helper()
		checkPrivate("peer")
		checkDenied(reverse, 12)
		for _, query := range discovery {
			checkDenied(query.name, query.kind)
		}
		if addrs, _, owned := test.bridge.LocalZone().Answer("peer.acme.ur.example", 1); owned != nameOwned || len(addrs) != 0 {
			t.Fatalf("the local zone gave the refused name addresses %v, owned %v", addrs, owned)
		}
		checkPrivate("local", netip.MustParseAddr("100.80.1.2"))
		checkPrivate("ordinary", netip.MustParseAddr("100.80.1.5"))
		response := discoveryTestRead(t, ask([]string{"_ssh", "_tcp", "acme", "ur", "example"}, 12))
		if len(response.answers) != 1 || len(response.additionals) == 0 {
			t.Fatal("the unrelated discovery service lost its records")
		}
	}
	test.bridge.SetLocalReachRefusals(1, []connect.Id{peer}, false)
	checkRefusal(true)
	installed := test.bridge.Decision().BridgeState
	if err := test.bridge.Revoke(bridge.SignedType_SIGNED_SIDECAR_REVOKE, peer.Bytes(), test.bridge.Status().PinN+1); err != nil {
		t.Fatal(err)
	}
	if got := test.bridge.Status().HeldRejectCount; got != 2 {
		t.Fatalf("held %d entries after revoking the peer's /32 and subnet, want 2", got)
	}
	bad := proto.CloneOf(installed)
	bad.HasDocument = !installed.HasDocument
	if err := test.bridge.SetState(bad, nil); err == nil || test.bridge.Decision().BridgeState != installed {
		t.Fatalf("the test's damaged state was not refused: %v", err)
	}
	checkRefusal(true)

	// Revocation alone must also suppress private A and reverse PTR while the old names are still installed.
	test.bridge.SetLocalReachRefusals(2, nil, false)
	checkRefusal(true)
	test.bridge.SetLocalReachRefusals(3, []connect.Id{peer}, false)

	// The verified routes and names were replaced, but the async discovery refresh has not run yet.
	fixture.Entries = slices.DeleteFunc(fixture.Entries, func(entry sidecartest.BridgeRulesFixtureEntry) bool {
		return entry.Prefix == "100.80.1.4" || entry.Prefix == "198.51.100.0/24"
	})
	replacement := proto.CloneOf(installed)
	replacement.Rules = fixture.Bytes()
	delete(replacement.Names, "peer")
	if err := test.bridge.SetState(replacement, nil); err != nil || test.bridge.Decision().BridgeState != replacement {
		t.Fatalf("the test's corrective state was not installed: %v", err)
	}
	test.bridge.SetLocalReachRefusals(4, nil, false)
	checkRefusal(false)
	zone := test.bridge.LocalZone()
	if addrs, ttl, owned := zone.Answer("Printer.Peer.acme.ur.example.", 1); !owned || len(addrs) != 0 || ttl != 10 {
		t.Fatalf("the cached target needs local NODATA, got %v, ttl %d, owned %v", addrs, ttl, owned)
	}
	if _, _, owned := zone.Answer("other.peer.acme.ur.example", 1); owned {
		t.Fatal("the withdrawn client name captured an unrelated target")
	}
	test.bridge.SetDiscoveryView(nil)
	if _, _, owned := zone.Answer("printer.peer.acme.ur.example", 1); owned {
		t.Fatal("the refreshed view still owns the withdrawn target")
	}
}

// A bridge enforcing fixture's rules, as the route tests drive it.
type routeTest struct {
	t      testing.TB
	clock  *sidecartest.FakeClock
	host   *sidecartest.FakeBridgeHost
	bridge *device.Bridge
	passes <-chan struct{}

	stateLock sync.Mutex
	received  [][]byte
}

// A route test on fixture, settings adjusted by edit, with no local network unless edit gives one.
func newRouteTest(t testing.TB, fixture *sidecartest.BridgeRulesFixture, edit func(settings *device.BridgeSettings)) *routeTest {
	t.Helper()
	clock := sidecartest.NewFakeClock(time.UnixMilli(routeTestTimeMs))
	self := &routeTest{t: t, clock: clock, host: sidecartest.NewFakeBridgeHost(clock.Now().Add(7 * 24 * time.Hour))}
	settings := device.DefaultBridgeSettings()
	settings.Clock = clock
	// run's and the links' waits uncapped, so each timer stands at the time it waits for
	settings.ClockCheckInterval = 0
	settings.LinkSign = func(ctx context.Context, delegation *bridge.WindowDelegation) ([]byte, error) {
		return []byte("signed"), nil
	}
	settings.LinkTargetKey = func(ctx context.Context, targetSidecarId connect.Id, targetClientId connect.Id) ([]byte, error) {
		// a fixture client's id alternates its mark and its seed
		seed := targetClientId[1]
		return linkTestSignedBinding(t, routeTestNetworkId, seed, sidecartest.BridgeFixtureIdentityKey(seed), nil), nil
	}
	settings.LocalIpv4Networks = func() []netip.Prefix { return nil }
	if edit != nil {
		edit(settings)
	}
	store := device.EnforcingPostureStoreForTest(t, fixture.Bytes(), true)
	bridgeBridge, err := device.NewBridge(context.Background(), store, self.host, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bridgeBridge.Close)
	self.bridge = bridgeBridge
	self.passes = bridgeBridge.LinksForTest().WatchForTest()
	bridgeBridge.SetReceivePacket(func(source connect.TransferPath, provideMode protocol.ProvideMode, ipPath *connect.IpPath, packet []byte) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.received = append(self.received, bytes.Clone(packet))
	})
	return self
}

// Waits until the clock has a timer at at, so moving the clock there fires it.
func (self *routeTest) awaitTimerAt(at time.Time) {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), sidecartest.Scaled(time.Minute))
	defer cancel()
	for {
		pending, added := self.clock.WatchTimers()
		for _, timer := range pending {
			if timer.Equal(at) {
				return
			}
		}
		select {
		case <-added:
		case <-ctx.Done():
			self.t.Fatalf("no timer at %v; pending %v", at, pending)
		}
	}
}

// The packets the bridge wrote into the tun since the last take.
func (self *routeTest) takeReceived() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	received := self.received
	self.received = nil
	return received
}

// Routes packet until a link carries it, and returns that link: the first packet asks for the build.
func (self *routeTest) awaitLink(packet []byte) *sidecartest.FakeBridgeLink {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), sidecartest.Scaled(time.Minute))
	defer cancel()
	for {
		if link, ok := self.bridge.Route(packet).(*sidecartest.FakeBridgeLink); ok {
			return link
		}
		select {
		case <-self.passes:
		case <-ctx.Done():
			self.t.Fatal("no link came to carry the packet")
			return nil
		}
	}
}

// An IPv4 packet of protocol from source to destination, carrying transport.
func routeTestPacket(protocolNumber byte, source string, destination string, transport []byte) []byte {
	packet := make([]byte, 20+len(transport))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = protocolNumber
	sourceOctets := netip.MustParseAddr(source).As4()
	copy(packet[12:16], sourceOctets[:])
	destinationOctets := netip.MustParseAddr(destination).As4()
	copy(packet[16:20], destinationOctets[:])
	copy(packet[20:], transport)
	return packet
}

// A TCP SYN from source port 40000 to destination's port.
func routeTestTcp(source string, destination string, port uint16) []byte {
	transport := make([]byte, 20)
	binary.BigEndian.PutUint16(transport[0:2], 40000)
	binary.BigEndian.PutUint16(transport[2:4], port)
	transport[12] = 0x50
	transport[13] = 0x02
	return routeTestPacket(6, source, destination, transport)
}

// A UDP datagram from source port 40000 to destination's port.
func routeTestUdp(source string, destination string, port uint16) []byte {
	transport := make([]byte, 12)
	binary.BigEndian.PutUint16(transport[0:2], 40000)
	binary.BigEndian.PutUint16(transport[2:4], port)
	binary.BigEndian.PutUint16(transport[4:6], 12)
	return routeTestPacket(17, source, destination, transport)
}

const routeTestSource = "100.80.1.2"

// An IPv6 packet of next header from source to destination, carrying transport.
func routeTestIpv6Packet(nextHeader byte, source string, destination string, transport []byte) []byte {
	packet := make([]byte, 40+len(transport))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(transport)))
	packet[6] = nextHeader
	packet[7] = 64
	sourceOctets := netip.MustParseAddr(source).As16()
	copy(packet[8:24], sourceOctets[:])
	destinationOctets := netip.MustParseAddr(destination).As16()
	copy(packet[24:40], destinationOctets[:])
	copy(packet[40:], transport)
	return packet
}

// An IPv6 TCP SYN from source port 40000 to destination's port.
func routeTestIpv6Tcp(source string, destination string, port uint16) []byte {
	transport := make([]byte, 20)
	binary.BigEndian.PutUint16(transport[0:2], 40000)
	binary.BigEndian.PutUint16(transport[2:4], port)
	transport[12] = 0x50
	transport[13] = 0x02
	return routeTestIpv6Packet(6, source, destination, transport)
}

// An IPv6 UDP datagram from source port 40000 to destination's port.
func routeTestIpv6Udp(source string, destination string, port uint16) []byte {
	transport := make([]byte, 12)
	binary.BigEndian.PutUint16(transport[0:2], 40000)
	binary.BigEndian.PutUint16(transport[2:4], port)
	binary.BigEndian.PutUint16(transport[4:6], 12)
	return routeTestIpv6Packet(17, source, destination, transport)
}

// This host's IPv6 address in the IPv6 route tests, and a destination beyond it.
const (
	routeTestIpv6Source      = "2001:db8::2"
	routeTestIpv6Destination = "2001:db8:1::9"
)

// The route test's rules under the egress spec's exits, over one exit.
func routeTestExitsFixture() *sidecartest.BridgeRulesFixture {
	fixture := routeTestFixture()
	fixture.Egress = &sidecartest.BridgeRulesFixtureEgress{
		Mode:  bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS,
		Exits: []sidecartest.BridgeRulesFixtureLink{{Target: 8, Route: 2}},
	}
	return fixture
}

// Whether reply answers packet, an IPv6 one, back to its source as if from its destination: the reply's next header,
// and its two addresses swapped.
func routeTestIpv6Answers(reply []byte, packet []byte, nextHeader byte) bool {
	return 40 <= len(reply) && reply[0]>>4 == 6 && reply[6] == nextHeader &&
		bytes.Equal(reply[8:24], packet[24:40]) && bytes.Equal(reply[24:40], packet[8:24])
}

// Whether reply is a TCP reset answering packet, an IPv6 TCP segment.
func routeTestIpv6Reset(reply []byte, packet []byte) bool {
	return 60 <= len(reply) && routeTestIpv6Answers(reply, packet, 6) && reply[40+13]&0x04 != 0 &&
		bytes.Equal(reply[40:42], packet[42:44]) && bytes.Equal(reply[42:44], packet[40:42])
}

// Whether reply is an ICMPv6 destination unreachable, administratively prohibited (1/1), answering packet, a short
// IPv6 packet it quotes whole.
func routeTestIpv6Prohibited(reply []byte, packet []byte) bool {
	return routeTestIpv6Answers(reply, packet, 58) && len(reply) == 48+len(packet) && reply[40] == 1 && reply[41] == 1 &&
		bytes.Equal(reply[48:], packet)
}

// Whether client refuses a packet, leaving it the caller's: a link still building.
func routeTestRefuses(client connect.UserNatClient) bool {
	if client == nil {
		return false
	}
	if _, ok := client.(*device.BridgeRejectClient); ok {
		return false
	}
	return !client.SendPacket(connect.TransferPath{}, protocol.ProvideMode_Network, routeTestUdp(routeTestSource, "100.80.1.4", 9), time.Second)
}

// A destination no entry holds takes the default route; a non-IPv4 or short packet does too.
func TestBridgeRouteLeavesTheDefaultRouteAlone(t *testing.T) {
	test := newRouteTest(t, routeTestFixture(), nil)
	for _, packet := range [][]byte{
		routeTestUdp(routeTestSource, "203.0.113.9", 443),
		routeTestTcp(routeTestSource, "203.0.113.9", 25),
		{0x60, 0, 0, 0},
		{0x45, 0},
	} {
		if client := test.bridge.Route(packet); client != nil {
			t.Fatalf("a default packet routed to %T", client)
		}
	}
}

// A host's packet waits behind a refusal while its link builds, then rides the link, which was built once.
func TestBridgeRouteCarriesALinkEntryOverItsLink(t *testing.T) {
	test := newRouteTest(t, routeTestFixture(), nil)
	packet := routeTestUdp(routeTestSource, "100.80.1.4", 9)
	if client := test.bridge.Route(packet); !routeTestRefuses(client) {
		t.Fatalf("the first packet routed to %T, not a refusal", client)
	}
	link := test.awaitLink(packet)
	if link.Target != sidecartest.BridgeFixtureClientId(4) {
		t.Fatalf("carried to %v", link.Target)
	}
	if !link.SendPacket(connect.TransferPath{}, protocol.ProvideMode_Network, packet, time.Second) || len(link.Packets()) != 1 {
		t.Fatal("the link did not take the packet")
	}
	if count := test.host.BuildCount(sidecartest.BridgeFixtureClientId(4)); count != 1 {
		t.Fatalf("%d builds", count)
	}
}

// An unassigned block address and the services' other addresses answer with a reject, sent into the tun.
func TestBridgeRouteRejectsUnassignedAndServiceAddresses(t *testing.T) {
	test := newRouteTest(t, routeTestFixture(), nil)
	for _, destination := range []string{"100.80.9.9", "100.80.0.7"} {
		client := test.bridge.Route(routeTestTcp(routeTestSource, destination, 80))
		reject, ok := client.(*device.BridgeRejectClient)
		if !ok {
			t.Fatalf("%s routed to %T", destination, client)
		}
		reject.SendPacket(connect.TransferPath{}, protocol.ProvideMode_Network, routeTestTcp(routeTestSource, destination, 80), time.Second)
	}
	received := test.takeReceived()
	if len(received) != 2 {
		t.Fatalf("%d rejects written", len(received))
	}
	for _, reply := range received {
		// a reset back to the source, from the destination
		if reply[9] != 6 || netip.AddrFrom4([4]byte(reply[16:20])) != netip.MustParseAddr(routeTestSource) || reply[33]&0x04 == 0 {
			t.Fatalf("reply %x is not a reset to the source", reply)
		}
	}
}

// TCP to port 25 of a link entry answers with a reset and never reaches a link (plan-BRIDGE-small-readings #3); to the
// default route it is untouched; UDP to port 25 of a link entry rides the link.
func TestBridgeRouteRefusesBridgedSmtp(t *testing.T) {
	test := newRouteTest(t, routeTestFixture(), nil)
	if _, ok := test.bridge.Route(routeTestTcp(routeTestSource, "100.80.1.4", 25)).(*device.BridgeRejectClient); !ok {
		t.Fatal("bridged TCP/25 was not rejected")
	}
	if _, ok := test.bridge.Route(routeTestTcp(routeTestSource, "192.0.2.10", 25)).(*device.BridgeRejectClient); !ok {
		t.Fatal("TCP/25 over a subnet route was not rejected")
	}
	if client := test.bridge.Route(routeTestTcp(routeTestSource, "203.0.113.9", 25)); client != nil {
		t.Fatalf("TCP/25 on the default route routed to %T", client)
	}
	if builds := test.host.Builds(); len(builds) != 0 {
		t.Fatalf("TCP/25 built %d links", len(builds))
	}
	test.awaitLink(routeTestUdp(routeTestSource, "100.80.1.4", 25))
}

// A local /32 the physical path needs takes the default route, however an entry covers it, and one that is a host's
// overlay address warns in the status (D-BRIDGE-16).
func TestBridgeRouteCarvedAddressTakesTheDefaultRoute(t *testing.T) {
	test := newRouteTest(t, routeTestFixture(), nil)
	test.bridge.SetLocalAddresses([]netip.Addr{netip.MustParseAddr("100.80.1.4"), netip.MustParseAddr("192.0.2.1")})
	for _, destination := range []string{"100.80.1.4", "192.0.2.1"} {
		if client := test.bridge.Route(routeTestUdp(routeTestSource, destination, 9)); client != nil {
			t.Fatalf("carved %s routed to %T", destination, client)
		}
	}
	if _, ok := test.bridge.Route(routeTestUdp(routeTestSource, "192.0.2.2", 9)).(*device.BridgeRejectClient); ok {
		t.Fatal("a neighbor of a carve was rejected")
	}
	status := test.bridge.Status()
	found := false
	for _, alarm := range status.Alarms {
		found = found || alarm.Kind == device.BridgeAlarmCarvedAddress
	}
	if !found {
		t.Fatalf("no warning for a carved host address: %v", status.Alarms)
	}
}

// An entry whose last advertiser is revoked rejects at once, its pins dropped, for RejectEntryHoldTimeout, then leaves
// the table: a subnet route outside the block then takes the default route (§17.8's revocation row).
func TestBridgeRouteRevokedEntryRejectsThenLeaves(t *testing.T) {
	// the link's idle apart from the hold, both 600 s by default, so the timer awaited at the hold's end is run's: run
	// sets it from its own read of the clock, and a move before it is set leaves it late by the move
	test := newRouteTest(t, routeTestFixture(), func(settings *device.BridgeSettings) {
		settings.LinkIdleTimeout = 2 * settings.RejectEntryHoldTimeout
	})
	packet := routeTestUdp(routeTestSource, "192.0.2.10", 9)
	revokedLink := test.awaitLink(packet)
	peerPacket := routeTestUdp(routeTestSource, "100.80.1.4", 9)
	peerLink := test.awaitLink(peerPacket)
	if err := test.bridge.Revoke(bridge.SignedType_SIGNED_SIDECAR_REVOKE, sidecartest.BridgeFixtureSidecarId(7), test.bridge.Status().PinN+1); err != nil {
		t.Fatal(err)
	}
	if _, ok := test.bridge.Route(packet).(*device.BridgeRejectClient); !ok {
		t.Fatal("an entry with its advertiser revoked did not reject")
	}
	if status := test.bridge.Status(); status.HeldRejectCount != 1 {
		t.Fatalf("held %d entries", status.HeldRejectCount)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for !revokedLink.Closed() {
		select {
		case <-test.passes:
		case <-ctx.Done():
			t.Fatal("the link to the revoked device stayed open")
		}
	}
	if !revokedLink.ClosedWithTcpReset() || peerLink.Closed() || test.bridge.Route(peerPacket) != peerLink {
		t.Fatal("revocation did not reset exactly the revoked device's link")
	}
	changes := make(chan struct{}, 1)
	test.bridge.AddChangeCallback(func() {
		select {
		case changes <- struct{}{}:
		default:
		}
	})
	holdEnd := time.UnixMilli(routeTestTimeMs).Add(600 * time.Second)
	test.awaitTimerAt(holdEnd)
	test.clock.AdvanceTo(holdEnd.Add(-time.Millisecond))
	if _, ok := test.bridge.Route(packet).(*device.BridgeRejectClient); !ok {
		t.Fatal("the entry left before its hold ended")
	}
	test.clock.AdvanceTo(holdEnd)
	for test.bridge.Route(packet) != nil {
		select {
		case <-changes:
		case <-ctx.Done():
			t.Fatal("after its hold the entry still routes")
		}
	}
	// the host's own link entry never left
	test.awaitLink(routeTestUdp(routeTestSource, "100.80.1.4", 9))
}

// Under the egress spec's exits, a destination no entry holds rides an exit, a carve keeps the default route and TCP/25
// rejects; under none it rejects.
func TestBridgeRouteFollowsTheEgressSpec(t *testing.T) {
	fixture := routeTestFixture()
	fixture.Egress = &sidecartest.BridgeRulesFixtureEgress{
		Mode:  bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS,
		Exits: []sidecartest.BridgeRulesFixtureLink{{Target: 8, Route: 2}},
	}
	test := newRouteTest(t, fixture, nil)
	exit := test.awaitLink(routeTestUdp(routeTestSource, "203.0.113.9", 443))
	if exit.Target != sidecartest.BridgeFixtureClientId(8) {
		t.Fatalf("exited over %v", exit.Target)
	}
	if _, ok := test.bridge.Route(routeTestTcp(routeTestSource, "203.0.113.9", 25)).(*device.BridgeRejectClient); !ok {
		t.Fatal("TCP/25 rode an exit")
	}
	test.bridge.SetLocalAddresses([]netip.Addr{netip.MustParseAddr("203.0.113.1")})
	if client := test.bridge.Route(routeTestUdp(routeTestSource, "203.0.113.1", 53)); client != nil {
		t.Fatalf("a carve under exits routed to %T", client)
	}
	if status := test.bridge.Status(); status.EgressMode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS {
		t.Fatalf("egress mode %v", status.EgressMode)
	}

	none := routeTestFixture()
	none.Egress = &sidecartest.BridgeRulesFixtureEgress{Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}
	test = newRouteTest(t, none, nil)
	if _, ok := test.bridge.Route(routeTestUdp(routeTestSource, "203.0.113.9", 443)).(*device.BridgeRejectClient); !ok {
		t.Fatal("under none a public destination was not rejected")
	}
}

// An exit gets no packet that is for a group or for every host of the link, and nothing answers one. What else the burst has
// goes on.
func TestBridgeRouteTakesNoExitForWhatIsForManyHosts(t *testing.T) {
	test := newRouteTest(t, routeTestExitsFixture(), nil)
	public := routeTestUdp(routeTestSource, "203.0.113.9", 443)
	exit := test.awaitLink(public)
	many := [][]byte{
		routeTestUdp(routeTestSource, "224.0.0.252", 5355), routeTestUdp(routeTestSource, "224.0.0.251", 5353),
		routeTestUdp(routeTestSource, "239.255.255.250", 1900), routeTestUdp(routeTestSource, "255.255.255.255", 137),
		routeTestIpv6Udp("fe80::1", "ff02::1:3", 5355), routeTestIpv6Udp("fe80::1", "ff02::fb", 5353),
	}
	burst := [][]byte{}
	for _, packet := range append(slices.Clone(many), public) {
		burst = append(burst, connect.MessagePoolCopy(packet))
	}
	test.bridge.RouteBurst(burst, func(client connect.UserNatClient, packets [][]byte) {
		for _, packet := range packets {
			if client == nil {
				t.Errorf("%x takes the default route", packet)
			} else if !client.SendPacket(connect.TransferPath{}, protocol.ProvideMode_Network, packet, time.Second) {
				t.Errorf("%x went nowhere", packet)
			}
		}
	})
	if took := exit.Packets(); len(took) != 1 || !bytes.Equal(took[0], public) {
		t.Errorf("the exit took %x", took)
	}
	if answers := test.takeReceived(); len(answers) != 0 {
		t.Errorf("answered %x", answers)
	}
}

// The status counts the exits the router may pick under the egress spec's exits, the client's egress destination that
// `ur tun` plans default traffic by (QD-1052): each approved exit, none for exits that name none, and none under auto
// or none whatever their rules hold.
func TestBridgeStatusCountsTheExitsItCanUse(t *testing.T) {
	two := routeTestFixture()
	two.Egress = &sidecartest.BridgeRulesFixtureEgress{
		Mode:  bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS,
		Exits: []sidecartest.BridgeRulesFixtureLink{{Target: 8, Route: 2}, {Target: 9, Route: 3}},
	}
	test := newRouteTest(t, two, nil)
	if status := test.bridge.Status(); status.EgressExitCount != 2 {
		t.Fatalf("two exits: %d", status.EgressExitCount)
	}
	empty := routeTestFixture()
	empty.Egress = &sidecartest.BridgeRulesFixtureEgress{Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS}
	test = newRouteTest(t, empty, nil)
	if status := test.bridge.Status(); status.EgressExitCount != 0 || status.EgressMode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS {
		t.Fatalf("exits with none: %d under %v", status.EgressExitCount, status.EgressMode)
	}
	for _, mode := range []bridge.BridgeEgressMode{bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE} {
		other := routeTestFixture()
		other.Egress = &sidecartest.BridgeRulesFixtureEgress{Mode: mode}
		test = newRouteTest(t, other, nil)
		if status := test.bridge.Status(); status.EgressExitCount != 0 {
			t.Fatalf("%v: %d exits", mode, status.EgressExitCount)
		}
	}
}

// The status shows the egress spec's requirement of default egress under exits (QD-1053), which `ur tun` holds the
// person's choice to; a spec without it, and the spec's switch, EgressSpecOff, show none.
func TestBridgeStatusShowsTheDefaultEgressRequirement(t *testing.T) {
	required := routeTestExitsFixture()
	required.Egress.RequireDefaultEgress = true
	test := newRouteTest(t, required, nil)
	if status := test.bridge.Status(); !status.DefaultEgressRequired || status.EgressExitCount != 1 {
		t.Fatalf("required: %+v", status)
	}
	test = newRouteTest(t, routeTestExitsFixture(), nil)
	if status := test.bridge.Status(); status.DefaultEgressRequired {
		t.Fatal("required with no requirement")
	}
	test = newRouteTest(t, required, func(settings *device.BridgeSettings) { settings.EgressSpecOff = true })
	if status := test.bridge.Status(); status.DefaultEgressRequired || status.EgressMode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO {
		t.Fatalf("with the spec off: %+v", status)
	}
}

// Under the egress spec's exits an IPv6 packet goes nowhere and its source hears at once (owner decision 482, QD-970):
// Route hands each one, TCP/25, an ICMPv6 echo and a short one among them, to the client that answers it through the
// rejects, never to an exit's pins, with no allocation; a TCP SYN gets a reset and a UDP datagram or an echo an ICMPv6
// destination unreachable, administratively prohibited (1/1), written into the tun, and a packet too short to answer
// nothing; the status counts each one beside the rejects' own counts, which hold it as sent or unsent. IPv4 under exits
// routes as before, and its TCP/25 reject is the reject client's, counted apart from IPv6's.
func TestBridgeRouteRejectsIpv6UnderExits(t *testing.T) {
	test := newRouteTest(t, routeTestExitsFixture(), nil)
	exit := test.awaitLink(routeTestUdp(routeTestSource, "203.0.113.9", 443))
	ipv6Reject := test.bridge.Ipv6RejectForTest()
	syn := routeTestIpv6Tcp(routeTestIpv6Source, routeTestIpv6Destination, 443)
	smtp := routeTestIpv6Tcp(routeTestIpv6Source, routeTestIpv6Destination, 25)
	datagram := routeTestIpv6Udp(routeTestIpv6Source, routeTestIpv6Destination, 443)
	// an ICMPv6 echo request
	echo := routeTestIpv6Packet(58, routeTestIpv6Source, routeTestIpv6Destination, []byte{128, 0, 0, 0, 0, 1, 0, 1})
	short := []byte{0x60, 0, 0, 0}
	ipv6Packets := [][]byte{syn, smtp, datagram, echo, short}
	for i, packet := range ipv6Packets {
		if client := test.bridge.Route(packet); client != ipv6Reject {
			t.Fatalf("IPv6 packet %d under exits routed to %T, not the IPv6 reject", i, client)
		}
	}
	if allocs := testing.AllocsPerRun(1000, func() { test.bridge.Route(syn) }); allocs != 0 {
		t.Fatalf("%v allocations an IPv6 route", allocs)
	}
	for _, packet := range ipv6Packets {
		if !ipv6Reject.SendPacket(connect.TransferPath{}, protocol.ProvideMode_Network, bytes.Clone(packet), time.Second) {
			t.Fatal("the IPv6 reject refused a packet, leaving it the caller's")
		}
	}
	received := test.takeReceived()
	if len(received) != 4 {
		t.Fatalf("%d rejects written for %d IPv6 packets, want 4", len(received), len(ipv6Packets))
	}
	if !routeTestIpv6Reset(received[0], syn) || !routeTestIpv6Reset(received[1], smtp) {
		t.Fatalf("the SYNs' replies %x and %x are not resets back to their source", received[0], received[1])
	}
	if !routeTestIpv6Prohibited(received[2], datagram) || !routeTestIpv6Prohibited(received[3], echo) {
		t.Fatalf("the datagram's and the echo's replies %x and %x are not ICMPv6 1/1 back to their source",
			received[2], received[3])
	}
	if status := test.bridge.Status(); status.Ipv6RejectedCount != uint64(len(ipv6Packets)) ||
		status.RejectSentCount != 4 || status.RejectUnsentCount != 1 {
		t.Fatalf("%d IPv6 rejected of %d, rejects %d sent and %d unsent", status.Ipv6RejectedCount, len(ipv6Packets),
			status.RejectSentCount, status.RejectUnsentCount)
	}

	// IPv4 under exits: TCP/25 is the reject client's, a reset counted among the rejects alone, and the rest rides the
	// exit
	smtp4 := routeTestTcp(routeTestSource, "203.0.113.9", 25)
	reject, ok := test.bridge.Route(smtp4).(*device.BridgeRejectClient)
	if !ok {
		t.Fatal("IPv4 TCP/25 under exits was not the reject client's")
	}
	reject.SendPacket(connect.TransferPath{}, protocol.ProvideMode_Network, smtp4, time.Second)
	if received := test.takeReceived(); len(received) != 1 || received[0][0]>>4 != 4 || received[0][33]&0x04 == 0 {
		t.Fatalf("IPv4 TCP/25's replies %x", received)
	}
	if client := test.bridge.Route(routeTestUdp(routeTestSource, "203.0.113.9", 443)); client != exit {
		t.Fatalf("IPv4 under exits routed to %T, not the exit", client)
	}
	if status := test.bridge.Status(); status.Ipv6RejectedCount != uint64(len(ipv6Packets)) || status.RejectSentCount != 5 {
		t.Fatalf("after IPv4's reject: %d IPv6 rejected, %d rejects sent", status.Ipv6RejectedCount, status.RejectSentCount)
	}
}

// A burst under exits whose IPv4 and IPv6 packets alternate splits in two (QD-970): the exit takes the IPv4 run and the
// IPv6 reject the IPv6 run, each packet reaching exactly one send and the pool balanced after. No IPv6 packet reaches
// an exit or the overlay, not even one whose bytes where IPv4's destination sits name an overlay host with a link: the
// exit carries IPv4 alone, no other link is built, and every IPv6 packet's source hears a reject.
func TestBridgeRouteBurstUnderExitsKeepsIpv6OffTheExitsAndTheOverlay(t *testing.T) {
	test := newRouteTest(t, routeTestExitsFixture(), nil)
	exit := test.awaitLink(routeTestUdp(routeTestSource, "203.0.113.9", 443))
	ipv6Reject := test.bridge.Ipv6RejectForTest()
	// bytes 16 to 20 of the packet, where an IPv4 packet's destination sits, fall in this source: 100.80.1.4, the host
	// the fixture's first link entry reaches
	overlaySource := "2001:db8::6450:104:0:2"
	takenBefore, returnedBefore, _ := connect.MessagePoolCounts()
	violationsBefore := connect.MessagePoolViolationCount()
	exitBefore := len(exit.Packets())
	ipv6Packets := [][]byte{}
	packets := [][]byte{}
	for i := range 10 {
		packet := routeTestUdp(routeTestSource, "203.0.113.9", uint16(1000+i))
		if i%2 == 1 {
			packet = routeTestIpv6Udp(overlaySource, routeTestIpv6Destination, uint16(1000+i))
			ipv6Packets = append(ipv6Packets, packet)
		}
		pooled := connect.MessagePoolGet(len(packet))
		copy(pooled, packet)
		packets = append(packets, pooled)
	}
	type sent struct {
		client connect.UserNatClient
		count  int
	}
	sends := []sent{}
	test.bridge.RouteBurst(packets, func(client connect.UserNatClient, batch [][]byte) {
		for _, packet := range batch {
			if client == nil || !client.SendPacket(connect.TransferPath{}, protocol.ProvideMode_Network, packet, time.Second) {
				connect.MessagePoolReturn(packet)
			}
		}
		sends = append(sends, sent{client: client, count: len(batch)})
	})
	if len(sends) != 2 || sends[0].client != exit || sends[0].count != 5 || sends[1].client != ipv6Reject || sends[1].count != 5 {
		t.Fatalf("the burst's sends %+v", sends)
	}
	exitPackets := exit.Packets()[exitBefore:]
	if len(exitPackets) != 5 {
		t.Fatalf("the exit took %d of the burst's packets", len(exitPackets))
	}
	for _, packet := range exitPackets {
		if packet[0]>>4 != 4 {
			t.Fatal("an IPv6 packet rode the exit")
		}
	}
	received := test.takeReceived()
	if len(received) != len(ipv6Packets) {
		t.Fatalf("%d rejects written for the burst's %d IPv6 packets", len(received), len(ipv6Packets))
	}
	for i, reply := range received {
		if !routeTestIpv6Prohibited(reply, ipv6Packets[i]) {
			t.Fatalf("reply %d %x is not ICMPv6 1/1 back to its source", i, reply)
		}
	}
	if status := test.bridge.Status(); status.Ipv6RejectedCount != uint64(len(ipv6Packets)) ||
		status.RejectSentCount != uint64(len(ipv6Packets)) || status.RejectUnsentCount != 0 {
		t.Fatalf("after the burst: %d IPv6 rejected, rejects %d sent and %d unsent", status.Ipv6RejectedCount,
			status.RejectSentCount, status.RejectUnsentCount)
	}
	takenAfter, returnedAfter, _ := connect.MessagePoolCounts()
	if takenAfter-takenBefore != returnedAfter-returnedBefore {
		t.Fatalf("pool: %d taken, %d returned", takenAfter-takenBefore, returnedAfter-returnedBefore)
	}
	if connect.MessagePoolViolationCount() != violationsBefore {
		t.Fatal("a pool buffer was returned twice")
	}
	if builds := test.host.Builds(); len(builds) != 1 || test.host.BuildCount(sidecartest.BridgeFixtureClientId(8)) != 1 {
		t.Fatalf("links built %v, want the exit's alone", builds)
	}
}

// Past its source's bucket an IPv6 packet under exits is dropped and counted (QD-970): §17.5's 40 at once and 20 a
// second after, per source, another IPv6 source's bucket its own; every packet counts as IPv6 rejected, and each
// reject held back counts unsent.
func TestBridgeRouteDropsIpv6UnderExitsPastItsBucket(t *testing.T) {
	test := newRouteTest(t, routeTestExitsFixture(), nil)
	ipv6Reject := test.bridge.Ipv6RejectForTest()
	send := func(source string, count int) {
		for range count {
			packet := routeTestIpv6Tcp(source, routeTestIpv6Destination, 443)
			client := test.bridge.Route(packet)
			if client != ipv6Reject {
				t.Fatalf("IPv6 under exits routed to %T, not the IPv6 reject", client)
			}
			client.SendPacket(connect.TransferPath{}, protocol.ProvideMode_Network, packet, time.Second)
		}
	}
	check := func(when string, wantWritten int, wantRejected uint64, wantSent uint64, wantUnsent uint64) {
		t.Helper()
		if written := test.takeReceived(); len(written) != wantWritten {
			t.Fatalf("%s: %d rejects written, want %d", when, len(written), wantWritten)
		}
		status := test.bridge.Status()
		if status.Ipv6RejectedCount != wantRejected || status.RejectSentCount != wantSent ||
			status.RejectUnsentCount != wantUnsent {
			t.Fatalf("%s: %d IPv6 rejected, rejects %d sent and %d unsent; want %d, %d and %d", when,
				status.Ipv6RejectedCount, status.RejectSentCount, status.RejectUnsentCount, wantRejected, wantSent, wantUnsent)
		}
	}
	send(routeTestIpv6Source, 50)
	check("a burst of 50", 40, 50, 40, 10)
	send("2001:db8::3", 50)
	check("another source's 50", 40, 100, 80, 20)
	test.clock.Advance(time.Second)
	send(routeTestIpv6Source, 50)
	check("50 a second later", 20, 150, 100, 50)
}

// The IPv6 reject's bucket is the reject client's, on the bridge's settings: a bucket of 3 and 1 a second answers 3 at
// once and 1 a second after, the rest dropped and counted.
func TestBridgeRouteRejectsIpv6UnderExitsByTheBucketsSettings(t *testing.T) {
	test := newRouteTest(t, routeTestExitsFixture(), func(settings *device.BridgeSettings) {
		settings.RejectBurst = 3
		settings.RejectPerSecond = 1
	})
	ipv6Reject := test.bridge.Ipv6RejectForTest()
	send := func(count int) {
		for range count {
			ipv6Reject.SendPacket(connect.TransferPath{}, protocol.ProvideMode_Network,
				routeTestIpv6Udp(routeTestIpv6Source, routeTestIpv6Destination, 443), time.Second)
		}
	}
	send(10)
	if written := test.takeReceived(); len(written) != 3 {
		t.Fatalf("%d rejects at once, want the bucket's 3", len(written))
	}
	test.clock.Advance(time.Second)
	send(10)
	if written := test.takeReceived(); len(written) != 1 {
		t.Fatalf("%d rejects a second later, want 1", len(written))
	}
	if status := test.bridge.Status(); status.Ipv6RejectedCount != 20 || status.RejectSentCount != 4 ||
		status.RejectUnsentCount != 16 {
		t.Fatalf("%d IPv6 rejected, rejects %d sent and %d unsent", status.Ipv6RejectedCount, status.RejectSentCount,
			status.RejectUnsentCount)
	}
}

// Off exits the bridge counts no IPv6 under exits and IPv4 routes as before: under auto IPv6 keeps today's route, and
// under none it is rejected by the reject client, as every packet the default route takes is.
func TestBridgeRouteLeavesIpv6ToTheEgressSpecOffExits(t *testing.T) {
	test := newRouteTest(t, routeTestFixture(), nil)
	if client := test.bridge.Route(routeTestIpv6Tcp(routeTestIpv6Source, routeTestIpv6Destination, 443)); client != nil {
		t.Fatalf("under auto IPv6 routed to %T", client)
	}
	if client := test.bridge.Route(routeTestUdp(routeTestSource, "203.0.113.9", 443)); client != nil {
		t.Fatalf("under auto IPv4 routed to %T", client)
	}
	none := routeTestFixture()
	none.Egress = &sidecartest.BridgeRulesFixtureEgress{Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}
	test = newRouteTest(t, none, nil)
	packet := routeTestIpv6Tcp(routeTestIpv6Source, routeTestIpv6Destination, 443)
	reject, ok := test.bridge.Route(packet).(*device.BridgeRejectClient)
	if !ok {
		t.Fatal("under none IPv6 was not the reject client's")
	}
	reject.SendPacket(connect.TransferPath{}, protocol.ProvideMode_Network, packet, time.Second)
	received := test.takeReceived()
	if len(received) != 1 || !routeTestIpv6Reset(received[0], packet) {
		t.Fatalf("under none %d rejects written", len(received))
	}
	if status := test.bridge.Status(); status.Ipv6RejectedCount != 0 || status.RejectSentCount != 1 {
		t.Fatalf("off exits %d IPv6 counted under exits, %d rejects sent", status.Ipv6RejectedCount, status.RejectSentCount)
	}
}

// With LinkCountMax 0 a link entry answers with a reject, failing closed.
func TestBridgeRouteRejectsWhereNoLinkCanBeBuilt(t *testing.T) {
	test := newRouteTest(t, routeTestFixture(), func(settings *device.BridgeSettings) {
		settings.LinkCountMax = 0
	})
	if _, ok := test.bridge.Route(routeTestUdp(routeTestSource, "100.80.1.4", 9)).(*device.BridgeRejectClient); !ok {
		t.Fatal("a link entry with links off was not rejected")
	}
}

// A burst splits by route keeping each route's packets in order, routes in the order they first appear; a burst all of
// one route passes as the same slice; and each packet reaches exactly one send, the pool balanced after.
func TestBridgeRouteBurstKeepsOrderAndOwnership(t *testing.T) {
	test := newRouteTest(t, routeTestFixture(), nil)
	link := test.awaitLink(routeTestUdp(routeTestSource, "100.80.1.4", 9))
	takenBefore, returnedBefore, _ := connect.MessagePoolCounts()
	violationsBefore := connect.MessagePoolViolationCount()
	pooled := func(packet []byte) []byte {
		copied := connect.MessagePoolGet(len(packet))
		copy(copied, packet)
		return copied
	}
	packets := [][]byte{}
	for i := range 70 {
		switch i % 3 {
		case 0:
			packets = append(packets, pooled(routeTestUdp(routeTestSource, "100.80.1.4", uint16(1000+i))))
		case 1:
			packets = append(packets, pooled(routeTestUdp(routeTestSource, "203.0.113.9", uint16(1000+i))))
		default:
			packets = append(packets, pooled(routeTestUdp(routeTestSource, "100.80.9.9", uint16(1000+i))))
		}
	}
	type sent struct {
		client connect.UserNatClient
		ports  []uint16
	}
	sends := []sent{}
	test.bridge.RouteBurst(packets, func(client connect.UserNatClient, batch [][]byte) {
		ports := []uint16{}
		for _, packet := range batch {
			ports = append(ports, binary.BigEndian.Uint16(packet[22:24]))
			if client == nil {
				connect.MessagePoolReturn(packet)
			} else if !client.SendPacket(connect.TransferPath{}, protocol.ProvideMode_Network, packet, time.Second) {
				connect.MessagePoolReturn(packet)
			}
		}
		sends = append(sends, sent{client: client, ports: ports})
	})
	// 64 then 6: each split sends the link's, the default's and the rejects' in that order
	if len(sends) != 6 {
		t.Fatalf("%d sends, want 6", len(sends))
	}
	for i, send := range sends {
		for j := 1; j < len(send.ports); j += 1 {
			if send.ports[j] <= send.ports[j-1] {
				t.Fatalf("send %d out of order: %v", i, send.ports)
			}
		}
	}
	if sends[0].client != link || sends[1].client != nil {
		t.Fatalf("first split sent to %T then %T", sends[0].client, sends[1].client)
	}
	if _, ok := sends[2].client.(*device.BridgeRejectClient); !ok {
		t.Fatalf("third send went to %T", sends[2].client)
	}
	takenAfter, returnedAfter, _ := connect.MessagePoolCounts()
	if takenAfter-takenBefore != returnedAfter-returnedBefore {
		t.Fatalf("pool: %d taken, %d returned", takenAfter-takenBefore, returnedAfter-returnedBefore)
	}
	if connect.MessagePoolViolationCount() != violationsBefore {
		t.Fatal("a pool buffer was returned twice")
	}

	defaults := [][]byte{}
	for i := range 130 {
		defaults = append(defaults, routeTestUdp(routeTestSource, "203.0.113.9", uint16(i)))
	}
	sendCount := 0
	test.bridge.RouteBurst(defaults, func(client connect.UserNatClient, batch [][]byte) {
		sendCount += 1
		if client != nil || len(batch) != len(defaults) || &batch[0] != &defaults[0] {
			t.Fatalf("an all-default burst was split: %T, %d packets", client, len(batch))
		}
	})
	if sendCount != 1 {
		t.Fatalf("%d sends of an all-default burst", sendCount)
	}
}

// Route allocates nothing: on a default packet, on a link and on a pin hit.
func TestBridgeRouteAllocatesNothing(t *testing.T) {
	test := newRouteTest(t, routeTestFixture(), nil)
	single := routeTestUdp(routeTestSource, "100.80.1.4", 9)
	test.awaitLink(single)
	pinned := routeTestUdp(routeTestSource, "100.80.1.5", 9)
	test.awaitLink(pinned)
	for name, packet := range map[string][]byte{
		"default": routeTestUdp(routeTestSource, "203.0.113.9", 9),
		"link":    single,
		"pin hit": pinned,
	} {
		if allocs := testing.AllocsPerRun(1000, func() { test.bridge.Route(packet) }); allocs != 0 {
			t.Fatalf("%s: %v allocations a route", name, allocs)
		}
	}
}

// A link entry to an app host carries the client key the rules pin (BridgeRuleLink.target_client_public_key) into
// its link, which is then built with no binding fetched (§17.9's target row; owner decision 197).
func TestBridgeRouteBuildsAnAppHostsLinkFromThePinnedClientKey(t *testing.T) {
	fixture := routeTestFixture()
	fixture.Entries[2].Links[0].HostClientKey = linkTestClientKey(4).Public().(ed25519.PublicKey)
	var fetchCount atomic.Int64
	test := newRouteTest(t, fixture, func(settings *device.BridgeSettings) {
		settings.LinkTargetKey = func(ctx context.Context, targetSidecarId connect.Id, targetClientId connect.Id) ([]byte, error) {
			fetchCount.Add(1)
			return nil, errors.New("an app host's binding is never fetched")
		}
	})
	packet := routeTestUdp(routeTestSource, "100.80.1.4", 9)
	if client := test.bridge.Route(packet); !routeTestRefuses(client) {
		t.Fatalf("the first packet routed to %T, not a refusal", client)
	}
	link := test.awaitLink(packet)
	if link.Target != sidecartest.BridgeFixtureClientId(4) {
		t.Fatalf("carried to %v", link.Target)
	}
	if fetchCount.Load() != 0 {
		t.Fatalf("%d bindings fetched for an app host", fetchCount.Load())
	}
}
