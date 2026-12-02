//go:build !sidecar_http && !ios_extension && !js

// M13a's exit for listeners (LSTN-M13-16; DESIGN-COMPUTE §26.7, §18's Listeners row, §19.1's M13a exit) on sidecartest's
// BridgeNet: a real compile, device.Bridge and NAT, a window client of the source's dialing the host's overlay
// address, and a real listeners component beside the host's bridge (sidecartest.ListenersNet), each case a test of its
// own:
//
//   - no document: the person's other device reaches a socket by DESIGN's allow-all, at rule 3's 127.0.0.1, listed or
//     not;
//   - a Team's document with the listeners rule: another member's device reaches a listed socket only once the host's
//     write lists it, its connection dialed at the host's non-loopback address, never 127.0.0.1; a hide takes it out of
//     the file and the hook at once and refuses the next flow, as a closed socket does before the next publish;
//   - a hide ends the live flows the rule admitted, held for lstn-m13-12-listener-close-moves-no-generation;
//   - a shared port is listed shared, never in the hook, and refused;
//   - rule 0's listener is never opened by the rule, listed or not;
//   - each viewer's badge agrees with the host's hook.

package sidecar_test

import (
	"net/netip"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A Team's document that carries the listeners rule alone: every member's device dials every host's listed entries.
const testListenersNetPolicy = `{"grants": [{"src": ["autogroup:member"], "dst": ["listener:*"], "allow": ["dial"]}]}`

// The address the host's NAT dials a listeners flow at: its one non-loopback local address (sidecartest.ListenersNet).
var testListenersNetLocalAddress = netip.MustParseAddr("192.0.2.80")

// The world: a host at an overlay address and the listeners beside it.
type testListenersNetWorld struct {
	t         *testing.T
	bridgeNet *sidecartest.BridgeNet
	listeners *sidecartest.ListenersNet
	host      *sidecartest.BridgeNetHost
	// the source port of the next SYN, each its own flow
	sourcePort uint16
}

func newTestListenersNetWorld(t *testing.T) (*testListenersNetWorld, *sidecartest.BridgeNetDevice) {
	t.Helper()
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	bridgeNet := sidecartest.NewBridgeNet(t, net, nil)
	t.Cleanup(bridgeNet.Close)
	hostDevice := bridgeNet.AddDevice("host")
	return &testListenersNetWorld{t: t, bridgeNet: bridgeNet, listeners: sidecartest.NewListenersNet(bridgeNet), sourcePort: 41000}, hostDevice
}

// The host started, its listeners bound over sockets.
func (self *testListenersNetWorld) start(hostDevice *sidecartest.BridgeNetDevice, sockets ...*sidecar.ListenersSocket) *sidecartest.ListenersNetHost {
	self.t.Helper()
	self.host = self.bridgeNet.StartHost(hostDevice, &sidecartest.BridgeNetHostSettings{Address: netip.MustParseAddr("100.80.7.20")})
	self.t.Cleanup(self.host.Close)
	listenersHost := self.listeners.StartHost(self.host, sockets...)
	self.t.Cleanup(listenersHost.Close)
	return listenersHost
}

// A SYN from window to the host's port, a flow of its own, and the hook's decision of it.
func (self *testListenersNetWorld) decide(window *sidecartest.BridgeNetWindow, port uint16) *sidecartest.BridgeNetDecision {
	self.t.Helper()
	before := len(self.host.Decisions(window.Client.ClientId))
	self.sourcePort += 1
	if err := window.SendSynFrom(self.sourcePort, netip.AddrPortFrom(self.host.Address, port)); err != nil {
		self.t.Fatal(err)
	}
	decisions := self.host.WaitDecisionCount(window.Client.ClientId, before+1)
	return decisions[len(decisions)-1]
}

// A live connection from window to the host's port, which the host's NAT dialed at its non-loopback address, never at
// 127.0.0.1.
func (self *testListenersNetWorld) connect(window *sidecartest.BridgeNetWindow, port uint16) {
	self.t.Helper()
	conn, err := window.DialTcp(netip.AddrPortFrom(self.host.Address, port))
	if err != nil {
		self.t.Fatalf("a connection under the listeners rule: %v", err)
	}
	self.t.Cleanup(func() { conn.Close() })
	listenerDial := netip.AddrPortFrom(testListenersNetLocalAddress, port).String()
	if !self.host.WaitDials(func(dials []sidecartest.BridgeNetDial) bool {
		return testListenersNetOpenDial(dials, listenerDial)
	}) {
		self.t.Fatalf("the NAT never reached the service at %s: %+v", listenerDial, self.host.Dials())
	}
	loopback := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String()
	for _, dial := range self.host.Dials() {
		if dial.Address == loopback {
			self.t.Fatalf("a listeners flow reached 127.0.0.1: %+v", dial)
		}
	}
}

// A dial to address that connected and stands open.
func testListenersNetOpenDial(dials []sidecartest.BridgeNetDial, address string) bool {
	for _, dial := range dials {
		if dial.Address == address && dial.Connected && !dial.Closed {
			return true
		}
	}
	return false
}

// The host's listed set holds port, TCP.
func testListenersNetHolds(port uint16) func(ports []device.BridgeListedPort) bool {
	return func(ports []device.BridgeListedPort) bool {
		for _, listed := range ports {
			if listed.Protocol == 6 && listed.Port == port {
				return true
			}
		}
		return false
	}
}

// The host's listed set lacks port, TCP.
func testListenersNetLacks(port uint16) func(ports []device.BridgeListedPort) bool {
	holds := testListenersNetHolds(port)
	return func(ports []device.BridgeListedPort) bool { return !holds(ports) }
}

// No document: the person's other device reaches a socket by DESIGN's allow-all, mapped to 127.0.0.1 as rule 3 maps it
// (the listeners rule's delivery is for the flows it admits alone), whether the host lists it yet or not.
func TestListenersNetNoDocumentReachesByAllowAll(t *testing.T) {
	world, hostDevice := newTestListenersNetWorld(t)
	phone := world.bridgeNet.AddDevice("phone")
	listenersHost := world.start(hostDevice)
	port := world.host.Upstream.TcpPort()
	listenersHost.SetSockets(sidecartest.ListenersNetSocket(port, "postgres"))
	window := world.bridgeNet.OpenWindow("phone window", phone, world.host, nil)
	t.Cleanup(window.Close)
	decision := world.decide(window, port)
	if !decision.Opens() || decision.Target.Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("the allow-all flow: %+v", decision)
	}
}

// A Team's document carrying the listeners rule: another member's device reaches a socket the host lists, only once the
// write that lists it has landed, its connection dialed at the host's non-loopback address and never 127.0.0.1; a hide
// takes the entry out of the file and the port out of the hook at once and refuses the next flow; a socket that closes
// leaves the hook before the next publish.
func TestListenersNetTeamDocumentReachesAListedSocketByTheListenersRule(t *testing.T) {
	world, hostDevice := newTestListenersNetWorld(t)
	desktop := world.listeners.AddMemberDevice("desktop")
	world.listeners.TurnOnListeners()
	world.bridgeNet.SaveAclPolicy(testListenersNetPolicy)
	listenersHost := world.start(hostDevice)
	port := world.host.Upstream.TcpPort()
	listenersHost.SetSockets(sidecartest.ListenersNetSocket(port, "postgres"))
	window := world.bridgeNet.OpenWindow("desktop window", desktop, world.host, nil)
	t.Cleanup(window.Close)

	// listed in the next file, but not written yet: the hook holds nothing
	if testListenersNetHolds(port)(listenersHost.Listed()) {
		t.Fatal("the hook holds a port no written file lists")
	}
	if decision := world.decide(window, port); decision.Opens() {
		t.Fatalf("a flow before the write: %+v", decision)
	}
	file := listenersHost.Publish()
	if len(file.GetEntries()) != 1 || file.GetEntries()[0].GetPort() != uint32(port) {
		t.Fatalf("the write %v", file)
	}
	if !listenersHost.WaitListed(testListenersNetHolds(port)) {
		t.Fatalf("the write's addition never reached the hook: %v", listenersHost.Listed())
	}
	decision := world.decide(window, port)
	if !decision.Opens() || decision.Target.Addr() != testListenersNetLocalAddress {
		t.Fatalf("the listeners rule's flow: %+v", decision)
	}
	world.connect(window, port)

	// a hide: out of the hook at once, the next flow refused
	if err := listenersHost.Component.Hide(protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, port); err != nil {
		t.Fatal(err)
	}
	list := listenersHost.Sync()
	for _, entry := range list.File.GetEntries() {
		if entry.GetPort() == uint32(port) {
			t.Fatalf("the hidden entry is in the file: %v", entry)
		}
	}
	if !listenersHost.WaitListed(testListenersNetLacks(port)) {
		t.Fatal("the hook holds a hidden port")
	}
	if decision := world.decide(window, port); decision.Opens() {
		t.Fatalf("a flow to a hidden port: %+v", decision)
	}
	if err := listenersHost.Component.Unhide(sidecar.SidecarActConfirmed, false, protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, port); err != nil {
		t.Fatal(err)
	}
	listenersHost.Publish()
	if !listenersHost.WaitListed(testListenersNetHolds(port)) {
		t.Fatal("the unhide's write did not list the port again")
	}
	// a closed socket leaves the hook before any publish
	listenersHost.SetSockets()
	if !listenersHost.WaitListed(testListenersNetLacks(port)) {
		t.Fatal("a closed socket's port stayed in the hook")
	}
	if decision := world.decide(window, port); decision.Opens() {
		t.Fatalf("a flow to a closed socket's port: %+v", decision)
	}
}

// A hide ends the live connections the listeners rule admitted to the port, those alone (§26.7: "a hide or a removal,
// swapped in first, closes those flows alone, as a revocation does").
func TestListenersNetHideClosesTheLiveFlow(t *testing.T) {
	t.Skip("held for lstn-m13-12-listener-close-moves-no-generation: device's listener close moves no policy generation, so connect's CloseFlows keeps the flow")
	world, hostDevice := newTestListenersNetWorld(t)
	desktop := world.listeners.AddMemberDevice("desktop")
	world.listeners.TurnOnListeners()
	world.bridgeNet.SaveAclPolicy(testListenersNetPolicy)
	listenersHost := world.start(hostDevice)
	port := world.host.Upstream.TcpPort()
	listenersHost.SetSockets(sidecartest.ListenersNetSocket(port, "postgres"))
	window := world.bridgeNet.OpenWindow("desktop window", desktop, world.host, nil)
	t.Cleanup(window.Close)
	listenersHost.Publish()
	if !listenersHost.WaitListed(testListenersNetHolds(port)) {
		t.Fatalf("the write's addition never reached the hook: %v", listenersHost.Listed())
	}
	world.connect(window, port)

	if err := listenersHost.Component.Hide(protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, port); err != nil {
		t.Fatal(err)
	}
	listenersHost.Sync()
	listenerDial := netip.AddrPortFrom(testListenersNetLocalAddress, port).String()
	if !world.host.WaitDials(func(dials []sidecartest.BridgeNetDial) bool { return !testListenersNetOpenDial(dials, listenerDial) }) {
		t.Fatalf("the hide left a listeners flow open: %+v", world.host.Dials())
	}
}

// A shared port: a second socket binds the port on loopback, so the host lists the wildcard socket shared, never in the
// hook, and the listeners rule refuses its flows (§26.7); an unshared socket beside it is listed.
func TestListenersNetSharedPortRefused(t *testing.T) {
	world, hostDevice := newTestListenersNetWorld(t)
	desktop := world.listeners.AddMemberDevice("desktop")
	world.listeners.TurnOnListeners()
	world.bridgeNet.SaveAclPolicy(testListenersNetPolicy)
	listenersHost := world.start(hostDevice)
	port := world.host.Upstream.TcpPort()
	// below the ephemeral range the upstream's and the daemon's ports are drawn from, so neither is it
	other := uint16(8080)
	narrower := sidecartest.ListenersNetSocket(port, "redis")
	narrower.Bind = netip.MustParseAddr("127.0.0.1")
	narrower.Inode = uint64(port) + 100000
	listenersHost.SetSockets(sidecartest.ListenersNetSocket(port, "postgres"), narrower, sidecartest.ListenersNetSocket(other, "node"))
	file := listenersHost.Publish()
	shared := false
	for _, entry := range file.GetEntries() {
		if entry.GetPort() == uint32(port) && entry.GetBind() == "0.0.0.0" {
			shared = entry.GetShared()
		}
	}
	if !shared {
		t.Fatalf("the write lists port %d unshared: %v", port, file)
	}
	// the write's set has reached the hook once its unshared port has
	if !listenersHost.WaitListed(testListenersNetHolds(other)) {
		t.Fatalf("the write's addition never reached the hook: %v", listenersHost.Listed())
	}
	if testListenersNetHolds(port)(listenersHost.Listed()) {
		t.Fatalf("the hook holds a shared port: %v", listenersHost.Listed())
	}
	window := world.bridgeNet.OpenWindow("desktop window", desktop, world.host, nil)
	t.Cleanup(window.Close)
	if decision := world.decide(window, port); decision.Opens() {
		t.Fatalf("a flow to a shared port: %+v", decision)
	}
}

// Rule 0: a socket on the daemon's own listener's port is never listed to the network, and the rule never opens it.
func TestListenersNetNeverOpensTheDaemonsOwnListener(t *testing.T) {
	world, hostDevice := newTestListenersNetWorld(t)
	desktop := world.listeners.AddMemberDevice("desktop")
	world.listeners.TurnOnListeners()
	world.bridgeNet.SaveAclPolicy(testListenersNetPolicy)
	listenersHost := world.start(hostDevice)
	daemonPort := uint16(world.host.Daemon.Addr().(interface{ AddrPort() netip.AddrPort }).AddrPort().Port())
	listenersHost.SetSockets(sidecartest.ListenersNetSocket(daemonPort, "ur"))
	file := listenersHost.Publish()
	for _, entry := range file.GetEntries() {
		if entry.GetPort() == uint32(daemonPort) {
			t.Fatalf("the daemon's listener is listed: %v", entry)
		}
	}
	window := world.bridgeNet.OpenWindow("desktop window", desktop, world.host, nil)
	t.Cleanup(window.Close)
	if decision := world.decide(window, daemonPort); decision.Opens() {
		t.Fatalf("a flow to the daemon's listener: %+v", decision)
	}
}

// Each viewer's badge, device's own evaluation over the host's state, agrees with the host's hook: another member's
// device and the host person's other device under the listeners rule, for a listed port and one not listed.
func TestListenersNetBadgeAgreesWithTheHook(t *testing.T) {
	world, hostDevice := newTestListenersNetWorld(t)
	desktop := world.listeners.AddMemberDevice("desktop")
	phone := world.bridgeNet.AddDevice("phone")
	world.listeners.TurnOnListeners()
	world.bridgeNet.SaveAclPolicy(testListenersNetPolicy)
	listenersHost := world.start(hostDevice)
	port := world.host.Upstream.TcpPort()
	listenersHost.SetSockets(sidecartest.ListenersNetSocket(port, "postgres"))
	listenersHost.Publish()
	if !listenersHost.WaitListed(testListenersNetHolds(port)) {
		t.Fatal("the write's addition never reached the hook")
	}
	listed := listenersHost.Listed()
	for _, viewer := range []*sidecartest.BridgeNetDevice{desktop, phone} {
		window := world.bridgeNet.OpenWindow(viewer.Name+" window", viewer, world.host, nil)
		t.Cleanup(window.Close)
		for _, asked := range []uint16{port, 8080} {
			badge := device.BridgeListenerReach(world.host.State(), listed, connect.Id(viewer.SidecarId()), 6, asked, world.bridgeNet.Net().Clock().Now(), nil)
			decision := world.decide(window, asked)
			reachable := badge.Verdict != device.BridgeListenerReachBlocked && badge.Verdict != device.BridgeListenerReachShared
			if reachable != decision.Opens() {
				t.Errorf("%s at %d: the badge %v, the hook %+v", viewer.Name, asked, badge.Verdict, decision)
			}
		}
	}
}
