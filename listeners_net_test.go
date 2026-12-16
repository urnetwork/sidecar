//go:build !sidecar_http && !ios_extension && !js

// M13a's exit for listeners (LSTN-M13-16; DESIGN-COMPUTE §26.7, §18's Listeners row, §19.1's M13a exit) on sidecartest's
// BridgeNet: a real compile, device.Bridge and NAT, a window client of the source's dialing the host's overlay
// address, and a real listeners component beside the host's bridge (sidecartest.ListenersNet), each case a test of its
// own:
//
//   - no document: the person's other device reaches a socket by DESIGN's allow-all, at rule 3's 127.0.0.1, listed or
//     not;
//   - the implicit document: a tagged server reaches a listed socket only once the network's acknowledgment of
//     listeners:publish stands, the feature's upgrade alone opening nothing, and its badge says which, its tag's owner
//     the stand-in's; on ACL's own compile the same server's tag has no owner, and its admission is refused;
//   - Team's starting document: another member's device reaches a listed socket only once the host's write lists it,
//     its connection dialed at the host's non-loopback address, never 127.0.0.1; a hide takes it out of the file and
//     the hook at once and refuses the next flow, as a closed socket does before the next publish;
//   - a hidden entry still reached by an admin's rule naming its host and port, at rule 3's 127.0.0.1, while the
//     listeners rule's source is refused;
//   - a hide, a device's hide or a closed socket ends the live flows the rule admitted, those alone: a connection an
//     admin's rule admits to the port stays open and carries on, and one the rule delivered through ur tun ends too;
//   - a shared port is listed shared, never in the hook, and refused;
//   - rule 0's listener and a forward are never opened by the rule, listed or not;
//   - each viewer's badge, its own ListenersViewer's over the host's rules as it compiles them, agrees with the host's
//     hook over the matrix of viewers, hosts and entries, under the rule for every member and narrowed by source, host
//     and port;
//   - with ur tun's writer installed, a flow the rule admits is delivered into the host's tun at its overlay address,
//     its connection opening over the delivery, and nothing is dialed, 127.0.0.1 least of all.

package sidecar_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A Team's document that carries the listeners rule alone: every member's device dials every host's listed entries.
const testListenersNetPolicy = `{"grants": [{"src": ["autogroup:member"], "dst": ["listener:*"], "allow": ["dial"]}]}`

// The same, and an admin's rule naming host and port: source dials it there.
func testListenersNetPolicyNaming(source *sidecartest.BridgeNetDevice, host *sidecartest.BridgeNetDevice, port uint16) string {
	return fmt.Sprintf(`{"grants": [
		{"src": ["autogroup:member"], "dst": ["listener:*"], "allow": ["dial"]},
		{"src": ["sidecar:%s"], "dst": ["sidecar:%s"], "allow": ["dial"], "ip": ["tcp:%d"]}]}`,
		source.SidecarId(), host.SidecarId(), port)
}

// The address the host's NAT dials a listeners flow at: its one non-loopback local address (sidecartest.ListenersNet).
var testListenersNetLocalAddress = netip.MustParseAddr("192.0.2.80")

// The hosts' overlay addresses, in BridgeNet's block.
var (
	testListenersNetHostAddress   = netip.MustParseAddr("100.80.7.20")
	testListenersNetServerAddress = netip.MustParseAddr("100.80.7.21")
)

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

// The host started at testListenersNetHostAddress, its listeners bound over sockets.
func (self *testListenersNetWorld) start(hostDevice *sidecartest.BridgeNetDevice, sockets ...*sidecar.ListenersSocket) *sidecartest.ListenersNetHost {
	self.t.Helper()
	host, listenersHost := self.startAt(hostDevice, testListenersNetHostAddress, sockets...)
	self.host = host
	return listenersHost
}

// A host started at address, its compile reading the world's acknowledgment for the network, its listeners bound over
// sockets.
func (self *testListenersNetWorld) startAt(hostDevice *sidecartest.BridgeNetDevice, address netip.Addr, sockets ...*sidecar.ListenersSocket) (*sidecartest.BridgeNetHost, *sidecartest.ListenersNetHost) {
	self.t.Helper()
	host := self.bridgeNet.StartHost(hostDevice, self.listeners.HostSettings(address))
	self.t.Cleanup(host.Close)
	listenersHost := self.listeners.StartHost(host, sockets...)
	self.t.Cleanup(listenersHost.Close)
	return host, listenersHost
}

// A window of subject's to host, closed with the test.
func (self *testListenersNetWorld) window(subject *sidecartest.BridgeNetDevice, host *sidecartest.BridgeNetHost) *sidecartest.BridgeNetWindow {
	self.t.Helper()
	window := self.bridgeNet.OpenWindow(subject.Name+" to "+host.Device.Name, subject, host, nil)
	self.t.Cleanup(window.Close)
	return window
}

// A SYN from window to its host's port, a flow of its own, and the hook's decision of it.
func (self *testListenersNetWorld) decide(window *sidecartest.BridgeNetWindow, port uint16) *sidecartest.BridgeNetDecision {
	self.t.Helper()
	host := window.Host
	before := len(host.Decisions(window.Client.ClientId))
	self.sourcePort += 1
	if err := window.SendSynFrom(self.sourcePort, netip.AddrPortFrom(host.Address, port)); err != nil {
		self.t.Fatal(err)
	}
	decisions := host.WaitDecisionCount(window.Client.ClientId, before+1)
	return decisions[len(decisions)-1]
}

// A live connection from window to its host's port, which the host's NAT dialed at its non-loopback address, never at
// 127.0.0.1, closed with the test.
func (self *testListenersNetWorld) connect(window *sidecartest.BridgeNetWindow, port uint16) net.Conn {
	self.t.Helper()
	conn := self.connectAt(window, port, testListenersNetLocalAddress)
	loopback := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String()
	for _, dial := range window.Host.Dials() {
		if dial.Address == loopback {
			self.t.Fatalf("a listeners flow reached 127.0.0.1: %+v", dial)
		}
	}
	return conn
}

// A live connection from window to its host's port, which the host's NAT dialed at address, closed with the test.
func (self *testListenersNetWorld) connectAt(window *sidecartest.BridgeNetWindow, port uint16, address netip.Addr) net.Conn {
	self.t.Helper()
	conn, err := window.DialTcp(netip.AddrPortFrom(window.Host.Address, port))
	if err != nil {
		self.t.Fatalf("a connection to %d: %v", port, err)
	}
	self.t.Cleanup(func() { conn.Close() })
	dialed := netip.AddrPortFrom(address, port).String()
	if !window.Host.WaitDials(func(dials []sidecartest.BridgeNetDial) bool {
		return testListenersNetOpenDial(dials, dialed)
	}) {
		self.t.Fatalf("the NAT never reached the service at %s: %+v", dialed, window.Host.Dials())
	}
	return conn
}

// Fails unless the host ended conn, its source answered a reset: a read that fails, neither at the wait's bound, which
// a connection that lives on runs into and the window's stack reports as a timeout of its own, nor at an orderly end.
func (self *testListenersNetWorld) expectReset(conn net.Conn) {
	self.t.Helper()
	conn.SetReadDeadline(time.Now().Add(self.bridgeNet.Settings().WaitTimeout))
	n, err := conn.Read(make([]byte, 1))
	var netErr net.Error
	if err == nil || n != 0 || errors.Is(err, io.EOF) || (errors.As(err, &netErr) && netErr.Timeout()) {
		self.t.Fatalf("the source's end read %d bytes and %v, want a reset", n, err)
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

// The host publishes and its write's additions reach its hook, port among them.
func testListenersNetPublish(t *testing.T, listenersHost *sidecartest.ListenersNetHost, port uint16) *protocol.ListenersFile {
	t.Helper()
	file := listenersHost.Publish()
	if !listenersHost.WaitListed(testListenersNetHolds(port)) {
		t.Fatalf("the write's addition never reached the hook: %v", listenersHost.Listed())
	}
	return file
}

// The file's entry at port, nil for none.
func testListenersNetEntry(file *protocol.ListenersFile, port uint16) *protocol.ListenersEntry {
	for _, entry := range file.GetEntries() {
		if entry.GetPort() == uint32(port) {
			return entry
		}
	}
	return nil
}

// No document: the person's other device reaches a socket by DESIGN's allow-all, mapped to 127.0.0.1 as rule 3 maps it
// (the listeners rule's delivery is for the flows it admits alone), whether the host lists it yet or not.
func TestListenersNetNoDocumentReachesByAllowAll(t *testing.T) {
	world, hostDevice := newTestListenersNetWorld(t)
	phone := world.bridgeNet.AddDevice("phone")
	listenersHost := world.start(hostDevice)
	port := world.host.Upstream.TcpPort()
	listenersHost.SetSockets(sidecartest.ListenersNetSocket(port, "postgres"))
	window := world.window(phone, world.host)
	decision := world.decide(window, port)
	if !decision.Opens() || decision.Target.Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("the allow-all flow: %+v", decision)
	}
}

// The implicit document (§26.7's table, Q-LSTN-2, Q-LSTN-8, Q-LSTN-9): a tagged server reaches the person's listed
// socket only once the network's acknowledgment of listeners:publish stands. Before the feature no rule names a tagged
// source; the feature's upgrade alone compiles the implicit rule into every reader's rows, which the host's hook holds
// to the acknowledgment, so it opens nothing, and the server's own viewer shows the entry blocked for that
// acknowledgment; once the Owner acknowledges for the network, the server's flow is admitted by the listeners rule, its
// connection dialed at the host's non-loopback address, and its badge reads reachable by the rule. The person's other
// device reaches it by DESIGN's allow-all throughout. All on ACL's own compile (QD-1587, QD-1754, QD-1801): the head's
// tags file, the canonical table a writer saves, names the server's tag, the Owner activates implicit_tag_owners with
// that inventory, so the base's rows list the tag, and the Owner's own tagged SidecarAdmit is admitted directly, the
// tag taking no owner. The case beside this one has no activation and is refused.
func TestListenersNetImplicitDocumentReachesATaggedServerOnceTheNetworkAcknowledges(t *testing.T) {
	world, hostDevice := newTestListenersNetWorld(t)
	admission := world.bridgeNet.Admission()
	tagId := admission.Id("listeners server tag")
	tags, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
		{Name: "server", AtomId: tagId.Bytes()},
	}})
	if err != nil {
		t.Fatal(err)
	}
	admission.SaveHead(func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return head.WithFile(sidecar.ConfigHeadTagsPath, tags)
	})
	admission.ActivateImplicitTagOwners()
	if state := admission.State(); !state.AuthFeatureOn(sidecar.AuthFeatureImplicitTagOwners) {
		t.Fatal("the activation did not turn implicit_tag_owners on")
	}
	server := world.listeners.AddTaggedDevice("server", tagId)
	aclRows := &protocol.AclRows{}
	if err := proto.Unmarshal(admission.State().Rows().GetAcl(), aclRows); err != nil {
		t.Fatal(err)
	}
	listed := func(id []byte) bool { return bytes.Equal(id, tagId.Bytes()) }
	if !slices.ContainsFunc(aclRows.GetImplicitAdmissionTagIds(), listed) ||
		slices.ContainsFunc(aclRows.GetAtoms(), func(atom *protocol.AclAtom) bool { return len(atom.GetTagOwnerMemberIds()) != 0 }) {
		t.Fatal("the rows do not list the reviewed tag, or a tag took an owner")
	}
	phone := world.bridgeNet.AddDevice("phone")
	listenersHost := world.start(hostDevice)
	port := world.host.Upstream.TcpPort()
	listenersHost.SetSockets(sidecartest.ListenersNetSocket(port, "postgres"))
	testListenersNetPublish(t, listenersHost, port)

	// the upgrade alone: the feature on, as a release implementing it turns it on in the first head of every network
	// it creates, and the implicit rule in every reader's rows, the server among its sources, with no acknowledgment
	world.listeners.TurnOnListeners()
	world.host.WaitAdopted(admission.Tip().GetVersion())
	if state := admission.State(); !state.AuthFeatureOn(sidecar.AuthFeatureImplicitTagOwners) {
		t.Fatal("turning listeners on turned implicit_tag_owners off")
	}
	acl, err := admission.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	implicit := acl.ListenerReach(sidecar.AclSubject{Kind: sidecar.AclSubjectSidecar, Id: server.SidecarId()},
		sidecar.AclSubject{Kind: sidecar.AclSubjectSidecar, Id: hostDevice.SidecarId()}, admission.Clock().Now())
	if len(implicit) == 0 {
		t.Fatal("the implicit listeners rule names no tagged source in the rows")
	}
	if decision := world.decide(world.window(server, world.host), port); decision.Opens() {
		t.Fatalf("the upgrade alone opened the entry to a tagged server: %+v", decision)
	}
	badge := testListenersNetBadge(t, world.listeners.Viewer(server), hostDevice, port)
	if badge.Kind != sidecar.ListenersBadgeBlocked || badge.Fix != sidecar.ListenersFixNetworkAck {
		t.Fatalf("the server's badge before the acknowledgment: %+v", badge)
	}

	// the network's acknowledgment
	world.host.WaitAdopted(world.listeners.AcknowledgeForNetwork())
	window := world.window(server, world.host)
	decision := world.decide(window, port)
	if !decision.Opens() || decision.Target.Addr() != testListenersNetLocalAddress {
		t.Fatalf("the tagged server's flow under the acknowledgment: %+v", decision)
	}
	world.connect(window, port)
	badge = testListenersNetBadge(t, world.listeners.Viewer(server), hostDevice, port)
	if badge.Kind != sidecar.ListenersBadgeReachable || badge.Admits != sidecar.ListenersAdmitsListenersRule {
		t.Fatalf("the server's badge under the acknowledgment: %+v", badge)
	}

	decision = world.decide(world.window(phone, world.host), port)
	if !decision.Opens() || decision.Target.Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("the person's other device's flow: %+v", decision)
	}
}

// The implicit document on ACL's own compile (QD-1587, QD-1754): a head with no document whose tags file, the canonical
// table a writer saves, names the server's tag gives that tag no owner and lists it nowhere, since implicit_tag_owners
// stays off without the reviewed activation. The Owner's tagged SidecarAdmit is refused at api and by every reader, and with listeners on the
// server is no source the implicit listeners rule names, while the person's other device still reaches the host's
// socket by DESIGN's allow-all.
func TestListenersNetImplicitDocumentRefusesATagNobodyOwns(t *testing.T) {
	world, hostDevice := newTestListenersNetWorld(t)
	admission := world.bridgeNet.Admission()
	tagId := admission.Id("listeners unowned server tag")
	tags, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
		{Name: "server", AtomId: tagId.Bytes()},
	}})
	if err != nil {
		t.Fatal(err)
	}
	admission.SaveHead(func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return head.WithFile(sidecar.ConfigHeadTagsPath, tags)
	})
	world.listeners.TurnOnListeners()
	if state := admission.State(); state.AuthFeatureOn(sidecar.AuthFeatureImplicitTagOwners) {
		t.Fatal("the network turned implicit_tag_owners on without its activation")
	}

	server := admission.Device("listeners unowned server", sidecar.Id{})
	notAfter := admission.Clock().Now().Add(world.listeners.NetSettings.TaggedLifetime).UnixMilli()
	admit := admission.Sign(admission.Owner(), bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		admission.Admission(server, []sidecar.Id{tagId}, false, notAfter, 0))
	admission.MustRefuse(admit, sidecar.ErrConfigAuthority)
	if admission.Admitted(server) {
		t.Fatal("a sidecar tagged with a tag nobody owns was admitted")
	}
	acl, err := admission.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	if reach := acl.ListenerReach(sidecar.AclSubject{Kind: sidecar.AclSubjectSidecar, Id: server.SidecarId},
		sidecar.AclSubject{Kind: sidecar.AclSubjectSidecar, Id: hostDevice.SidecarId()}, admission.Clock().Now()); len(reach) != 0 {
		t.Fatalf("the implicit listeners rule names the refused server: %v", reach)
	}

	phone := world.bridgeNet.AddDevice("phone")
	listenersHost := world.start(hostDevice)
	port := world.host.Upstream.TcpPort()
	listenersHost.SetSockets(sidecartest.ListenersNetSocket(port, "postgres"))
	decision := world.decide(world.window(phone, world.host), port)
	if !decision.Opens() || decision.Target.Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("the person's other device's flow: %+v", decision)
	}
}

// Team's starting document carrying the listeners rule (DESIGN-COMPUTE §26.7's table): another member's device reaches
// a socket the host lists, only once the write that lists it has landed, its connection dialed at the host's
// non-loopback address and never 127.0.0.1; a hide takes the entry out of the file and the port out of the hook at once
// and refuses the next flow; a socket that closes leaves the hook before the next publish.
func TestListenersNetTeamDocumentReachesAListedSocketByTheListenersRule(t *testing.T) {
	world, hostDevice := newTestListenersNetWorld(t)
	desktop := world.listeners.AddMemberDevice("desktop")
	world.listeners.TurnOnListeners()
	world.bridgeNet.SaveAclPolicy(string(sidecar.AclTeamStartDocumentFor(sidecar.AuthFeatureListeners)))
	listenersHost := world.start(hostDevice)
	port := world.host.Upstream.TcpPort()
	listenersHost.SetSockets(sidecartest.ListenersNetSocket(port, "postgres"))
	window := world.window(desktop, world.host)

	// listed in the next file, but not written yet: the hook holds nothing
	if testListenersNetHolds(port)(listenersHost.Listed()) {
		t.Fatal("the hook holds a port no written file lists")
	}
	if decision := world.decide(window, port); decision.Opens() {
		t.Fatalf("a flow before the write: %+v", decision)
	}
	file := testListenersNetPublish(t, listenersHost, port)
	if len(file.GetEntries()) != 1 || file.GetEntries()[0].GetPort() != uint32(port) {
		t.Fatalf("the write %v", file)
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
	if entry := testListenersNetEntry(list.File, port); entry != nil {
		t.Fatalf("the hidden entry is in the file: %v", entry)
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
	testListenersNetPublish(t, listenersHost, port)
	// a closed socket leaves the hook before any publish
	listenersHost.SetSockets()
	if !listenersHost.WaitListed(testListenersNetLacks(port)) {
		t.Fatal("a closed socket's port stayed in the hook")
	}
	if decision := world.decide(window, port); decision.Opens() {
		t.Fatalf("a flow to a closed socket's port: %+v", decision)
	}
}

// A hidden entry (§26.6's Hiding, §26.7): it leaves the file and the listeners rule stops opening it, refusing a source
// only that rule admits, while an admin's rule naming the host and the port still reaches it, at rule 3's 127.0.0.1 as
// every flow DESIGN's own rules admit, even where ur tun's writer is installed.
func TestListenersNetHiddenEntryStillReachedByARuleNamingItsHostAndPort(t *testing.T) {
	world, hostDevice := newTestListenersNetWorld(t)
	laptop := world.listeners.AddMemberDevice("laptop")
	desktop := world.listeners.AddMemberDevice("desktop")
	world.listeners.TurnOnListeners()
	world.bridgeNet.SaveAclPolicy(testListenersNetPolicy)
	listenersHost := world.start(hostDevice)
	port := world.host.Upstream.TcpPort()
	// the admin's rule: the desktop dials the host at the port
	world.bridgeNet.SaveAclPolicy(testListenersNetPolicyNaming(desktop, hostDevice, port))
	world.host.WaitAdopted(world.bridgeNet.Admission().Tip().GetVersion())
	listenersHost.SetSockets(sidecartest.ListenersNetSocket(port, "postgres"))
	testListenersNetPublish(t, listenersHost, port)
	tun := listenersHost.InstallTun()
	t.Cleanup(tun.Close)

	if err := listenersHost.Component.Hide(protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, port); err != nil {
		t.Fatal(err)
	}
	if entry := testListenersNetEntry(listenersHost.Sync().File, port); entry != nil {
		t.Fatalf("the hidden entry is in the file: %v", entry)
	}
	if !listenersHost.WaitListed(testListenersNetLacks(port)) {
		t.Fatal("the hook holds a hidden port")
	}
	if decision := world.decide(world.window(laptop, world.host), port); decision.Opens() || decision.Verdict == connect.EgressVerdictDeliver {
		t.Fatalf("the listeners rule's source reached a hidden entry: %+v", decision)
	}
	window := world.window(desktop, world.host)
	decision := world.decide(window, port)
	if !decision.Opens() || decision.Target.Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("the admin's rule's flow to the hidden entry: %+v", decision)
	}
	world.connectAt(window, port, netip.MustParseAddr("127.0.0.1"))
	if packets := tun.Packets(); len(packets) != 0 {
		t.Fatalf("a flow DESIGN's rules admit was delivered into the tun: %d packets", len(packets))
	}
}

// remove takes the port out of the host's listed set, which ends the live connections the listeners rule admitted to it,
// those alone (§26.7: "a hide or a removal, swapped in first, closes those flows alone, as a revocation does"): another
// member's device's connection, dialed at the host's non-loopback address, is closed there and reset at its source,
// while one an admin's rule naming the host and port admits, at rule 3's 127.0.0.1, stays open and carries what its
// source sends next.
func testListenersNetRemovalClosesTheLiveFlow(t *testing.T, remove func(listenersHost *sidecartest.ListenersNetHost, port uint16)) {
	t.Helper()
	world, hostDevice := newTestListenersNetWorld(t)
	desktop := world.listeners.AddMemberDevice("desktop")
	laptop := world.listeners.AddMemberDevice("laptop")
	world.listeners.TurnOnListeners()
	world.bridgeNet.SaveAclPolicy(testListenersNetPolicy)
	listenersHost := world.start(hostDevice)
	port := world.host.Upstream.TcpPort()
	// the admin's rule: the laptop dials the host at the port
	world.bridgeNet.SaveAclPolicy(testListenersNetPolicyNaming(laptop, hostDevice, port))
	world.host.WaitAdopted(world.bridgeNet.Admission().Tip().GetVersion())
	listenersHost.SetSockets(sidecartest.ListenersNetSocket(port, "postgres"))
	testListenersNetPublish(t, listenersHost, port)
	conn := world.connect(world.window(desktop, world.host), port)
	ruled := world.connectAt(world.window(laptop, world.host), port, netip.MustParseAddr("127.0.0.1"))

	remove(listenersHost, port)
	listenerDial := netip.AddrPortFrom(testListenersNetLocalAddress, port).String()
	if !world.host.WaitDials(func(dials []sidecartest.BridgeNetDial) bool { return !testListenersNetOpenDial(dials, listenerDial) }) {
		t.Fatalf("the removal left a listeners flow open: %+v", world.host.Dials())
	}
	world.expectReset(conn)
	const sent = "the admin's rule's connection carries on"
	if _, err := ruled.Write([]byte(sent)); err != nil {
		t.Fatalf("the admin's rule's connection: %v", err)
	}
	if !world.host.Upstream.WaitFor(world.bridgeNet.Settings().WaitTimeout, func(accepts []sidecartest.BridgeNetAccept, datagrams [][]byte) bool {
		return slices.ContainsFunc(accepts, func(accept sidecartest.BridgeNetAccept) bool { return string(accept.Bytes) == sent && !accept.Closed })
	}) {
		t.Fatalf("the removal ended the admin's rule's connection: %+v, dials %+v", world.host.Upstream.Accepts(), world.host.Dials())
	}
}

// A hide ends the live connections the listeners rule admitted to the port, those alone.
func TestListenersNetHideClosesTheLiveFlow(t *testing.T) {
	testListenersNetRemovalClosesTheLiveFlow(t, func(listenersHost *sidecartest.ListenersNetHost, port uint16) {
		if err := listenersHost.Component.Hide(protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, port); err != nil {
			t.Fatal(err)
		}
		listenersHost.Sync()
	})
}

// So does a device's hide, which empties the set.
func TestListenersNetDeviceHideClosesTheLiveFlow(t *testing.T) {
	testListenersNetRemovalClosesTheLiveFlow(t, func(listenersHost *sidecartest.ListenersNetHost, port uint16) {
		if err := listenersHost.Component.HideDevice(sidecar.SidecarActConfirmed, false, true); err != nil {
			t.Fatal(err)
		}
		listenersHost.Sync()
	})
}

// So does the socket's close, before any publish.
func TestListenersNetClosedSocketClosesTheLiveFlow(t *testing.T) {
	testListenersNetRemovalClosesTheLiveFlow(t, func(listenersHost *sidecartest.ListenersNetHost, port uint16) {
		listenersHost.SetSockets()
	})
}

// A hide ends a flow the listeners rule delivered through ur tun (§26.7's Delivery), whose connection no NAT dial
// stands behind: its source is answered a reset, and the connection open in the host is reset there.
func TestListenersNetHideClosesTheDeliveredFlow(t *testing.T) {
	world, hostDevice := newTestListenersNetWorld(t)
	desktop := world.listeners.AddMemberDevice("desktop")
	world.listeners.TurnOnListeners()
	world.bridgeNet.SaveAclPolicy(testListenersNetPolicy)
	listenersHost := world.start(hostDevice)
	port := world.host.Upstream.TcpPort()
	listenersHost.SetSockets(sidecartest.ListenersNetSocket(port, "postgres"))
	testListenersNetPublish(t, listenersHost, port)
	tun := listenersHost.InstallTun()
	t.Cleanup(tun.Close)
	overlay := netip.AddrPortFrom(world.host.Address, port)
	conn, err := world.window(desktop, world.host).DialTcp(overlay)
	if err != nil {
		t.Fatalf("a connection over the delivery: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	if err := listenersHost.Component.Hide(protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, port); err != nil {
		t.Fatal(err)
	}
	listenersHost.Sync()
	world.expectReset(conn)
	if !tun.WaitPackets(func(packets [][]byte) bool {
		return slices.ContainsFunc(packets, func(packet []byte) bool {
			_, destination, flags, ok := sidecartest.ListenersNetTcp(packet)
			return ok && destination == overlay && flags&0x04 != 0
		})
	}) {
		t.Fatalf("no reset reached the host's connection in %d packets", len(tun.Packets()))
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
	listenersHost.SetSockets(sidecartest.ListenersNetSocket(port, "postgres"), testListenersNetLoopbackSocket(port, "redis"),
		sidecartest.ListenersNetSocket(other, "node"))
	// the write's set has reached the hook once its unshared port has
	file := testListenersNetPublish(t, listenersHost, other)
	if entry := testListenersNetEntry(file, port); entry == nil || !entry.GetShared() {
		t.Fatalf("the write lists port %d unshared: %v", port, file)
	}
	if testListenersNetHolds(port)(listenersHost.Listed()) {
		t.Fatalf("the hook holds a shared port: %v", listenersHost.Listed())
	}
	if decision := world.decide(world.window(desktop, world.host), port); decision.Opens() {
		t.Fatalf("a flow to a shared port: %+v", decision)
	}
}

// A socket on loopback at port, beside a wildcard one there: the narrower socket a shared port's mark is for.
func testListenersNetLoopbackSocket(port uint16, program string) *sidecar.ListenersSocket {
	socket := sidecartest.ListenersNetSocket(port, program)
	socket.Bind = netip.MustParseAddr("127.0.0.1")
	socket.Inode = uint64(port) + 100000
	return socket
}

// The forward a host's daemon runs on port, `ur bridge forward`'s to another client's database.
func testListenersNetForward(port uint16) *sidecar.ListenersForward {
	return &sidecar.ListenersForward{
		Protocol: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP,
		Port:     port,
		Binds:    []netip.Addr{netip.MustParseAddr("0.0.0.0")},
		To:       "db1:5432",
	}
}

// Rule 0 and Q-LSTN-4: a socket on the daemon's own listener's port is never listed to the network, a forward is listed
// as a forward and never in the hook, and the rule opens neither.
func TestListenersNetNeverOpensTheDaemonsListenerOrAForward(t *testing.T) {
	world, hostDevice := newTestListenersNetWorld(t)
	desktop := world.listeners.AddMemberDevice("desktop")
	world.listeners.TurnOnListeners()
	world.bridgeNet.SaveAclPolicy(testListenersNetPolicy)
	listenersHost := world.start(hostDevice)
	daemonPort := uint16(world.host.Daemon.Addr().(interface{ AddrPort() netip.AddrPort }).AddrPort().Port())
	forwardPort := world.host.Upstream.TcpPort()
	other := uint16(8080)
	listenersHost.SetForwards(testListenersNetForward(forwardPort))
	listenersHost.SetSockets(sidecartest.ListenersNetSocket(daemonPort, "ur"), sidecartest.ListenersNetSocket(forwardPort, "ur"),
		sidecartest.ListenersNetSocket(other, "node"))
	file := testListenersNetPublish(t, listenersHost, other)
	if entry := testListenersNetEntry(file, daemonPort); entry != nil {
		t.Fatalf("the daemon's listener is listed: %v", entry)
	}
	if entry := testListenersNetEntry(file, forwardPort); entry == nil || entry.GetKind() != protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_FORWARD {
		t.Fatalf("the forward's entry: %v", entry)
	}
	for _, port := range []uint16{daemonPort, forwardPort} {
		if testListenersNetHolds(port)(listenersHost.Listed()) {
			t.Fatalf("the hook holds %d: %v", port, listenersHost.Listed())
		}
	}
	window := world.window(desktop, world.host)
	if decision := world.decide(window, daemonPort); decision.Opens() {
		t.Fatalf("a flow to the daemon's listener: %+v", decision)
	}
	if decision := world.decide(window, forwardPort); decision.Opens() {
		t.Fatalf("a flow to a forward: %+v", decision)
	}
	if decision := world.decide(window, other); !decision.Opens() {
		t.Fatalf("the listed socket beside them: %+v", decision)
	}
}

// One device's entries as viewer lists them.
func testListenersNetViewOf(t *testing.T, viewer *sidecar.ListenersViewer, host *sidecartest.BridgeNetDevice) *sidecar.ListenersDeviceView {
	t.Helper()
	view, err := viewer.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, deviceView := range view.Devices {
		if deviceView.SidecarId == host.SidecarId() {
			return deviceView
		}
	}
	t.Fatalf("the view lists no %s", host.Name)
	return nil
}

// The badge viewer shows for host's entry at port.
func testListenersNetBadge(t *testing.T, viewer *sidecar.ListenersViewer, host *sidecartest.BridgeNetDevice, port uint16) sidecar.ListenersBadge {
	t.Helper()
	for _, entry := range testListenersNetViewOf(t, viewer, host).Entries {
		if entry.Entry.GetPort() == uint32(port) {
			return entry.Badge
		}
	}
	t.Fatalf("%s lists no entry at %d", host.Name, port)
	return sidecar.ListenersBadge{}
}

// One host of a badge matrix: its device and bridge host.
type testListenersNetMatrixHost struct {
	device *sidecartest.BridgeNetDevice
	host   *sidecartest.BridgeNetHost
}

// What a matrix found: by viewer's, host's and port's names, the badge's kind.
type testListenersNetMatrix map[string]sidecar.ListenersBadgeKind

// Each viewer's badge for each entry each host's last write lists, from the viewer's own ListenersViewer, held to the
// host's hook deciding a flow from the viewer's window to the entry's port: reachable exactly where the hook opens it.
func (self *testListenersNetWorld) matrix(viewers []*sidecartest.BridgeNetDevice, hosts []*testListenersNetMatrixHost) testListenersNetMatrix {
	self.t.Helper()
	found := testListenersNetMatrix{}
	for _, viewer := range viewers {
		listenersViewer := self.listeners.Viewer(viewer)
		for _, host := range hosts {
			window := self.window(viewer, host.host)
			entries := testListenersNetViewOf(self.t, listenersViewer, host.device).Entries
			if len(entries) == 0 {
				self.t.Fatalf("%s sees no entry of %s", viewer.Name, host.device.Name)
			}
			for _, entry := range entries {
				port := uint16(entry.Entry.GetPort())
				decision := self.decide(window, port)
				if (entry.Badge.Kind == sidecar.ListenersBadgeReachable) != decision.Opens() {
					self.t.Errorf("%s to %s:%d: the badge %+v, the hook %+v", viewer.Name, host.device.Name, port, entry.Badge, decision)
				}
				found[testListenersNetMatrixKey(viewer, host.device, port)] = entry.Badge.Kind
			}
		}
	}
	return found
}

// A matrix cell's name.
func testListenersNetMatrixKey(viewer *sidecartest.BridgeNetDevice, host *sidecartest.BridgeNetDevice, port uint16) string {
	return fmt.Sprintf("%s to %s:%d", viewer.Name, host.Name, port)
}

// Each viewer's badge, its own viewer's evaluation over the host's rules as it compiles them, agrees with the host's
// hook under the rule for every member: another member's device and the host person's other device, for a listed
// socket and a shared port, the badge naming the listeners rule, a rule or the shared port.
func TestListenersNetBadgeAgreesWithTheHook(t *testing.T) {
	world, hostDevice := newTestListenersNetWorld(t)
	desktop := world.listeners.AddMemberDevice("desktop")
	phone := world.bridgeNet.AddDevice("phone")
	world.listeners.TurnOnListeners()
	world.bridgeNet.SaveAclPolicy(testListenersNetPolicy)
	listenersHost := world.start(hostDevice)
	port := world.host.Upstream.TcpPort()
	shared := uint16(8443)
	listenersHost.SetSockets(sidecartest.ListenersNetSocket(port, "postgres"), sidecartest.ListenersNetSocket(shared, "caddy"),
		testListenersNetLoopbackSocket(shared, "redis"))
	testListenersNetPublish(t, listenersHost, port)
	found := world.matrix([]*sidecartest.BridgeNetDevice{desktop, phone}, []*testListenersNetMatrixHost{{device: hostDevice, host: world.host}})
	for _, viewer := range []*sidecartest.BridgeNetDevice{desktop, phone} {
		if kind := found[testListenersNetMatrixKey(viewer, hostDevice, port)]; kind != sidecar.ListenersBadgeReachable {
			t.Errorf("%s's badge for the listed socket: %s", viewer.Name, kind)
		}
		if kind := found[testListenersNetMatrixKey(viewer, hostDevice, shared)]; kind != sidecar.ListenersBadgeSharedPort {
			t.Errorf("%s's badge for the shared port: %s", viewer.Name, kind)
		}
	}
}

// A narrowed rule (§26.7's Narrowing; §18's "no tagged sources; listener:tag:server"): members' devices dial the listed
// entries of tag:server hosts alone. Over the matrix of viewers (the person's own phone, another member's laptop, a
// tagged CI runner), hosts (a tag:server host and the person's desktop) and entries (two sockets, a shared port and a
// forward), each viewer's badge agrees with the hook, and every cell the rule leaves out reads blocked, naming the
// narrowing: the CI runner everywhere, the desktop for every viewer and the forward for every viewer; the shared port
// reads shared to the members alone. A narrowing by port is not among them: the policy's validation refuses ip ports
// beside a listener: destination (question lstn-m13-12-listener-rule-ports-refused).
func TestListenersNetNarrowedRuleShownBlockedToEachViewerItBlocks(t *testing.T) {
	world, hostDevice := newTestListenersNetWorld(t)
	world.listeners.TurnOnListeners()
	plan := world.bridgeNet.SaveAclPolicy(`{
		"tagOwners": {"tag:server": ["autogroup:member"], "tag:ci": ["autogroup:member"]},
		"grants": [{"src": ["autogroup:member"], "dst": ["listener:tag:server"], "allow": ["dial"]}]}`)
	serverTag, serverFound := sidecartest.AclTagAtom(plan, "server")
	ciTag, ciFound := sidecartest.AclTagAtom(plan, "ci")
	if !serverFound || !ciFound {
		t.Fatal("the saved head names no tag:server or tag:ci")
	}
	serverDevice := world.listeners.AddTaggedDevice("server", serverTag)
	ci := world.listeners.AddTaggedDevice("ci", ciTag)
	phone := world.bridgeNet.AddDevice("phone")
	laptop := world.listeners.AddMemberDevice("laptop")

	web, shared, forward := uint16(8080), uint16(8443), uint16(8090)
	serverHost, serverListeners := world.startAt(serverDevice, testListenersNetServerAddress)
	database := serverHost.Upstream.TcpPort()
	serverListeners.SetForwards(testListenersNetForward(forward))
	serverListeners.SetSockets(sidecartest.ListenersNetSocket(web, "node"), sidecartest.ListenersNetSocket(database, "postgres"),
		sidecartest.ListenersNetSocket(shared, "caddy"), testListenersNetLoopbackSocket(shared, "redis"),
		sidecartest.ListenersNetSocket(forward, "ur"))
	testListenersNetPublish(t, serverListeners, web)
	desktopListeners := world.start(hostDevice)
	desktopListeners.SetSockets(sidecartest.ListenersNetSocket(web, "node"))
	testListenersNetPublish(t, desktopListeners, web)

	viewers := []*sidecartest.BridgeNetDevice{phone, laptop, ci}
	found := world.matrix(viewers, []*testListenersNetMatrixHost{{device: serverDevice, host: serverHost}, {device: hostDevice, host: world.host}})
	for _, viewer := range viewers {
		member := viewer != ci
		cells := map[string]sidecar.ListenersBadgeKind{
			testListenersNetMatrixKey(viewer, serverDevice, web):      sidecar.ListenersBadgeBlocked,
			testListenersNetMatrixKey(viewer, serverDevice, database): sidecar.ListenersBadgeBlocked,
			testListenersNetMatrixKey(viewer, serverDevice, shared):   sidecar.ListenersBadgeBlocked,
			testListenersNetMatrixKey(viewer, serverDevice, forward):  sidecar.ListenersBadgeBlocked,
			testListenersNetMatrixKey(viewer, hostDevice, web):        sidecar.ListenersBadgeBlocked,
		}
		if member {
			cells[testListenersNetMatrixKey(viewer, serverDevice, web)] = sidecar.ListenersBadgeReachable
			cells[testListenersNetMatrixKey(viewer, serverDevice, database)] = sidecar.ListenersBadgeReachable
			cells[testListenersNetMatrixKey(viewer, serverDevice, shared)] = sidecar.ListenersBadgeSharedPort
		}
		for key, want := range cells {
			if found[key] != want {
				t.Errorf("%s: %s, want %s", key, found[key], want)
			}
		}
	}
	// a blocked cell names the narrowing, the document holding the rule
	badge := testListenersNetBadge(t, world.listeners.Viewer(ci), serverDevice, web)
	if badge.Fix != sidecar.ListenersFixNarrowed {
		t.Errorf("the CI runner's blocked badge names %q", badge.Fix)
	}
}

// Delivery (§26.7, Q-LSTN-11): with ur tun's writer installed on the host, a flow the listeners rule admits is
// delivered, never mapped: its SYN reaches the host's tun at the host's overlay address and the port, from <block>.0.1
// and a port the NAT drew, since the window's address is none the config gives its principal; the host's answer goes
// back through the NAT, so the window's connection opens over the delivery alone; and the NAT dials nothing, 127.0.0.1
// least of all.
func TestListenersNetDeliveredFlowNeverReachesLoopback(t *testing.T) {
	world, hostDevice := newTestListenersNetWorld(t)
	desktop := world.listeners.AddMemberDevice("desktop")
	world.listeners.TurnOnListeners()
	world.bridgeNet.SaveAclPolicy(testListenersNetPolicy)
	listenersHost := world.start(hostDevice)
	port := world.host.Upstream.TcpPort()
	listenersHost.SetSockets(sidecartest.ListenersNetSocket(port, "postgres"))
	testListenersNetPublish(t, listenersHost, port)
	tun := listenersHost.InstallTun()
	t.Cleanup(tun.Close)

	window := world.window(desktop, world.host)
	conn, err := window.DialTcp(netip.AddrPortFrom(world.host.Address, port))
	if err != nil {
		t.Fatalf("a connection over the delivery: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	decisions := world.host.Decisions(window.Client.ClientId)
	if len(decisions) == 0 || decisions[0].Verdict != connect.EgressVerdictDeliver || decisions[0].Target.IsValid() {
		t.Fatalf("the hook's decisions: %+v", decisions)
	}
	overlay := netip.AddrPortFrom(world.host.Address, port)
	deliverSource := netip.MustParseAddr("100.80.0.1")
	var syn []byte
	if !tun.WaitPackets(func(packets [][]byte) bool {
		syn = nil
		for _, packet := range packets {
			if source, destination, flags, ok := sidecartest.ListenersNetTcp(packet); ok && destination == overlay && source.Addr() == deliverSource && flags&0x02 != 0 {
				syn = packet
			}
		}
		return syn != nil
	}) {
		t.Fatalf("no SYN reached the tun at %s from %s: %d packets", overlay, deliverSource, len(tun.Packets()))
	}
	for _, packet := range tun.Packets() {
		if _, destination, _, ok := sidecartest.ListenersNetTcp(packet); ok && destination != overlay {
			t.Fatalf("a delivered packet to %s", destination)
		}
	}
	if dials := world.host.Dials(); 0 < len(dials) {
		t.Fatalf("the NAT dialed a delivered flow: %+v", dials)
	}
	if accepts := world.host.Upstream.Accepts(); 0 < len(accepts) {
		t.Fatalf("the service behind 127.0.0.1 took a delivered flow: %d accepts", len(accepts))
	}
	if slices.ContainsFunc(decisions, func(decision *sidecartest.BridgeNetDecision) bool { return decision.Opens() }) {
		t.Fatalf("a decision opened a socket: %+v", decisions)
	}
}
