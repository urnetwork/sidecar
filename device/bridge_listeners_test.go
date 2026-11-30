// The listeners rule at the hook (DESIGN-COMPUTE §26.7; bridge_listeners.go, bridge_egress_rules.go's rules 1 and 3):
// a listener row and a listed port admitted under rule 3 to a non-loopback address of this device and never
// 127.0.0.1; an unlisted port, another protocol, rule 0's port, a share's source and an ICMP echo refused; under rule 1
// the map's target; DESIGN's allow-all and a dial row keeping 127.0.0.1; no own non-loopback address denying; a removal
// closing those flows alone, an older set refused and a lost row closing its port's flows at the next state; the hot
// path allocating nothing; and BridgeListenerReach agreeing with ResolveEgress over subjects, ports and sets.

package device_test

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// egress_test's rules with listener rows: every port for the untagged subject, tcp:3000 alone for the tagged one; and
// beside them the untagged subject's own overlay address, the one egressTestFlow sends from.
func listenersTestRules(t *testing.T, edit func(rules *bridge.BridgeRules)) []byte {
	t.Helper()
	rules := egressTestFixture().Rules()
	for _, subject := range rules.GetSubjects() {
		switch {
		case bytes.Equal(subject.GetSidecarId(), sidecartest.BridgeFixtureSidecarId(egressTestUntagged)):
			subject.Listener = []*bridge.BridgeRuleReach{{Protocol: 0}}
			subject.Addresses = []uint32{listenersTestValue("100.80.1.7")}
		case bytes.Equal(subject.GetSidecarId(), sidecartest.BridgeFixtureSidecarId(egressTestTagged)):
			subject.Listener = []*bridge.BridgeRuleReach{{Protocol: 6, Ports: []*bridge.BridgePortRange{{First: 3000, Last: 3000}}}}
		}
	}
	if edit != nil {
		edit(rules)
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(rules)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// An IPv4 address as a rules value.
func listenersTestValue(address string) uint32 {
	octets := netip.MustParseAddr(address).As4()
	return uint32(octets[0])<<24 | uint32(octets[1])<<16 | uint32(octets[2])<<8 | uint32(octets[3])
}

// A host policy in state over rulesBytes, as newEgressTest builds one, its listed set listed.
func newListenersEgressTest(t *testing.T, state device.PostureState, rulesBytes []byte, listed []device.BridgeListedPort) *egressTest {
	t.Helper()
	clock := &egressTestClock{now: time.UnixMilli(egressTestTimeMs)}
	settings := device.DefaultBridgeSettings()
	settings.Clock = clock
	rules, err := device.ParseBridgeRules(rulesBytes, settings)
	if err != nil {
		t.Fatal(err)
	}
	bridgeState := &bridge.BridgeState{DaemonListeners: egressTestListeners}
	for _, seed := range []byte{egressTestUntagged, egressTestTagged} {
		bridgeState.Identities = append(bridgeState.Identities, &bridge.BridgeIdentity{
			SidecarId:         sidecartest.BridgeFixtureSidecarId(seed),
			IdentityPublicKey: sidecartest.BridgeFixtureIdentityKey(seed).Public().(ed25519.PublicKey),
		})
	}
	self := &egressTest{
		t:      t,
		clock:  clock,
		policy: device.NewBridgeEgressPolicy(device.BridgePolicyProfileHost, settings),
		input: &device.BridgePolicyInput{
			State:          state,
			BridgeState:    bridgeState,
			Rules:          rules,
			NetworkId:      egressTestNetworkId,
			SidecarId:      egressTestHostId,
			LocalAddresses: []netip.Addr{netip.MustParseAddr("100.80.1.2"), netip.MustParseAddr("192.168.77.10")},
		},
	}
	self.policy.Publish(self.input)
	if err := self.policy.SetListedForTest(listed, 1); err != nil {
		t.Fatal(err)
	}
	return self
}

// The tag of the subject's flows under the listeners rule at a protocol and port.
func listenersTestTag(subjectSeed byte, protocolNumber uint32, port uint16) uint64 {
	return egressTestTag(subjectSeed, []byte{device.BridgeRuleListener, byte(protocolNumber), byte(port >> 8), byte(port)})
}

// The listed set most cases run with: tcp:3000, tcp:8005, udp:3001 and the daemon's 8443, which a host never lists, so
// the hook's own rule 0 refuses it.
var listenersTestListed = []device.BridgeListedPort{{Protocol: 6, Port: 3000}, {Protocol: 6, Port: 8005}, {Protocol: 17, Port: 3001}, {Protocol: 6, Port: 8443}}

// Rule 3 by the listeners rule, with a document: a listed port with a listener row maps to this device's first own IPv4
// address that is neither loopback nor in the block, under the listener tag, never 127.0.0.1; a port the subject's dial
// rows cover keeps today's 127.0.0.1; an unlisted port, a listed port of another protocol, a port the row does not
// cover, rule 0's port and an echo are refused; and a device with no such address denies.
func TestBridgeListenersRuleThreeMapsAListedPortToAnOwnAddress(t *testing.T) {
	test := newListenersEgressTest(t, device.PostureEnforcingDocument, listenersTestRules(t, nil), listenersTestListed)
	tcp, udp, icmp := connect.IpProtocolTcp, connect.IpProtocolUdp, connect.IpProtocolIcmp
	test.expectMap("an untagged subject's listed port", egressTestFlow(egressTestUntagged, tcp, "100.80.1.2:3000"),
		"192.168.77.10:3000", listenersTestTag(egressTestUntagged, 6, 3000))
	test.expectMap("a tagged subject's listed port", egressTestFlow(egressTestTagged, tcp, "100.80.1.2:3000"),
		"192.168.77.10:3000", listenersTestTag(egressTestTagged, 6, 3000))
	test.expectMap("a listed udp port", egressTestFlow(egressTestUntagged, udp, "100.80.1.2:3001"),
		"192.168.77.10:3001", listenersTestTag(egressTestUntagged, 17, 3001))
	test.expectMap("a port the dial rows cover keeps loopback", egressTestFlow(egressTestUntagged, tcp, "100.80.1.2:22"),
		"127.0.0.1:22", egressTestHostedTag(egressTestUntagged, "100.80.1.2"))
	test.expectDeny("an unlisted port", egressTestFlow(egressTestUntagged, tcp, "100.80.1.2:3002"))
	test.expectDeny("a listed port of another protocol", egressTestFlow(egressTestUntagged, udp, "100.80.1.2:3000"))
	test.expectDeny("a listed port the tagged row does not cover", egressTestFlow(egressTestTagged, udp, "100.80.1.2:3001"))
	test.expectDeny("rule 0's port, listed or not", egressTestFlow(egressTestUntagged, tcp, "100.80.1.2:8443"))
	// the tagged subject holds no echo row of its own, so only the listeners rule could admit one, and it takes no port 0
	test.expectDeny("an echo", egressTestFlow(egressTestTagged, icmp, "100.80.1.2:0"))

	// no own address but loopback and the block's: denied, never mapped to 127.0.0.1
	test.input.LocalAddresses = []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("100.80.1.2"), netip.MustParseAddr("::1")}
	test.republish()
	test.expectDeny("no own non-loopback address", egressTestFlow(egressTestUntagged, tcp, "100.80.1.2:3000"))
	// unknown own addresses: none to map to either
	test.input.LocalAddresses = nil
	test.republish()
	test.expectDeny("unknown own addresses", egressTestFlow(egressTestUntagged, tcp, "100.80.1.2:3000"))
}

// Rule 1 by the listeners rule: a map's listed port keeps the map's target, its person's choice, under the listener tag,
// where the subject's dial rows do not admit; a subject whose dial rows cover the map keeps the map's own tag; an
// unlisted map port is refused.
func TestBridgeListenersRuleOneKeepsTheMapsTarget(t *testing.T) {
	test := newListenersEgressTest(t, device.PostureEnforcingDocument, listenersTestRules(t, func(rules *bridge.BridgeRules) {
		for _, subject := range rules.GetSubjects() {
			if subject.GetTagged() {
				subject.Listener = []*bridge.BridgeRuleReach{{Protocol: 0}}
			}
		}
	}), listenersTestListed)
	tcp := connect.IpProtocolTcp
	test.expectMap("a tagged subject's listed map port", egressTestFlow(egressTestTagged, tcp, "100.80.1.2:8005"),
		"192.168.1.20:9005", listenersTestTag(egressTestTagged, 6, 8005))
	test.expectMap("a subject whose dial rows cover the map", egressTestFlow(egressTestUntagged, tcp, "100.80.1.2:8005"),
		"192.168.1.20:9005", egressTestTag(egressTestUntagged, sidecartest.BridgeFixtureMapId(2)))
	test.expectDeny("an unlisted map port", egressTestFlow(egressTestTagged, tcp, "100.80.1.2:8006"))
}

// DESIGN's allow-all in a network with no document keeps rule 3's 127.0.0.1 for an untagged subject whatever the list
// says (§26.7's last sentence), and the listeners rule admits a tagged one to an own address.
func TestBridgeListenersAllowAllKeepsLoopback(t *testing.T) {
	test := newListenersEgressTest(t, device.PostureEnforcingNoDocument, listenersTestRules(t, nil), listenersTestListed)
	tcp := connect.IpProtocolTcp
	test.expectMap("the allow-all", egressTestFlow(egressTestUntagged, tcp, "100.80.1.2:3000"), "127.0.0.1:3000",
		egressTestHostedTag(egressTestUntagged, "100.80.1.2"))
	test.expectMap("a tagged subject by the listeners rule", egressTestFlow(egressTestTagged, tcp, "100.80.1.2:3000"),
		"192.168.77.10:3000", listenersTestTag(egressTestTagged, 6, 3000))
}

// A share's flow is §17.9's row's: FriendsAndFamily never reaches the listeners rule, so a share's source is never a
// listener source; nor does a policy with no listed set admit anything by the rule.
func TestBridgeListenersNeverAShareOrAnEmptySet(t *testing.T) {
	test := newListenersEgressTest(t, device.PostureEnforcingDocument, listenersTestRules(t, nil), listenersTestListed)
	shared := egressTestFlow(egressTestUntagged, connect.IpProtocolTcp, "100.80.1.2:3000")
	shared.ProvideMode = protocol.ProvideMode_FriendsAndFamily
	test.expectDeny("a share's flow", shared)
	empty := newListenersEgressTest(t, device.PostureEnforcingDocument, listenersTestRules(t, nil), nil)
	empty.expectDeny("an empty set", egressTestFlow(egressTestUntagged, connect.IpProtocolTcp, "100.80.1.2:3000"))
	if err := empty.policy.SetListedForTest([]device.BridgeListedPort{{Protocol: 1, Port: 0}}, 2); !errors.Is(err, device.ErrBridgeListedRefused) {
		t.Errorf("an echo's port in the set: %v", err)
	}
	if err := empty.policy.SetListedForTest([]device.BridgeListedPort{{Protocol: 6, Port: 0}}, 2); !errors.Is(err, device.ErrBridgeListedRefused) {
		t.Errorf("port 0 in the set: %v", err)
	}
}

// The hot path stays allocation-free on the listeners rule's map and delivery, one atomic load of the set a flow.
func TestBridgeListenersResolveAllocatesNothing(t *testing.T) {
	test := newListenersEgressTest(t, device.PostureEnforcingDocument, listenersTestRules(t, nil), listenersTestListed)
	flows := []*connect.EgressFlow{
		egressTestFlow(egressTestUntagged, connect.IpProtocolTcp, "100.80.1.2:3000"),
		egressTestFlow(egressTestTagged, connect.IpProtocolTcp, "100.80.1.2:8005"),
		egressTestFlow(egressTestUntagged, connect.IpProtocolTcp, "100.80.1.2:3002"),
	}
	for _, delivers := range []bool{false, true} {
		test.policy.SetDeliversForTest(delivers)
		for _, flow := range flows {
			if allocations := testing.AllocsPerRun(100, func() { test.policy.ResolveEgress(flow) }); allocations != 0 {
				t.Errorf("delivers %t, %v: %v allocations", delivers, flow.To, allocations)
			}
		}
	}
}

// A bridge enforcing the listener rows, its own address known.
func newListenersStateTest(t *testing.T, hasDocument bool) *stateTest {
	t.Helper()
	test := newStateTest(t, egressTestFixture(), hasDocument)
	listenersTestSetState(t, test, hasDocument, nil)
	test.bridge.SetLocalAddresses([]netip.Addr{netip.MustParseAddr("192.168.77.10")})
	test.closer.take()
	return test
}

// Sends a state of the listener rows, edited, at a new newest position of the log.
func listenersTestSetState(t *testing.T, test *stateTest, hasDocument bool, edit func(rules *bridge.BridgeRules)) {
	t.Helper()
	test.log.Tick()
	state, stateLog := test.log.State(listenersTestRules(t, edit), hasDocument)
	state.Identities = stateTestIdentities(egressTestFixture())
	state.DaemonListeners = egressTestListeners
	if err := test.bridge.SetState(state, stateLog); err != nil {
		t.Fatal(err)
	}
}

// §26.6's When and §17.8's order: an addition only adds; a removal swaps first and closes each removed port's listener
// flows, for every subject, those alone, rule 3's and the maps' never; a set of an older generation is refused and
// leaves the set in force; RemoveListedPorts takes a port out at once; and a state whose rows no longer admit a listed
// port closes that subject's flows there at its publish.
func TestBridgeListenersRemovalClosesListenerFlowsAlone(t *testing.T) {
	test := newListenersStateTest(t, true)
	bridgeBridge := test.bridge
	hook := bridgeBridge.EgressHook()
	if err := bridgeBridge.SetListedPorts([]device.BridgeListedPort{{Protocol: 6, Port: 3000}, {Protocol: 6, Port: 4000}}, 1); err != nil {
		t.Fatal(err)
	}
	if tags, _ := test.closer.take(); len(tags) != 0 {
		t.Fatalf("an addition closed %v", tags)
	}
	flow := test.flow(egressTestUntagged, connect.IpProtocolTcp, "100.80.1.2:4000")
	if decision := hook.ResolveEgress(flow); decision.Verdict != connect.EgressVerdictMap || decision.RuleTag != listenersTestTag(egressTestUntagged, 6, 4000) {
		t.Fatalf("a listed port: %+v", decision)
	}

	if err := bridgeBridge.SetListedPorts([]device.BridgeListedPort{{Protocol: 6, Port: 3000}}, 2); err != nil {
		t.Fatal(err)
	}
	want := []uint64{listenersTestTag(egressTestUntagged, 6, 4000), listenersTestTag(egressTestTagged, 6, 4000)}
	slices.Sort(want)
	if tags, generations := test.closer.take(); !slices.Equal(tags, want) {
		t.Fatalf("a removal closed %v, want %v (at %v)", tags, want, generations)
	}
	if decision := hook.ResolveEgress(flow); decision.Verdict != connect.EgressVerdictDeny {
		t.Fatalf("a removed port: %+v", decision)
	}

	if err := bridgeBridge.SetListedPorts([]device.BridgeListedPort{{Protocol: 6, Port: 4000}}, 1); !errors.Is(err, device.ErrBridgeListedRefused) {
		t.Fatalf("an older generation: %v", err)
	}
	if ports, generation := bridgeBridge.ListedPorts(); generation != 2 || !slices.Equal(ports, []device.BridgeListedPort{{Protocol: 6, Port: 3000}}) {
		t.Fatalf("the set in force: %v at %d", ports, generation)
	}
	if tags, _ := test.closer.take(); len(tags) != 0 {
		t.Fatalf("a refused set closed %v", tags)
	}

	if err := bridgeBridge.RemoveListedPorts([]device.BridgeListedPort{{Protocol: 6, Port: 3000}}); err != nil {
		t.Fatal(err)
	}
	want = []uint64{listenersTestTag(egressTestUntagged, 6, 3000), listenersTestTag(egressTestTagged, 6, 3000)}
	slices.Sort(want)
	if tags, _ := test.closer.take(); !slices.Equal(tags, want) {
		t.Fatalf("RemoveListedPorts closed %v, want %v", tags, want)
	}

	// a state whose tagged subject's rows no longer admit tcp:3000 closes its flows there at the publish
	if err := bridgeBridge.SetListedPorts([]device.BridgeListedPort{{Protocol: 6, Port: 3000}}, 3); err != nil {
		t.Fatal(err)
	}
	test.closer.take()
	listenersTestSetState(t, test, true, func(rules *bridge.BridgeRules) {
		for _, subject := range rules.GetSubjects() {
			if subject.GetTagged() {
				subject.Listener = nil
			}
		}
	})
	tags, _ := test.closer.take()
	if !slices.Contains(tags, listenersTestTag(egressTestTagged, 6, 3000)) || slices.Contains(tags, listenersTestTag(egressTestUntagged, 6, 3000)) {
		t.Fatalf("the state that dropped the tagged rows closed %v", tags)
	}
}

// §18's badge-equals-hook case: BridgeListenerReach over the host's state and listed set answers what the host's own
// hook decides for the same flow, delivery standing, over subjects, ports, protocols and states with a document and
// without.
func TestBridgeListenerReachAgreesWithTheHook(t *testing.T) {
	for _, state := range []device.PostureState{device.PostureEnforcingDocument, device.PostureEnforcingNoDocument} {
		rulesBytes := listenersTestRules(t, nil)
		test := newListenersEgressTest(t, state, rulesBytes, listenersTestListed)
		test.policy.SetDeliversForTest(true)
		bridgeState := proto.Clone(test.input.BridgeState).(*bridge.BridgeState)
		bridgeState.Rules = rulesBytes
		bridgeState.HasDocument = state == device.PostureEnforcingDocument
		for _, seed := range []byte{egressTestUntagged, egressTestTagged} {
			viewer := connect.Id(sidecartest.BridgeFixtureSidecarId(seed))
			for _, ipProtocol := range []connect.IpProtocol{connect.IpProtocolTcp, connect.IpProtocolUdp} {
				protocolNumber := uint32(6)
				if ipProtocol == connect.IpProtocolUdp {
					protocolNumber = 17
				}
				for _, port := range []uint16{22, 443, 3000, 3001, 3002, 5432, 8005, 8443} {
					flow := egressTestFlow(seed, ipProtocol, netip.AddrPortFrom(netip.MustParseAddr("100.80.1.2"), port).String())
					decision := test.policy.ResolveEgress(flow)
					badge := device.BridgeListenerReach(bridgeState, listenersTestListed, viewer, protocolNumber, port, time.UnixMilli(egressTestTimeMs), nil)
					// what admitted the hook's flow: nothing, the listeners rule's tag, DESIGN's allow-all for an untagged
					// source with no document, or a rule. The evaluation reads the host's own addresses as unknown, so
					// rule 0 holds a daemon port everywhere, which the host's hook, knowing them, holds at its own
					want := device.BridgeListenerReachRule
					switch {
					case decision.Verdict == connect.EgressVerdictDeny:
						want = device.BridgeListenerReachBlocked
					case decision.RuleTag == listenersTestTag(seed, protocolNumber, port):
						want = device.BridgeListenerReachListenersRule
					case state == device.PostureEnforcingNoDocument && seed == egressTestUntagged:
						want = device.BridgeListenerReachAllowAll
					}
					if badge.Verdict != want {
						t.Errorf("state %v, viewer %d, %s/%d: badge %v, hook %+v", state, seed, ipProtocol, port, badge.Verdict, decision)
					}
				}
			}
		}
	}
	if badge := device.BridgeListenerReach(nil, nil, connect.Id{}, 6, 3000, time.Now(), nil); badge.Verdict != device.BridgeListenerReachBlocked {
		t.Errorf("no state: %v", badge)
	}
}

// A port an entry marks shared, a second socket binding it on a narrower address, admits no listeners flow whatever other
// entry names it, while DESIGN's allow-all keeps its 127.0.0.1; a set that turns a held port shared closes its listener
// flows, as a removal does; and the badge reads shared where the listeners rule would admit the viewer, blocked where it
// would not, and the allow-all's where that admits.
func TestBridgeListenersSharedPortAdmitsNoListenerFlow(t *testing.T) {
	listed := []device.BridgeListedPort{{Protocol: 6, Port: 3000, Shared: true}, {Protocol: 6, Port: 3000}, {Protocol: 17, Port: 3001}}
	test := newListenersEgressTest(t, device.PostureEnforcingDocument, listenersTestRules(t, nil), listed)
	tcp := connect.IpProtocolTcp
	test.expectDeny("a shared port", egressTestFlow(egressTestUntagged, tcp, "100.80.1.2:3000"))
	test.expectMap("a listed port beside it", egressTestFlow(egressTestUntagged, connect.IpProtocolUdp, "100.80.1.2:3001"),
		"192.168.77.10:3001", listenersTestTag(egressTestUntagged, 17, 3001))
	noDocument := newListenersEgressTest(t, device.PostureEnforcingNoDocument, listenersTestRules(t, nil), listed)
	noDocument.expectMap("the allow-all", egressTestFlow(egressTestUntagged, tcp, "100.80.1.2:3000"), "127.0.0.1:3000",
		egressTestHostedTag(egressTestUntagged, "100.80.1.2"))
	noDocument.expectDeny("a tagged subject by the listeners rule", egressTestFlow(egressTestTagged, tcp, "100.80.1.2:3000"))

	state := newListenersStateTest(t, true)
	if err := state.bridge.SetListedPorts([]device.BridgeListedPort{{Protocol: 6, Port: 3000}}, 1); err != nil {
		t.Fatal(err)
	}
	state.closer.take()
	if err := state.bridge.SetListedPorts([]device.BridgeListedPort{{Protocol: 6, Port: 3000}, {Protocol: 6, Port: 3000, Shared: true}}, 2); err != nil {
		t.Fatal(err)
	}
	want := []uint64{listenersTestTag(egressTestUntagged, 6, 3000), listenersTestTag(egressTestTagged, 6, 3000)}
	slices.Sort(want)
	if tags, _ := state.closer.take(); !slices.Equal(tags, want) {
		t.Errorf("a port turned shared closed %v, want %v", tags, want)
	}
	if ports, generation := state.bridge.ListedPorts(); len(ports) != 0 || generation != 2 {
		t.Errorf("the set holds %v at %d", ports, generation)
	}

	bridgeState := proto.Clone(test.input.BridgeState).(*bridge.BridgeState)
	bridgeState.Rules = listenersTestRules(t, nil)
	bridgeState.HasDocument = true
	at := time.UnixMilli(egressTestTimeMs)
	tagged := connect.Id(sidecartest.BridgeFixtureSidecarId(egressTestTagged))
	if badge := device.BridgeListenerReach(bridgeState, listed, tagged, 6, 3000, at, nil); badge.Verdict != device.BridgeListenerReachShared {
		t.Errorf("a shared port the listeners rule covers: %v", badge.Verdict)
	}
	if badge := device.BridgeListenerReach(bridgeState, listed, tagged, 17, 3001, at, nil); badge.Verdict != device.BridgeListenerReachBlocked {
		t.Errorf("a listed port the tagged row does not cover: %v", badge.Verdict)
	}
	sharedUdp := []device.BridgeListedPort{{Protocol: 17, Port: 3001, Shared: true}}
	if badge := device.BridgeListenerReach(bridgeState, sharedUdp, tagged, 17, 3001, at, nil); badge.Verdict != device.BridgeListenerReachBlocked {
		t.Errorf("a shared port no row covers: %v", badge.Verdict)
	}
	noDocumentState := proto.Clone(bridgeState).(*bridge.BridgeState)
	noDocumentState.HasDocument = false
	untagged := connect.Id(sidecartest.BridgeFixtureSidecarId(egressTestUntagged))
	if badge := device.BridgeListenerReach(noDocumentState, listed, untagged, 6, 3000, at, nil); badge.Verdict != device.BridgeListenerReachAllowAll {
		t.Errorf("the allow-all on a shared port: %v", badge.Verdict)
	}
}
