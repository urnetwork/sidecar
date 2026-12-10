// The listeners rule at the hook (DESIGN-COMPUTE §26.7; bridge_listeners.go, bridge_egress_rules.go's rules 1 and 3):
// a listener row and a listed port admitted under rule 3 to a non-loopback address of this device and never
// 127.0.0.1; an unlisted port, another protocol, rule 0's port, a share's source and an ICMP echo refused; under rule 1
// the map's target; DESIGN's allow-all and a dial row keeping 127.0.0.1; no own non-loopback address denying; a removal
// closing those flows alone, an older set refused and a lost row closing its port's flows at the next state; at a NAT
// that fences as connect's does, a removal ending those live flows and no other, under either key, and alone moving the
// policy's generation; the hot path allocating nothing; and BridgeListenerReach agreeing with ResolveEgress over
// subjects, ports and sets. bridge_listeners_barrier_test.go holds a removal's order.

package device_test

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"sync"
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
			IdentityKeySha256: sidecartest.SigningKeyHashOf(sidecartest.SigningKeyOf(sidecartest.BridgeFixtureIdentityKey(seed)).PublicKey()),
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

// The status carries the listed set's generation (LSTN-M13-14): none on a bridge that took no set, which a rebuilt one
// is; a set's own, which a removal keeps and a refused older set leaves; so an app's sidecar role reads a hook that lost
// its set by a generation below the one it handed.
func TestBridgeStatusCarriesTheListedGeneration(t *testing.T) {
	test := newListenersStateTest(t, true)
	if generation := test.bridge.Status().ListedGeneration; generation != 0 {
		t.Fatalf("a bridge that took no set reads %d", generation)
	}
	if err := test.bridge.SetListedPorts([]device.BridgeListedPort{{Protocol: 6, Port: 3000}, {Protocol: 17, Port: 51820}}, 7); err != nil {
		t.Fatal(err)
	}
	if generation := test.bridge.Status().ListedGeneration; generation != 7 {
		t.Fatalf("after a set at 7 it reads %d", generation)
	}
	if err := test.bridge.RemoveListedPorts([]device.BridgeListedPort{{Protocol: 6, Port: 3000}}); err != nil {
		t.Fatal(err)
	}
	if err := test.bridge.SetListedPorts([]device.BridgeListedPort{{Protocol: 6, Port: 4000}}, 6); !errors.Is(err, device.ErrBridgeListedRefused) {
		t.Fatalf("an older set: %v", err)
	}
	if generation := test.bridge.Status().ListedGeneration; generation != 7 {
		t.Fatalf("after a removal and a refused older set it reads %d", generation)
	}
	rebuilt := newListenersStateTest(t, true)
	if generation := rebuilt.bridge.Status().ListedGeneration; generation != 0 {
		t.Fatalf("a rebuilt bridge reads %d", generation)
	}
}

// A fake provider NAT that fences as connect's LocalUserNat does (connect/ip_egress_fence.go, D-BRIDGE-21): a flow
// registers the decision its hook gave, CloseFlows ends the flows registered with the tag at a policy generation below
// the one the hook publishes at the call, no others, and a flow whose dial completed meets recheck before its first
// byte. stateTestCloser records the tags alone, so it cannot see a close that ends nothing.
type listenersTestNat struct {
	hook connect.EgressHook

	stateLock sync.Mutex
	flows     []*listenersTestFlow
}

// One flow of the NAT's, and its decision.
type listenersTestFlow struct {
	name     string
	flow     *connect.EgressFlow
	decision connect.EgressDecision
	ended    bool
}

// A NAT the bridge's hook is installed on until the test ends.
func newListenersTestNat(test *stateTest) *listenersTestNat {
	test.t.Helper()
	nat := &listenersTestNat{hook: test.bridge.EgressHook()}
	test.t.Cleanup(nat.hook.(connect.EgressHookBinder).BindFlowCloser(nat))
	return nat
}

// A flow the hook maps under tag, decided and not yet registered, its dial about to start: the gap CloseFlows cannot see.
func (self *listenersTestNat) decide(t *testing.T, name string, flow *connect.EgressFlow, tag uint64) *listenersTestFlow {
	t.Helper()
	decision := self.hook.ResolveEgress(flow)
	if decision.Verdict != connect.EgressVerdictMap || decision.RuleTag != tag || decision.PolicyGeneration != self.hook.PolicyGeneration() {
		t.Fatalf("%s: %+v, want a map tagged %d at generation %d", name, decision, tag, self.hook.PolicyGeneration())
	}
	return &listenersTestFlow{name: name, flow: flow, decision: decision}
}

// Registers a decided flow, which CloseFlows reaches from here on.
func (self *listenersTestNat) register(flow *listenersTestFlow) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.flows = append(self.flows, flow)
}

// Decides a flow the hook maps under tag, and registers it.
func (self *listenersTestNat) open(t *testing.T, name string, flow *connect.EgressFlow, tag uint64) {
	t.Helper()
	self.register(self.decide(t, name, flow, tag))
}

// connect.EgressFlowCloser, the fence with it.
func (self *listenersTestNat) CloseFlows(ruleTag uint64) int {
	published := self.hook.PolicyGeneration()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	closedCount := 0
	for _, flow := range self.flows {
		if !flow.ended && flow.decision.RuleTag == ruleTag && flow.decision.PolicyGeneration < published {
			flow.ended = true
			closedCount += 1
		}
	}
	return closedCount
}

// What a registered flow meets once its dial completed, before its first byte, whether it is kept: where the published
// generation passed its decision's, the hook decides it again, and only the same verdict and target keep it.
func (self *listenersTestNat) recheck(flow *listenersTestFlow) bool {
	published := self.hook.PolicyGeneration()
	decision := self.hook.ResolveEgress(flow.flow)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if flow.ended || published <= flow.decision.PolicyGeneration {
		return !flow.ended
	}
	if decision.Verdict != flow.decision.Verdict || decision.Target != flow.decision.Target || decision.PolicyGeneration < published {
		flow.ended = true
		return false
	}
	flow.decision = decision
	return true
}

// The names of the registered flows that stand, in the order they registered.
func (self *listenersTestNat) live() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := []string{}
	for _, flow := range self.flows {
		if !flow.ended {
			names = append(names, flow.name)
		}
	}
	return names
}

// Gives the tagged subject a listener row of every port too, so its flow to a map's listed port is the listeners rule's,
// under rule 1.
func listenersTestTaggedEveryPort(rules *bridge.BridgeRules) {
	for _, subject := range rules.GetSubjects() {
		if subject.GetTagged() {
			subject.Listener = []*bridge.BridgeRuleReach{{Protocol: 0}}
		}
	}
}

// §26.7's "closes those flows alone" at connect's fence, on every NAT the hook is installed on: a removal's closes come
// at a generation newer than its flows', so every live flow the listeners rule admitted to a removed port ends, whatever
// subject's it is, under rule 1 and rule 3, however many generations ago it was decided; and no other does, the rule's
// flows to the ports still listed among them, nor a map's own or rule 3's. SetListedPorts' removal, RemoveListedPorts'
// and a port turned shared each do; a port listed again admits flows that a later removal of another port leaves.
func TestBridgeListenersRemovalEndsItsLiveFlowsAtConnectsFence(t *testing.T) {
	test := newListenersStateTest(t, true)
	listenersTestSetState(t, test, true, listenersTestTaggedEveryPort)
	bridgeBridge := test.bridge
	first, second := newListenersTestNat(test), newListenersTestNat(test)
	tcp, udp := connect.IpProtocolTcp, connect.IpProtocolUdp
	open := func(name string, seed byte, ipProtocol connect.IpProtocol, port uint16, tag uint64) {
		t.Helper()
		for _, nat := range []*listenersTestNat{first, second} {
			nat.open(t, name, test.flow(seed, ipProtocol, netip.AddrPortFrom(netip.MustParseAddr("100.80.1.2"), port).String()), tag)
		}
	}
	expectLive := func(step string, names ...string) {
		t.Helper()
		for i, nat := range []*listenersTestNat{first, second} {
			if live := nat.live(); !slices.Equal(live, names) {
				t.Fatalf("%s: NAT %d keeps %v, want %v", step, i, live, names)
			}
		}
	}
	ports := func(listed ...device.BridgeListedPort) []device.BridgeListedPort { return listed }
	tcp3000, tcp4000, tcp8005 := device.BridgeListedPort{Protocol: 6, Port: 3000}, device.BridgeListedPort{Protocol: 6, Port: 4000}, device.BridgeListedPort{Protocol: 6, Port: 8005}
	udp3001 := device.BridgeListedPort{Protocol: 17, Port: 3001}
	if err := bridgeBridge.SetListedPorts(ports(tcp3000, tcp4000, tcp8005, udp3001), 1); err != nil {
		t.Fatal(err)
	}
	open("untagged 3000", egressTestUntagged, tcp, 3000, listenersTestTag(egressTestUntagged, 6, 3000))
	open("tagged 3000", egressTestTagged, tcp, 3000, listenersTestTag(egressTestTagged, 6, 3000))
	open("untagged 4000", egressTestUntagged, tcp, 4000, listenersTestTag(egressTestUntagged, 6, 4000))
	open("tagged 4000", egressTestTagged, tcp, 4000, listenersTestTag(egressTestTagged, 6, 4000))
	open("untagged udp 3001", egressTestUntagged, udp, 3001, listenersTestTag(egressTestUntagged, 17, 3001))
	open("tagged 8005 by the rule", egressTestTagged, tcp, 8005, listenersTestTag(egressTestTagged, 6, 8005))
	open("untagged 8005 by the map", egressTestUntagged, tcp, 8005, egressTestTag(egressTestUntagged, sidecartest.BridgeFixtureMapId(2)))
	open("untagged 22 by rule 3", egressTestUntagged, tcp, 22, egressTestHostedTag(egressTestUntagged, "100.80.1.2"))

	if err := bridgeBridge.SetListedPorts(ports(tcp3000, tcp8005, udp3001), 2); err != nil {
		t.Fatal(err)
	}
	expectLive("SetListedPorts without tcp 4000", "untagged 3000", "tagged 3000", "untagged udp 3001", "tagged 8005 by the rule",
		"untagged 8005 by the map", "untagged 22 by rule 3")

	// decided at the moved generation, so the removals below end it with the flows decided before it
	open("untagged 3000 later", egressTestUntagged, tcp, 3000, listenersTestTag(egressTestUntagged, 6, 3000))
	if err := bridgeBridge.RemoveListedPorts(ports(tcp8005)); err != nil {
		t.Fatal(err)
	}
	expectLive("RemoveListedPorts of tcp 8005", "untagged 3000", "tagged 3000", "untagged udp 3001", "untagged 8005 by the map",
		"untagged 22 by rule 3", "untagged 3000 later")

	shared3000 := tcp3000
	shared3000.Shared = true
	if err := bridgeBridge.SetListedPorts(ports(tcp3000, shared3000, udp3001), 3); err != nil {
		t.Fatal(err)
	}
	expectLive("tcp 3000 turned shared", "untagged udp 3001", "untagged 8005 by the map", "untagged 22 by rule 3")

	if err := bridgeBridge.SetListedPorts(ports(tcp3000, udp3001), 4); err != nil {
		t.Fatal(err)
	}
	open("untagged 3000 listed again", egressTestUntagged, tcp, 3000, listenersTestTag(egressTestUntagged, 6, 3000))
	if err := bridgeBridge.RemoveListedPorts(ports(udp3001)); err != nil {
		t.Fatal(err)
	}
	expectLive("RemoveListedPorts of udp 3001", "untagged 8005 by the map", "untagged 22 by rule 3", "untagged 3000 listed again")
}

// The listeners flows a subject's forwarding key admitted, which carry tags of their own (DESIGN-DETAILS 4.2.5), end at
// the fence with those its identity key admitted.
func TestBridgeListenersRemovalEndsAForwardingKeysLiveFlows(t *testing.T) {
	test := newListenersStateTest(t, true)
	test.log.Tick()
	state, stateLog := test.log.State(listenersTestRules(t, nil), true)
	state.Identities = stateTestIdentities(egressTestFixture())
	forwardTestIdentities(state.Identities, egressTestFixture())
	state.DaemonListeners = egressTestListeners
	if err := test.bridge.SetState(state, stateLog); err != nil {
		t.Fatal(err)
	}
	networkId := connect.Id(test.log.NetworkId())
	delegation := principalTestDelegation()
	delegation.NetworkId = networkId[:]
	delegation.TargetSidecarId = test.bridge.Decision().SidecarId
	delegation.NotAfterMs = egressTestTimeMs + 24*egressTestHourMs
	contract := principalTestContractOf(1, forwardTestSigned(t, delegation))
	principal := test.bridge.VerifyPrincipalForTest(contract.sourceId, contract.sessionKey, networkId, contract.sealedSubject, contract.delegation)
	if principal == nil {
		t.Fatal("the forwarding key admitted nothing")
	}
	forwarded := func(port string) *connect.EgressFlow {
		flow := test.flow(egressTestUntagged, connect.IpProtocolTcp, "100.80.1.2:"+port)
		flow.Principal = principal
		return flow
	}
	if err := test.bridge.SetListedPorts([]device.BridgeListedPort{{Protocol: 6, Port: 3000}, {Protocol: 6, Port: 4000}}, 1); err != nil {
		t.Fatal(err)
	}
	nat := newListenersTestNat(test)
	// 4000 is 0x0FA0 and 3000 0x0BB8
	nat.open(t, "forwarding key 4000", forwarded("4000"), forwardTestTag(egressTestUntagged, []byte{device.BridgeRuleListener, 6, 0x0F, 0xA0}))
	nat.open(t, "forwarding key 3000", forwarded("3000"), forwardTestTag(egressTestUntagged, []byte{device.BridgeRuleListener, 6, 0x0B, 0xB8}))
	nat.open(t, "identity key 4000", test.flow(egressTestUntagged, connect.IpProtocolTcp, "100.80.1.2:4000"), listenersTestTag(egressTestUntagged, 6, 4000))
	if err := test.bridge.RemoveListedPorts([]device.BridgeListedPort{{Protocol: 6, Port: 4000}}); err != nil {
		t.Fatal(err)
	}
	if live := nat.live(); !slices.Equal(live, []string{"forwarding key 3000"}) {
		t.Fatalf("live after the removal: %v", live)
	}
}

// A removal alone moves the policy's generation, by one, and republishes nothing: no change callback runs, and a flow
// between its dial and its first byte keeps the verdict and target it has, at the moved generation, unless the removal
// took its port. An addition, a set that only marks a port it never held shared, a refused set and the removal of a port
// the set does not hold move none.
func TestBridgeListenersOnlyARemovalMovesTheGeneration(t *testing.T) {
	test := newListenersStateTest(t, true)
	bridgeBridge := test.bridge
	nat := newListenersTestNat(test)
	generation := bridgeBridge.EgressHook().PolicyGeneration()
	expect := func(step string, want uint64) {
		t.Helper()
		if got := bridgeBridge.EgressHook().PolicyGeneration(); got != want {
			t.Fatalf("%s: generation %d, want %d", step, got, want)
		}
	}
	tcp3000, tcp4000 := device.BridgeListedPort{Protocol: 6, Port: 3000}, device.BridgeListedPort{Protocol: 6, Port: 4000}
	if err := bridgeBridge.RemoveListedPorts([]device.BridgeListedPort{tcp3000}); err != nil {
		t.Fatal(err)
	}
	expect("a removal before any set", generation)
	for i, ports := range [][]device.BridgeListedPort{{tcp3000}, {tcp3000, tcp4000}, {tcp3000, tcp4000}, {tcp3000, tcp4000, {Protocol: 6, Port: 5000, Shared: true}}} {
		if err := bridgeBridge.SetListedPorts(ports, uint64(i)+2); err != nil {
			t.Fatal(err)
		}
		expect("an addition", generation)
	}
	if err := bridgeBridge.SetListedPorts(nil, 1); !errors.Is(err, device.ErrBridgeListedRefused) {
		t.Fatalf("an older set: %v", err)
	}
	if err := bridgeBridge.SetListedPorts([]device.BridgeListedPort{{Protocol: 1, Port: 1}}, 9); !errors.Is(err, device.ErrBridgeListedRefused) {
		t.Fatalf("an echo's port: %v", err)
	}
	expect("a refused set", generation)
	if err := bridgeBridge.RemoveListedPorts([]device.BridgeListedPort{{Protocol: 17, Port: 3000}, {Protocol: 6, Port: 5000}}); err != nil {
		t.Fatal(err)
	}
	expect("a removal of ports the set does not hold", generation)

	tcp := connect.IpProtocolTcp
	removed := nat.decide(t, "removed", test.flow(egressTestUntagged, tcp, "100.80.1.2:4000"), listenersTestTag(egressTestUntagged, 6, 4000))
	listed := nat.decide(t, "listed", test.flow(egressTestUntagged, tcp, "100.80.1.2:3000"), listenersTestTag(egressTestUntagged, 6, 3000))
	hosted := nat.decide(t, "rule 3", test.flow(egressTestUntagged, tcp, "100.80.1.2:22"), egressTestHostedTag(egressTestUntagged, "100.80.1.2"))
	test.drainChanges()
	if err := bridgeBridge.SetListedPorts([]device.BridgeListedPort{tcp3000}, 9); err != nil {
		t.Fatal(err)
	}
	expect("a removal", generation+1)
	if status := bridgeBridge.Status(); status.PolicyGeneration != generation+1 || status.State != device.PostureEnforcingDocument {
		t.Fatalf("the status after a removal: %+v", status)
	}
	select {
	case <-test.changes:
		t.Fatal("a removal ran the change callbacks, as a publish does")
	default:
	}
	// each registered only now, so the removal's closes saw none of them
	for _, flow := range []*listenersTestFlow{removed, listed, hosted} {
		nat.register(flow)
		kept := nat.recheck(flow)
		if want := flow != removed; kept != want {
			t.Errorf("%s at its recheck: kept %t, want %t", flow.name, kept, want)
		}
		if kept && flow.decision.PolicyGeneration != generation+1 {
			t.Errorf("%s was kept at generation %d", flow.name, flow.decision.PolicyGeneration)
		}
	}
	if err := bridgeBridge.RemoveListedPorts([]device.BridgeListedPort{tcp3000, tcp4000}); err != nil {
		t.Fatal(err)
	}
	expect("the next removal", generation+2)
	if live := nat.live(); !slices.Equal(live, []string{"rule 3"}) {
		t.Fatalf("live after the last port left: %v", live)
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
