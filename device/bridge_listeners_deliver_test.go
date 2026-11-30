// Deliver at the host (DESIGN-COMPUTE §26.7's Delivery, D-LSTN-10, Q-LSTN-11; bridge_listeners.go; LSTN-M13-09): with a
// deliverer standing, the listeners rule's rule 3 flow is delivered, from the source's own overlay address, or from
// <block>.0.1 where its source is no address the config gives its principal, a translated client's <block>.0.46 among
// them; without one the non-loopback map stands; a map's flow keeps rule 1's target either way; SetDeliverer reaches
// every NAT the hook is installed on and each one bound later, and its removal takes the deliverer off each first,
// which ends what it delivered there; and TakeDeliveredReplies splits a batch in order, the taken packets the NATs'.

package device_test

import (
	"bytes"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/device"
)

// Rule 3's listeners flows with a deliverer: Deliver with no target under the listener tag, keeping the source's own
// address, else <block>.0.1; without one the own address's map; a map's flow keeps the map's target; and a flow the
// dial rows or the allow-all admit keeps today's 127.0.0.1.
func TestBridgeListenersDeliverWithADeliverer(t *testing.T) {
	test := newListenersEgressTest(t, device.PostureEnforcingDocument, listenersTestRules(t, nil), listenersTestListed)
	test.policy.SetDeliversForTest(true)
	deliver := func(name string, flow *connect.EgressFlow, source string) {
		t.Helper()
		decision := test.policy.ResolveEgress(flow)
		var want netip.Addr
		if source != "" {
			want = netip.MustParseAddr(source)
		}
		if decision.Verdict != connect.EgressVerdictDeliver || decision.Target.IsValid() || decision.DeliverSource != want ||
			decision.RuleTag != listenersTestTag(egressTestUntagged, 6, 3000) || decision.PolicyGeneration != test.policy.PolicyGeneration() {
			t.Errorf("%s: %+v, want a delivery from %q", name, decision, source)
		}
	}
	own := egressTestFlow(egressTestUntagged, connect.IpProtocolTcp, "100.80.1.2:3000")
	deliver("the source's own address", own, "")
	translated := egressTestFlow(egressTestUntagged, connect.IpProtocolTcp, "100.80.1.2:3000")
	translated.From = netip.MustParseAddrPort("100.80.0.46:41000")
	deliver("a translated client's <block>.0.46", translated, "100.80.0.1")
	outside := egressTestFlow(egressTestUntagged, connect.IpProtocolTcp, "100.80.1.2:3000")
	outside.From = netip.MustParseAddrPort("198.51.100.9:41000")
	deliver("a source outside the block", outside, "100.80.0.1")
	another := egressTestFlow(egressTestUntagged, connect.IpProtocolTcp, "100.80.1.2:3000")
	another.From = netip.MustParseAddrPort("100.80.1.9:41000")
	deliver("another client's address", another, "100.80.0.1")
	// a map's flow keeps rule 1's target, and the dial rows' flow its 127.0.0.1
	test.expectMap("a dial row's port", egressTestFlow(egressTestUntagged, connect.IpProtocolTcp, "100.80.1.2:22"), "127.0.0.1:22",
		egressTestHostedTag(egressTestUntagged, "100.80.1.2"))
	test.policy.SetDeliversForTest(false)
	test.expectMap("no deliverer", own, "192.168.77.10:3000", listenersTestTag(egressTestUntagged, 6, 3000))
}

// A fake provider NAT: its closer, and the deliverer it holds, and the replies it takes, those whose first payload
// byte is its mark.
type deliverTestNat struct {
	mark byte

	stateLock  sync.Mutex
	deliverers []connect.EgressDeliverer
	tags       []uint64
}

func (self *deliverTestNat) CloseFlows(ruleTag uint64) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.tags = append(self.tags, ruleTag)
	return 0
}

func (self *deliverTestNat) SetEgressDeliverer(deliverer connect.EgressDeliverer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.deliverers = append(self.deliverers, deliverer)
}

func (self *deliverTestNat) DeliverReply(packet []byte) bool {
	return len(packet) == 21 && packet[20] == self.mark
}

// The deliverers SetEgressDeliverer was handed, in order.
func (self *deliverTestNat) handed() []connect.EgressDeliverer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.deliverers)
}

// A deliverer that writes nowhere.
type deliverTestDeliverer struct{}

func (self *deliverTestDeliverer) WritePacket(packet []byte) error {
	return nil
}

// SetDeliverer hands the deliverer to every NAT bound and to one bound after; the hook answers Deliver only while one
// stands; its removal takes it off each NAT, which ends the flows delivered there (C5's amendment), and the hook maps
// again; a NAT that offers no delivery is passed over.
func TestBridgeSetDelivererReachesEveryNat(t *testing.T) {
	test := newListenersStateTest(t, true)
	bridgeBridge := test.bridge
	if err := bridgeBridge.SetListedPorts([]device.BridgeListedPort{{Protocol: 6, Port: 3000}}, 1); err != nil {
		t.Fatal(err)
	}
	binder := bridgeBridge.EgressHook().(connect.EgressHookBinder)
	first := &deliverTestNat{mark: 1}
	t.Cleanup(binder.BindFlowCloser(first))
	flow := test.flow(egressTestUntagged, connect.IpProtocolTcp, "100.80.1.2:3000")
	if decision := bridgeBridge.EgressHook().ResolveEgress(flow); decision.Verdict != connect.EgressVerdictMap {
		t.Fatalf("before a deliverer: %+v", decision)
	}
	deliverer := &deliverTestDeliverer{}
	bridgeBridge.SetDeliverer(deliverer)
	if handed := first.handed(); len(handed) != 1 || handed[0] != deliverer {
		t.Fatalf("the bound NAT was handed %v", handed)
	}
	second := &deliverTestNat{mark: 2}
	t.Cleanup(binder.BindFlowCloser(second))
	if handed := second.handed(); len(handed) != 1 || handed[0] != deliverer {
		t.Fatalf("a NAT bound later was handed %v", handed)
	}
	if decision := bridgeBridge.EgressHook().ResolveEgress(flow); decision.Verdict != connect.EgressVerdictDeliver {
		t.Fatalf("with a deliverer: %+v", decision)
	}
	bridgeBridge.SetDeliverer(nil)
	for _, nat := range []*deliverTestNat{first, second} {
		if handed := nat.handed(); len(handed) == 0 || handed[len(handed)-1] != nil {
			t.Errorf("a NAT kept its deliverer: %v", handed)
		}
	}
	if decision := bridgeBridge.EgressHook().ResolveEgress(flow); decision.Verdict != connect.EgressVerdictMap {
		t.Fatalf("after the deliverer's removal: %+v", decision)
	}
	// a NAT bound once none stands is handed none
	third := &deliverTestNat{mark: 3}
	t.Cleanup(binder.BindFlowCloser(third))
	if handed := third.handed(); len(handed) != 0 {
		t.Errorf("a NAT bound with none standing was handed %v", handed)
	}
}

// A packet of 21 bytes whose last is mark, from the message pool.
func deliverTestPacket(mark byte) []byte {
	packet := make([]byte, 21)
	packet[0] = 0x45
	packet[20] = mark
	return connect.MessagePoolCopy(packet)
}

// TakeDeliveredReplies hands each packet to the NATs, removes what one takes and answers the rest in order, in the
// batch's own array; with no deliverer standing it answers the batch as it is.
func TestBridgeTakeDeliveredRepliesSplitsInOrder(t *testing.T) {
	test := newListenersStateTest(t, true)
	bridgeBridge := test.bridge
	binder := bridgeBridge.EgressHook().(connect.EgressHookBinder)
	first, second := &deliverTestNat{mark: 1}, &deliverTestNat{mark: 2}
	t.Cleanup(binder.BindFlowCloser(first))
	t.Cleanup(binder.BindFlowCloser(second))
	batch := func() [][]byte {
		return [][]byte{deliverTestPacket(9), deliverTestPacket(1), deliverTestPacket(8), deliverTestPacket(2), deliverTestPacket(7)}
	}
	untouched := batch()
	if kept := bridgeBridge.TakeDeliveredReplies(untouched); len(kept) != 5 {
		t.Fatalf("with no deliverer: %d kept", len(kept))
	}
	bridgeBridge.SetDeliverer(&deliverTestDeliverer{})
	packets := batch()
	kept := bridgeBridge.TakeDeliveredReplies(packets)
	marks := []byte{}
	for _, packet := range kept {
		marks = append(marks, packet[20])
	}
	if !bytes.Equal(marks, []byte{9, 8, 7}) || &kept[0] != &packets[0] {
		t.Fatalf("kept %v", marks)
	}
	for _, packet := range kept {
		connect.MessagePoolReturn(packet)
	}
	for _, packet := range untouched {
		connect.MessagePoolReturn(packet)
	}
}
