//go:build sidecar_testhooks

// §17.8's order at a removal from the listed set (DESIGN-COMPUTE §26.7, D-BRIDGE-21; bridge_listeners.go), by the
// driver's barriers: the smaller set is swapped in first, then the policy's generation moves, then the closes run, so a
// flow decided before the swap and dialing across it is caught by connect's recheck, and one decided after it by neither.
// What lands between the move and the closes changes nothing they end: a port listed again there keeps the flows decided
// since, and a state that drops a subject there leaves none of its flows at the removed port.

package device_test

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A bridge whose set lists tcp 3000 and 4000, every subject's listener rows of every port, a NAT that fences as
// connect's does, and the driver its barriers reach.
type listenersBarrierTest struct {
	*stateTest
	driver *sidecartest.BarrierDriver
	actors *sidecartest.ActorTable
	nat    *listenersTestNat
	// the removal of tcp 4000, nil before it starts
	removal *sidecartest.ActorRun
}

func newListenersBarrierTest(t *testing.T) *listenersBarrierTest {
	t.Helper()
	driver := sidecartest.NewBarrierDriver(nil)
	t.Cleanup(driver.Close)
	actors := sidecartest.NewActorTable(sidecartest.NewFakeClock(sidecartest.DefaultClockStart()), driver)
	remove, err := sidecartest.InstallTestHooks(nil, driver.Hit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)
	test := newListenersStateTest(t, true)
	listenersTestSetState(t, test, true, listenersTestTaggedEveryPort)
	if err := test.bridge.SetListedPorts([]device.BridgeListedPort{{Protocol: 6, Port: 3000}, {Protocol: 6, Port: 4000}}, 1); err != nil {
		t.Fatal(err)
	}
	return &listenersBarrierTest{stateTest: test, driver: driver, actors: actors, nat: newListenersTestNat(test)}
}

// Holds the next arrival at each of the sites.
func (self *listenersBarrierTest) arm(sites ...string) {
	self.t.Helper()
	for _, site := range sites {
		if err := self.driver.Arm(site, "", 0); err != nil {
			self.t.Fatal(err)
		}
	}
}

// Starts the removal of tcp 4000 from the set.
func (self *listenersBarrierTest) startRemoval() {
	self.t.Helper()
	self.removal = self.driver.Start(self.actors.Actor(self.t.Context(), "remover"), func() error {
		return self.bridge.RemoveListedPorts([]device.BridgeListedPort{{Protocol: 6, Port: 4000}})
	})
}

// Waits until the removal is held at site.
func (self *listenersBarrierTest) awaitHeldAt(site string) {
	self.t.Helper()
	if err := self.driver.AwaitHeldOrEnded(self.t.Context(), site, "", self.removal); err != nil {
		self.t.Fatal(err)
	}
}

// Lets the removal on from site.
func (self *listenersBarrierTest) release(site string) {
	self.t.Helper()
	if err := self.driver.Release(site); err != nil {
		self.t.Fatal(err)
	}
}

// Lets the removal on from site, its last hold, and waits for its end.
func (self *listenersBarrierTest) finish(site string) {
	self.t.Helper()
	self.release(site)
	<-self.removal.Ended()
	if err := self.removal.Err(); err != nil {
		self.t.Fatal(err)
	}
	if violations := self.driver.Violations(); len(violations) != 0 {
		self.t.Errorf("the sites broke the naming rule: %v", violations)
	}
}

// The subject's TCP flow to the host's port, which the listeners rule decides, and its tag.
func (self *listenersBarrierTest) listenerFlow(seed byte, port uint16) (*connect.EgressFlow, uint64) {
	address := netip.AddrPortFrom(netip.MustParseAddr("100.80.1.2"), port)
	return self.flow(seed, connect.IpProtocolTcp, address.String()), listenersTestTag(seed, 6, port)
}

// Swap, then a newer generation, then the closes: between the first two the smaller set already refuses a new flow, at
// the generation the removal found; between the last two the generation has moved and no flow has ended yet; and then
// the live flow ends at the moved generation, while one decided before the swap that registers only after the closes,
// the gap they cannot see, is refused at its recheck.
func TestBridgeListenersRemovalSwapsThenMovesTheGenerationThenCloses(t *testing.T) {
	test := newListenersBarrierTest(t)
	hook := test.bridge.EgressHook()
	flow, tag := test.listenerFlow(egressTestUntagged, 4000)
	test.nat.open(t, "live", flow, tag)
	dialing := test.nat.decide(t, "dialing", flow, tag)
	generation := hook.PolicyGeneration()

	moving := sidecartest.BarrierSite("bridge_egress.advance.before", "")
	closing := sidecartest.BarrierSite("bridge_listeners.close.before", "")
	test.arm(moving, closing)
	test.startRemoval()
	test.awaitHeldAt(moving)
	if ports, _ := test.bridge.ListedPorts(); !slices.Equal(ports, []device.BridgeListedPort{{Protocol: 6, Port: 3000}}) {
		t.Fatalf("the set while the generation is about to move: %v", ports)
	}
	if decision := hook.ResolveEgress(flow); decision.Verdict != connect.EgressVerdictDeny || decision.PolicyGeneration != generation {
		t.Fatalf("a flow between the swap and the move: %+v, want a deny at generation %d", decision, generation)
	}
	test.release(moving)
	test.awaitHeldAt(closing)
	if moved := hook.PolicyGeneration(); moved != generation+1 {
		t.Fatalf("generation %d before the closes, %d before the removal", moved, generation)
	}
	if live := test.nat.live(); !slices.Equal(live, []string{"live"}) {
		t.Fatalf("live before the closes: %v", live)
	}
	if decision := hook.ResolveEgress(flow); decision.Verdict != connect.EgressVerdictDeny || decision.PolicyGeneration != generation+1 {
		t.Fatalf("a flow before the closes: %+v, want a deny at generation %d", decision, generation+1)
	}
	test.finish(closing)
	if live := test.nat.live(); len(live) != 0 {
		t.Fatalf("live after the closes: %v", live)
	}
	tags, generations := test.closer.take()
	if !slices.Contains(tags, tag) {
		t.Fatalf("closed %v, want %d among them", tags, tag)
	}
	for _, closedAt := range generations {
		if closedAt != generation+1 {
			t.Fatalf("a close at generation %d", closedAt)
		}
	}
	test.nat.register(dialing)
	if test.nat.recheck(dialing) {
		t.Fatal("a flow dialing across the removal kept its decision at its recheck")
	}
}

// A port listed again while its removal's closes wait: the flow the later set admits, at the moved generation, outlives
// them, and the flow the removal is for ends.
func TestBridgeListenersPortListedAgainKeepsItsNewFlows(t *testing.T) {
	test := newListenersBarrierTest(t)
	flow, tag := test.listenerFlow(egressTestUntagged, 4000)
	test.nat.open(t, "before the removal", flow, tag)
	closing := sidecartest.BarrierSite("bridge_listeners.close.before", "")
	test.arm(closing)
	test.startRemoval()
	test.awaitHeldAt(closing)
	if err := test.bridge.SetListedPorts([]device.BridgeListedPort{{Protocol: 6, Port: 3000}, {Protocol: 6, Port: 4000}}, 2); err != nil {
		t.Fatal(err)
	}
	test.nat.open(t, "listed again", flow, tag)
	test.finish(closing)
	if live := test.nat.live(); !slices.Equal(live, []string{"listed again"}) {
		t.Fatalf("live after the closes: %v", live)
	}
}

// A state that drops a subject while a removal's closes wait: its publish closes the subject's flows at the ports still
// listed, and the removal's tags, the subject's among them, its flows at the removed port, so it keeps none.
func TestBridgeListenersStateDroppingASubjectKeepsNoneOfItsFlows(t *testing.T) {
	test := newListenersBarrierTest(t)
	for _, seed := range []byte{egressTestUntagged, egressTestTagged} {
		for _, port := range []uint16{3000, 4000} {
			flow, tag := test.listenerFlow(seed, port)
			name := "untagged"
			if seed == egressTestTagged {
				name = "tagged"
			}
			if port == 4000 {
				name += " at the removed port"
			}
			test.nat.open(t, name, flow, tag)
		}
	}
	closing := sidecartest.BarrierSite("bridge_listeners.close.before", "")
	test.arm(closing)
	test.startRemoval()
	test.awaitHeldAt(closing)
	listenersTestSetState(t, test.stateTest, true, func(rules *bridge.BridgeRules) {
		rules.Subjects = slices.DeleteFunc(rules.GetSubjects(), func(subject *bridge.BridgeRuleSubject) bool {
			return bytes.Equal(subject.GetSidecarId(), sidecartest.BridgeFixtureSidecarId(egressTestTagged))
		})
	})
	if live := test.nat.live(); !slices.Equal(live, []string{"untagged", "untagged at the removed port", "tagged at the removed port"}) {
		t.Fatalf("live after the state's publish: %v", live)
	}
	test.finish(closing)
	if live := test.nat.live(); !slices.Equal(live, []string{"untagged"}) {
		t.Fatalf("live after the closes: %v", live)
	}
}
