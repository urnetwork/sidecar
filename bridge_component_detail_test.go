//go:build !ios_extension && !sidecar_http

// The wait of the bridge component's compile for the ports of a new base's rules (bridge_component.go's detailWaits).
// Synthetic values only.

package sidecar

import (
	"fmt"
	mathrand "math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Saves a document whose one rule lets a member dial its own devices' port, as an admin's save does: the base stands at
// the answered position and the world's client holds it, while the rule's port is only in the answered policy.
func (self *testBridgeComponentWorld) savePortRule(port uint32) (uint64, *AclLocalPolicy) {
	self.t.Helper()
	ctx := self.t.Context()
	state := self.net.log.State()
	head, err := self.heads.ReadConfigHead(ctx, state.Base().GetConfigVersion(), state.Base().GetConfigHeadSha256())
	if err != nil {
		self.t.Fatal(err)
	}
	plan, err := PlanAclSave(ctx, &AclSaveInput{
		Policy: []byte(fmt.Sprintf(`{"grants":[{"src":["autogroup:member"],"dst":["autogroup:self"],"allow":["dial"],"ip":["tcp:%d"]}]}`, port)),
		Head:   head, State: state, Now: self.clock.Now(), Random: mathrand.NewChaCha8([32]byte{byte(port)}),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.net.writerFold(self.net.owner, plan.Head, state.Base().GetFoldedThrough())
	func() {
		self.heads.stateLock.Lock()
		defer self.heads.stateLock.Unlock()
		self.heads.forged = plan.Head
	}()
	self.publish()
	self.caughtUp(self.client)
	return self.net.n, plan.Local
}

// The position of the state the device role holds and the ports it lets the member's other device dial, once the
// component has taken the entry at n and rests.
func (self *testBridgeComponentWorld) portsInForce(component *BridgeComponent, n uint64) (uint64, []uint32) {
	self.t.Helper()
	self.events.waitFor(self.t, fmt.Sprintf("the entry at %d", n), func(event string) bool {
		return strings.HasPrefix(event, "deltas ") && strings.HasSuffix(event, fmt.Sprint(n))
	})
	self.settle(component)
	self.sink.stateLock.Lock()
	defer self.sink.stateLock.Unlock()
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(self.sink.installed.GetRules(), rules); err != nil {
		self.t.Fatal(err)
	}
	ports := []uint32{}
	for _, subject := range rules.GetSubjects() {
		if !slices.Equal(subject.GetSidecarId(), self.peer.sidecarId.Bytes()) {
			continue
		}
		for _, row := range subject.GetDial() {
			for _, each := range row.GetPorts() {
				ports = append(ports, each.GetFirst())
			}
		}
	}
	return self.sink.installed.GetAuth().GetVersion(), ports
}

// A save's base stands before this device has read its rules' ports. The state in force, and so the flows under it,
// stays until they are read, and then the new state comes with them and no compile between that knew no port. The first
// compile, which has no flows to keep, runs at once and again with the ports; and ports that are never read close the
// rule after DetailTimeout. The compile used to run without them, dropping every flow of a rule with ports at every
// save, and stayed without them until the log's next entry.
func TestACompileWaitsForANewBasesPorts(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	world.aclLocal = NewMonitorValue[*AclLocalPolicy](nil)
	component := world.component()
	// what the device role holds once the tip is n, handedCount states at which were handed to it
	require := func(what string, n uint64, handedCount int, wantN uint64, want ...uint32) {
		t.Helper()
		if 0 < handedCount {
			world.events.waitFor(t, what, func(string) bool {
				handed := slices.DeleteFunc(world.events.list(), func(event string) bool { return !strings.HasPrefix(event, fmt.Sprintf("state %d ", n)) })
				return handedCount <= len(handed)
			})
		}
		if at, ports := world.portsInForce(component, n); at != wantN || !slices.Equal(ports, want) {
			state := world.client.State()
			acl, err := state.Acl()
			if err != nil {
				t.Fatal(err)
			}
			local := world.aclLocal.Value()
			t.Fatalf("%s: the state at %d opens the ports %v, want the one at %d and %v; document %t, dial rules %+v, detail held %t of %+v; compiled with detail %t from %p of %p, waiting %t, after %v",
				what, at, ports, wantN, want, acl.HasDocument(), acl.DialRules(AclSidecarSubject(world.peer.sidecarId), AclSidecarSubject(world.host.sidecarId), time.UnixMilli(state.TimeMs())),
				bridgeDetailHeld(state, local), local, component.compiledWhole, component.compiledLocal, local, component.detailWaiting, world.events.list())
		}
	}
	// a state names a sidecar that may dial only once its client is known
	component.bindings.Record(&BridgeBinding{
		SidecarId: world.peer.sidecarId, ClientId: testBridgeCompileClientId(world.peer, 1), IdentityPublicKey: world.peer.publicKey(), Generation: 1,
	}, world.clock.Now())
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	// the first state's head is read before a save replaces the one the world's heads answer
	start := world.net.n
	world.events.waitFor(t, "the first state", func(event string) bool { return strings.HasPrefix(event, fmt.Sprintf("state %d ", start)) })
	world.settle(component)

	first, local := world.savePortRule(8080)
	// no document before it, whose rules every device holds: this one waits too
	world.aclLocal.Set(local)
	require("with the first rule's port", first, 1, first, 8080)

	second, local := world.savePortRule(8081)
	require("with the older policy", second, 0, first, 8080)
	world.aclLocal.Set(nil)
	require("with the older policy withdrawn", second, 0, first, 8080)
	world.aclLocal.Set(local)
	require("with the second rule's port", second, 1, second, 8081)

	third, local := world.savePortRule(8082)
	world.aclLocal.Set(nil)
	require("before the timeout", third, 0, second, 8081)
	world.clock.Advance(world.settings.DetailTimeout)
	require("after the timeout", third, 1, third)
	world.aclLocal.Set(local)
	require("with the port read late", third, 2, third, 8082)

	// a device that holds no policy has none to wait for
	world.aclLocal.Set(nil)
	late := world.component()
	sink := &testBridgeSink{events: newTestBridgeEvents(), hook: testBridgeHook{}, decision: BridgeSinkDecision{State: BridgeSinkLegacy}}
	if err := late.SetDeviceRole(sink); err != nil {
		t.Fatal(err)
	}
	sink.events.waitFor(t, "a state without the ports", func(event string) bool { return strings.HasPrefix(event, fmt.Sprintf("state %d ", third)) })
}
