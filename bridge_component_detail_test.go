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

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Plans the save of a document whose one rule lets a member dial its own devices' port. The rule's port is only in the
// plan's local policy.
func (self *testBridgeComponentWorld) planPortRule(port uint32) *AclSavePlan {
	self.t.Helper()
	ctx := self.t.Context()
	state := self.net.log.State()
	head, err := self.heads.ReadConfigHead(ctx, state.Base().GetConfigVersion(), state.Base().GetConfigHeadSha256())
	if err != nil {
		self.t.Fatal(err)
	}
	// the port seeds what the save draws, so a failing run saves the same again
	plan, err := PlanAclSave(ctx, &AclSaveInput{
		Policy: []byte(fmt.Sprintf(`{"grants":[{"src":["autogroup:member"],"dst":["autogroup:self"],"allow":["dial"],"ip":["tcp:%d"]}]}`, port)),
		Head:   head, State: state, Now: self.clock.Now(), Random: mathrand.NewChaCha8([32]byte{byte(port)}),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return plan
}

// Saves plan as an admin does: the base stands at the answered position and the world's client holds it.
func (self *testBridgeComponentWorld) savePlan(plan *AclSavePlan) uint64 {
	self.t.Helper()
	self.net.writerFold(self.net.owner, plan.Head, self.net.log.State().Base().GetFoldedThrough())
	func() {
		self.heads.stateLock.Lock()
		defer self.heads.stateLock.Unlock()
		self.heads.forged = plan.Head
	}()
	self.publish()
	self.caughtUp(self.client)
	return self.net.n
}

// Saves such a rule for port, and answers its position and the local policy that has the port, which no device read yet.
func (self *testBridgeComponentWorld) savePortRule(port uint32) (uint64, *AclLocalPolicy) {
	self.t.Helper()
	plan := self.planPortRule(port)
	return self.savePlan(plan), plan.Local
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

// A world whose component has its device role and the first state in it, and follows the world's aclLocal, nil so far.
func newTestBridgeDetailWorld(t *testing.T) (*testBridgeComponentWorld, *BridgeComponent) {
	t.Helper()
	aclCompiler := configAclCompiler.Load()
	world := newTestBridgeComponentWorld(t)
	// the world's own keeps the log's rows as they are, which a saved document is compiled over
	t.Cleanup(RegisterConfigAclCompiler(func(head *ConfigHead, rows *ConfigCompileRows) (*protocol.AclRows, error) {
		if len(head.File(ConfigHeadPolicyPath)) == 0 {
			return rows.AclStatements, nil
		}
		return (*aclCompiler)(head, rows)
	}))
	world.aclLocal = NewMonitorValue[*AclLocalPolicy](nil)
	component := world.component()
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
	return world, component
}

// Holds what the device role has once the tip is n, handedCount states at which were handed to it: the state at wantN,
// which opens the ports want.
func (self *testBridgeComponentWorld) requirePorts(component *BridgeComponent, what string, n uint64, handedCount int, wantN uint64, want ...uint32) {
	self.t.Helper()
	if 0 < handedCount {
		self.events.waitFor(self.t, what, func(string) bool {
			handed := slices.DeleteFunc(self.events.list(), func(event string) bool { return !strings.HasPrefix(event, fmt.Sprintf("state %d ", n)) })
			return handedCount <= len(handed)
		})
	}
	if at, ports := self.portsInForce(component, n); at != wantN || !slices.Equal(ports, want) {
		self.t.Fatalf("%s: the state at %d opens the ports %v, want the one at %d and %v after %v", what, at, ports, wantN, want, self.events.list())
	}
}

// A save's base stands before this device has read its rules' ports. The state in force, and so the flows under it,
// stays until they are read, and then the new state comes with them and no compile between that knew no port. The first
// compile, which has no flows to keep, runs at once and again with the ports; and ports that are never read close the
// rule after DetailTimeout. A compile without them would drop every flow of a rule with ports at every save.
func TestACompileWaitsForANewBasesPorts(t *testing.T) {
	world, component := newTestBridgeDetailWorld(t)
	require := func(what string, n uint64, handedCount int, wantN uint64, want ...uint32) {
		t.Helper()
		world.requirePorts(component, what, n, handedCount, wantN, want...)
	}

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

// The ports may be read at the very moment that the component looks for them: as it finds that it has to wait, or as a
// compile takes the policy before them. Neither misses them. Missed, the first would keep the old state for all of
// DetailTimeout, and the second would keep the rule closed until something else wanted a compile.
func TestACompileMissesNoPortsThatComeAsItLooks(t *testing.T) {
	world, component := newTestBridgeDetailWorld(t)
	plan := world.planPortRule(8080)
	world.aclLocalNext.Store(plan.Local)
	first := world.savePlan(plan)
	world.requirePorts(component, "with the port that came as the wait began", first, 1, first, 8080)

	second, _ := world.savePortRule(8081)
	world.aclLocal.Set(nil)
	world.requirePorts(component, "before the timeout", second, 0, first, 8080)
	world.clock.Advance(world.settings.DetailTimeout)
	world.requirePorts(component, "after the timeout", second, 1, second)

	// after a compile that knew no port the next one waits for none, so it is the compile that reads the policy
	plan = world.planPortRule(8082)
	world.aclLocalNext.Store(plan.Local)
	third := world.savePlan(plan)
	world.requirePorts(component, "with the port that came as the compile ran", third, 2, third, 8082)
}
