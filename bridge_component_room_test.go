//go:build !ios_extension && !sidecar_http

// A device role whose store keeps nothing, as on a full disk: the component hands it its anchor and its state again
// until it keeps them, though the network's log stands still.

package sidecar

import (
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The world's role over a store that keeps nothing while it is full. As a posture does, it refuses each state while it
// has no anchor.
type testBridgeFullSink struct {
	*testBridgeSink
	full atomic.Bool
}

func (self *testBridgeFullSink) SetPending(pending *bridge.Pending) error {
	if self.full.Load() {
		return fmt.Errorf("%w: no room", ErrBridgeStateNotKept)
	}
	return self.testBridgeSink.SetPending(pending)
}

func (self *testBridgeFullSink) SetState(state *bridge.BridgeState, log *BridgeStateLog) error {
	if self.Decision().State == BridgeSinkLegacy {
		return errors.New("no anchor")
	}
	if self.full.Load() {
		return fmt.Errorf("%w: no room", ErrBridgeStateNotKept)
	}
	return self.testBridgeSink.SetState(state, log)
}

// A daemon whose disk is full as its bridge is built, and one whose disk fills after the anchor was kept, enforce the
// network's state once there is room, with nothing new in the network's log. Before that a device's bridge stayed
// closed until somebody changed the network.
func TestBridgeComponentHandsItsRoleAgainWhatItDidNotKeep(t *testing.T) {
	for _, scenario := range []struct {
		name     string
		anchored bool
	}{
		{name: "no anchor kept"},
		{name: "the anchor kept, and no state", anchored: true},
	} {
		func(t *testing.T) {
			world := newTestBridgeComponentWorld(t)
			sink := &testBridgeFullSink{testBridgeSink: world.sink}
			if scenario.anchored {
				world.sink.decision.State = BridgeSinkPending
			}
			held := sink.Decision().State
			sink.full.Store(true)
			component := world.component()
			if err := component.SetDeviceRole(sink); err != nil {
				t.Fatal(err)
			}
			wait := world.settings.CompileRetryInterval
			for tryCount := uint64(1); tryCount <= 2; tryCount += 1 {
				world.settle(component)
				if status := component.Status(); status.CompileErrorCount != tryCount || sink.Decision().State != held {
					t.Fatalf("%s: try %d on the full disk: %+v, the role %v", scenario.name, tryCount, status, sink.Decision().State)
				}
				if tryCount == 2 {
					sink.full.Store(false)
				}
				world.clock.Advance(wait)
				wait *= 2
			}
			world.settle(component)
			n := world.client.KeptState().Pin().GetVersion()
			if decision := sink.Decision(); decision.State != BridgeSinkEnforcing || decision.StatePin.GetVersion() != n {
				t.Fatalf("%s: with room, the role is %v at %d, not at %d", scenario.name, decision.State, decision.StatePin.GetVersion(), n)
			}
			// what it kept is not handed again
			world.clock.Advance(2 * world.settings.CompileRetryMaxInterval)
			world.settle(component)
			states := 0
			for _, event := range world.events.list() {
				if strings.HasPrefix(event, "state ") {
					states += 1
				}
			}
			if status := component.Status(); states != 1 || status.CompileErrorCount != 2 {
				t.Fatalf("%s: %d states taken, %+v", scenario.name, states, status)
			}
		}(t)
	}
}
