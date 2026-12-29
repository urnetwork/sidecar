//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"reflect"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An agent of ours is told of the tunnel what bridge_list answers: the state, the blocks, its device's addresses and the
// egress mode, and none of the exits, the routes or whether it is up.
func TestAgentTunnelViewIsBridgeLists(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	component := world.component()
	if view, err := component.agentTunnelView(); err != nil || !reflect.DeepEqual(view, &TunnelView{}) {
		t.Errorf("before a compile: %+v, %v", view, err)
	}
	rules, err := proto.Marshal(&bridge.BridgeRules{
		Addresses: []uint32{testBridgeIpv4(100, 72, 3, 7), testBridgeIpv4(100, 65, 3, 7)},
		Entries:   []*bridge.BridgeRuleEntry{{Prefix: testBridgePrefix(100, 72, 1, 9, 32), Kind: bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK}},
		Egress:    &bridge.BridgeRuleEgress{Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, Exits: []*bridge.BridgeRuleLink{{TargetSidecarId: world.peer.sidecarId.Bytes()}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	drainUntil := world.clock.Now().Add(time.Hour)
	func() {
		component.stateLock.Lock()
		defer component.stateLock.Unlock()
		component.sink = &testBridgeSink{events: world.events, decision: BridgeSinkDecision{State: BridgeSinkEnforcing}}
		component.compiled = &BridgeCompiled{
			State: &bridge.BridgeState{HasDocument: true, Rules: rules, Names: map[string]uint32{"lantern": testBridgeIpv4(100, 72, 1, 9)}},
			Block: &bridge.BridgeBlock{Ipv4Prefix: testBridgePrefix(100, 72, 0, 0, 16), PreviousPrefix: testBridgePrefix(100, 65, 0, 0, 16), DrainUntil: drainUntil.UnixMilli()},
		}
	}()
	want := &TunnelView{State: "enforcing_doc", Block: "100.72.0.0/16", PreviousBlock: "100.65.0.0/16", Addresses: []string{"100.72.3.7", "100.65.3.7"}, EgressMode: "exits"}
	if view, err := component.agentTunnelView(); err != nil || !reflect.DeepEqual(view, want) {
		t.Errorf("%+v, %v, want %+v", view, err, want)
	}
}

// Where the app has the bridge, as on a phone, the address and the block are the log's.
func TestAgentTunnelViewReadsTheLog(t *testing.T) {
	team := newTestTeamRoleNet(t)
	if view := team.view().agentTunnelView(); !reflect.DeepEqual(view, &TunnelView{Block: "100.80.0.0/16"}) {
		t.Errorf("no address: %+v", view)
	}
	team.hold(team.net.owner.sidecarId, testBridgeIpv4(100, 80, 3, 7))
	if view := team.view().agentTunnelView(); !reflect.DeepEqual(view, &TunnelView{Block: "100.80.0.0/16", Addresses: []string{"100.80.3.7"}}) {
		t.Errorf("an address: %+v", view)
	}
}

// A network that knows this device's address in it.
type testTunnelNetwork struct {
	*harnessTestNetwork
	view *TunnelView
}

func (self *testTunnelNetwork) tunnelView(context.Context) (*TunnelView, error) {
	return self.view, nil
}

// The agent's shell is handed the view, and one of a network that knows none has nothing to show.
func TestShellShowsTheTunnel(t *testing.T) {
	known := &TunnelView{Block: "100.72.0.0/16"}
	for _, tunneled := range []bool{true, false} {
		shell, network, _ := newTestHarnessShell()
		args := &HarnessArgs{Network: network}
		if tunneled {
			args.Network = &testTunnelNetwork{harnessTestNetwork: network, view: known}
		}
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec()}, args)
		agent := world.agent(t, &HarnessAgentSpec{Tools: []string{HarnessToolUrBash}})
		world.router.script(harnessToolsCall(shellCall("a", "help")), harnessTextCall("Done."))
		harnessPromptIdle(t, agent, "go on")
		harnessAwaitIdle(t, agent)
		shell.stateLock.Lock()
		tunnel := shell.lastScript.Tunnel
		shell.stateLock.Unlock()
		if (tunnel != nil) != tunneled {
			t.Fatalf("a network that knows %t: the script can ask %t", tunneled, tunnel != nil)
		}
		if tunneled {
			if view, err := tunnel(t.Context()); err != nil || view != known {
				t.Errorf("%+v, %v", view, err)
			}
		}
	}
}
