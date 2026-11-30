// A dedicated link to a compute exit (bridge_link_dedicated.go; QD-1478), on a bridge enforcing the route tests' rules
// with two compute exits beside them: ComputeExitLinks answers the links of the selector asked, by target, and none of
// another; a target the denials held past the state revoke and a route they reset leave its exit; and the dedicated
// link to a target builds once through its host, signed for as the posture's sidecar of its network, takes packets on
// the client it built, and ends with Close. A share link and no host are refused.

package device_test

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The route tests' rules with compute exits: sidecar:eight's exit over fixture target 8, route 2, and tag:exit's over
// targets 8 and 9, routes 2 and 3.
func dedicatedTestRules(t *testing.T) []byte {
	t.Helper()
	fixture := routeTestFixture()
	fixture.Egress = &sidecartest.BridgeRulesFixtureEgress{
		Mode:  bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS,
		Exits: []sidecartest.BridgeRulesFixtureLink{{Target: 8, Route: 2}, {Target: 9, Route: 3}},
	}
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(fixture.Bytes(), rules); err != nil {
		t.Fatal(err)
	}
	exits := rules.GetEgress().GetExits()
	rules.Egress = nil
	rules.ComputeExits = []*bridge.BridgeRuleComputeExit{
		{Exit: "sidecar:eight", Links: []*bridge.BridgeRuleLink{proto.Clone(exits[0]).(*bridge.BridgeRuleLink)}},
		{Exit: "tag:exit", Links: []*bridge.BridgeRuleLink{proto.Clone(exits[0]).(*bridge.BridgeRuleLink), proto.Clone(exits[1]).(*bridge.BridgeRuleLink)}},
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(rules)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// A bridge enforcing the rules, the route tests' settings and host.
func newDedicatedTest(t *testing.T) (*device.Bridge, *sidecartest.FakeBridgeHost, *device.BridgeSettings) {
	t.Helper()
	clock := sidecartest.NewFakeClock(time.UnixMilli(routeTestTimeMs))
	host := sidecartest.NewFakeBridgeHost(clock.Now().Add(7 * 24 * time.Hour))
	settings := device.DefaultBridgeSettings()
	settings.Clock = clock
	settings.ClockCheckInterval = 0
	settings.LinkSign = func(ctx context.Context, delegation *bridge.WindowDelegation) ([]byte, error) {
		return proto.Marshal(delegation)
	}
	settings.LinkTargetKey = func(ctx context.Context, targetSidecarId connect.Id, targetClientId connect.Id) ([]byte, error) {
		seed := targetClientId[1]
		return linkTestSignedBinding(t, routeTestNetworkId, seed, sidecartest.BridgeFixtureIdentityKey(seed), nil), nil
	}
	settings.LocalIpv4Networks = func() []netip.Prefix { return nil }
	bridgeBridge, err := device.NewBridge(context.Background(), device.EnforcingPostureStoreForTest(t, dedicatedTestRules(t), true), host, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bridgeBridge.Close)
	return bridgeBridge, host, settings
}

// The targets of links, in order.
func dedicatedTestTargets(links []*bridge.BridgeRuleLink) []connect.Id {
	targets := []connect.Id{}
	for _, link := range links {
		target, ok := device.BridgeComputeExitTarget(link)
		if !ok {
			return nil
		}
		targets = append(targets, target.ClientId)
	}
	return targets
}

func TestComputeExitLinksAreTheStateInForcesLessItsDenials(t *testing.T) {
	bridgeBridge, _, _ := newDedicatedTest(t)
	eight, nine := sidecartest.BridgeFixtureClientId(8), sidecartest.BridgeFixtureClientId(9)
	if targets := dedicatedTestTargets(bridgeBridge.ComputeExitLinks("tag:exit")); len(targets) != 2 || targets[0] != eight || targets[1] != nine {
		t.Fatalf("tag:exit's exits %v", targets)
	}
	if links := bridgeBridge.ComputeExitLinks("tag:elsewhere"); len(links) != 0 {
		t.Fatalf("a selector the rules hold no exit of: %v", links)
	}
	// a denial held past the state: the revoked exit leaves both selectors, the other stays
	if err := bridgeBridge.Revoke(bridge.SignedType_SIGNED_SIDECAR_REVOKE, sidecartest.BridgeFixtureSidecarId(8), bridgeBridge.Status().PinN+1); err != nil {
		t.Fatal(err)
	}
	if targets := dedicatedTestTargets(bridgeBridge.ComputeExitLinks("tag:exit")); len(targets) != 1 || targets[0] != nine {
		t.Fatalf("tag:exit's exits with 8 revoked: %v", targets)
	}
	if links := bridgeBridge.ComputeExitLinks("sidecar:eight"); len(links) != 0 {
		t.Fatalf("a revoked exit's selector: %v", links)
	}
	// a reset of the other exit's route leaves it too
	if err := bridgeBridge.Revoke(bridge.SignedType_SIGNED_BRIDGE_WITHDRAW, sidecartest.BridgeFixtureRouteId(3), bridgeBridge.Status().PinN+1); err != nil {
		t.Fatal(err)
	}
	if links := bridgeBridge.ComputeExitLinks("tag:exit"); len(links) != 0 {
		t.Fatalf("tag:exit's exits with 8 revoked and 9's route reset: %v", dedicatedTestTargets(links))
	}
}

func TestADedicatedLinkBuildsToItsTargetAndEnds(t *testing.T) {
	bridgeBridge, host, settings := newDedicatedTest(t)
	links := bridgeBridge.ComputeExitLinks("sidecar:eight")
	if len(links) != 1 {
		t.Fatalf("sidecar:eight's exits: %v", links)
	}
	target, ok := device.BridgeComputeExitTarget(links[0])
	if !ok {
		t.Fatal("the exit's link names no target")
	}
	decision := bridgeBridge.Decision()
	dedicated, err := device.NewBridgeDedicatedLink(context.Background(), host, settings, decision.NetworkId, decision.SidecarId, target)
	if err != nil {
		t.Fatal(err)
	}
	defer dedicated.Close()
	passes := dedicated.LinksForTest().WatchForTest()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var client connect.UserNatClient
	for client = dedicated.Client(); client == nil; client = dedicated.Client() {
		select {
		case <-passes:
		case <-ctx.Done():
			t.Fatal("the dedicated link never built")
		}
	}
	link, ok := client.(*sidecartest.FakeBridgeLink)
	if !ok || link.Target != target.ClientId || link.LocalSecurityBypass() {
		t.Fatalf("the dedicated link's client %T", client)
	}
	builds := host.Builds()
	if len(builds) != 1 || builds[0].Target != target.ClientId || !bytes.Equal(builds[0].Subject.Bytes(), decision.SidecarId) || builds[0].ShareAliases != nil {
		t.Fatalf("the host's builds %+v", builds)
	}
	delegation := &bridge.WindowDelegation{}
	if err := proto.Unmarshal(builds[0].Delegation, delegation); err != nil || !bytes.Equal(delegation.GetTargetSidecarId(), sidecartest.BridgeFixtureSidecarId(8)) ||
		!bytes.Equal(delegation.GetSubjectSidecarId(), decision.SidecarId) || !bytes.Equal(delegation.GetNetworkId(), decision.NetworkId) {
		t.Fatalf("the window client's delegation %v: %v", delegation, err)
	}
	if !client.SendPacket(connect.TransferPath{}, protocol.ProvideMode_Network, connect.MessagePoolCopy([]byte{0x45, 0}), time.Second) || len(link.Packets()) != 1 {
		t.Fatal("the dedicated link's client took no packet")
	}
	dedicated.Close()
	if !link.Closed() || dedicated.Client() != nil {
		t.Fatal("the dedicated link's client stayed open after Close")
	}
	dedicated.Close()

	if _, err := device.NewBridgeDedicatedLink(context.Background(), nil, settings, decision.NetworkId, decision.SidecarId, target); !errors.Is(err, device.ErrBridgeLinkRefused) {
		t.Errorf("a dedicated link with no host: %v", err)
	}
	share := target
	share.ShareId = connect.Id(sidecartest.BridgeFixtureSidecarId(3))
	if _, err := device.NewBridgeDedicatedLink(context.Background(), host, settings, decision.NetworkId, decision.SidecarId, share); !errors.Is(err, device.ErrBridgeLinkRefused) {
		t.Errorf("a dedicated link over a share: %v", err)
	}
}
