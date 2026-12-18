package device_test

import (
	"bytes"
	"context"
	"net"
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

// A direct authenticated caller of the measured role only. Even an
// active implicit policy cannot grant any general or forwarded reach.
func TestBridgeHarnessRestrictedReceiver(t *testing.T) {
	test := newEgressTest(t, device.BridgePolicyProfileHost, device.PostureEnforcingNoDocument, egressTestFixture())
	input := test.input
	caller := input.Rules.Subjects[0]
	grant := bytes.Repeat([]byte{7}, 32)
	expires := egressTestTimeMs + egressTestHourMs/2
	caller.Dial = []*bridge.BridgeRuleReach{{GrantId: grant, Expires: expires, Protocol: 6, Ports: []*bridge.BridgePortRange{{First: 22, Last: 22}}}}
	caller.Route, caller.Exit = nil, nil
	input.Rules.Subjects = nil
	input.Rules.HarnessCallers = []*bridge.BridgeRuleSubject{caller}
	endpoint := connect.NewEgressTcpEndpoint(func(context.Context, connect.BridgePrincipal) (net.Conn, error) {
		t.Error("a policy check opened a socket")
		return nil, net.ErrClosed
	})
	settings := device.DefaultBridgeSettings()
	settings.Clock = test.clock
	settings.DeviceSsh = &device.BridgeDeviceSsh{Agents: true, Endpoint: endpoint}
	policy := device.NewBridgeEgressPolicy(device.BridgePolicyProfileHost, settings)
	policy.Publish(input)
	flow := egressTestFlow(egressTestUntagged, connect.IpProtocolTcp, "100.80.1.2:22")
	contract := principalTestContractOf(7, principalTestSigned(t, principalTestDelegation()))
	flow.Principal = policy.VerifyPrincipalForTest(contract.sourceId, contract.sessionKey, contract.sealedNetwork, contract.sealedSubject, contract.delegation)
	flow.SourceSubjectSidecarHeld = true
	if flow.Principal == nil {
		t.Fatal("verified direct source rejected")
	}
	check := func(allowed bool) {
		t.Helper()
		decision := policy.ResolveEgress(flow)
		if allowed && (decision.Verdict != connect.EgressVerdictLocalTcp || decision.LocalTcp != endpoint || decision.Target.IsValid()) {
			t.Fatalf("private receiver unavailable: %+v", decision)
		}
		if !allowed && (decision.Verdict != connect.EgressVerdictDeny || decision.LocalTcp != nil || decision.Target.IsValid()) {
			t.Fatalf("authority escaped private role: %+v", decision)
		}
	}
	check(true)
	for _, addr := range []string{"100.80.1.2:5432", "100.80.1.2:80", "100.80.1.3:22", "192.168.50.12:443", "203.0.113.3:22"} {
		flow.To = netip.MustParseAddrPort(addr)
		check(false)
	}
	flow.To = netip.MustParseAddrPort("100.80.1.2:22")
	flow.SourceSubjectSidecarHeld = false
	check(false)
	flow.SourceSubjectSidecarHeld = true
	flow.SourceSubject = connect.NewId()
	check(false)
	flow.SourceSubject = contract.sealedSubject
	flow.Protocol = connect.IpProtocolUdp
	check(false)
	flow.Protocol = connect.IpProtocolTcp
	input.Overlay = []device.PostureOverlayEntry{{Kind: device.PostureOverlayGrantRevoke, Id: grant}}
	policy.Publish(input)
	check(false)
	input.Overlay = nil
	policy.Publish(input)
	check(true)
	test.clock.now = time.UnixMilli(expires)
	check(false)
	if got := policy.VerifyPrincipalForTest(contract.sourceId, contract.sessionKey, contract.sealedNetwork, contract.sealedSubject, contract.delegation); got != nil {
		t.Fatal("lapsed grant still admitted a new window")
	}
}

// Prove the sender's private /32 does not enter its normal router,
// cannot outlive a local refusal and is unavailable on unsupported roles.
func TestBridgeHarnessPrivateRoute(t *testing.T) {
	rules := routeTestFixture().Rules()
	entry := rules.Entries[2]
	entry.Links[0].TargetMemberId = nil
	rules.HarnessTargets = []*bridge.BridgeRuleEntry{entry}
	rules.Entries = rules.Entries[:2]
	raw, err := proto.Marshal(rules)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := device.ParseBridgeRules(raw, nil); err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr("100.80.1.4")
	peer := connect.Id(sidecartest.BridgeFixtureSidecarId(4))
	network := connect.Id(routeTestNetworkId)
	for _, profile := range []device.BridgePolicyProfile{device.BridgePolicyProfileHost, device.BridgePolicyProfileSdkHost, device.BridgePolicyProfileSdkProvider} {
		store := device.EnforcingPostureStoreForTest(t, raw, true)
		settings := device.DefaultBridgeSettings()
		settings.PolicyProfile = profile
		if profile == device.BridgePolicyProfileHost {
			settings.DeviceSsh = &device.BridgeDeviceSsh{}
		}
		bridge, err := device.NewBridge(t.Context(), store, nil, settings)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(bridge.Close)
		lookup := func() (device.BridgeSshRoute, bool) {
			if profile == device.BridgePolicyProfileHost {
				return bridge.EnclaveSshRoute(network, peer)
			}
			return bridge.AppSshRoute(network, peer, true)
		}
		route, ok := lookup()
		if profile == device.BridgePolicyProfileSdkProvider {
			if ok || bridge.SupportsDedicatedHarness() {
				t.Fatal("provider authorized a private target")
			}
			continue
		}
		if !ok || !route.Agents || route.Address.Addr() != addr || len(bridge.RouteTargets(addr)) != 0 || !bridge.SupportsDedicatedHarness() {
			t.Fatalf("private route for %v: %+v %t", profile, route, ok)
		}
		if _, ok := bridge.DeviceSshAddress(network, peer); ok {
			t.Fatal("inherited a device address")
		}
		bridge.SetLocalReachRefusals(3, []connect.Id{peer}, false)
		if _, ok := lookup(); ok {
			t.Fatal("refused peer still eligible")
		}
	}
	for _, edit := range []func(*bridge.BridgeRuleLink){
		func(link *bridge.BridgeRuleLink) { link.TargetMemberId = sidecartest.BridgeFixtureMemberId(4) },
		func(link *bridge.BridgeRuleLink) { link.TargetClientPublicKey = bytes.Repeat([]byte{7}, 32) },
		func(link *bridge.BridgeRuleLink) { link.RuleId = bytes.Repeat([]byte{9}, 32) },
		func(link *bridge.BridgeRuleLink) { link.Weight = 2 },
	} {
		bad := proto.CloneOf(rules)
		edit(bad.HarnessTargets[0].Links[0])
		data, err := proto.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := device.ParseBridgeRules(data, nil); err == nil {
			t.Fatal("mixed role decoded")
		}
	}
}
