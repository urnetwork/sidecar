// A daemon's reserved overlay destination never falls back to a host
// dial or a map. Tests use synthetic rules and never dial a socket.

package device_test

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Test a registered endpoint and the missing-binding case, keeping the
// normal hosted map rule for a different service.
func TestBridgeDeviceSshOwnOverlay(t *testing.T) {
	test := newEgressTest(t, device.BridgePolicyProfileHost, device.PostureEnforcingNoDocument, egressTestFixture())
	endpoint := connect.NewEgressTcpEndpoint(func(context.Context, connect.BridgePrincipal) (net.Conn, error) {
		t.Error("resolving a rule must not open a service")
		return nil, net.ErrClosed
	})
	decide := func(binding *connect.EgressTcpEndpoint, flow *connect.EgressFlow) connect.EgressDecision {
		settings := device.DefaultBridgeSettings()
		settings.Clock = test.clock
		settings.DeviceSsh = &device.BridgeDeviceSsh{Endpoint: binding}
		policy := device.NewBridgeEgressPolicy(device.BridgePolicyProfileHost, settings)
		policy.Publish(test.input)
		return policy.ResolveEgress(flow)
	}
	flow := egressTestFlow(egressTestUntagged, connect.IpProtocolTcp, "100.80.1.2:22")
	flow.SourceSubjectSidecarHeld = true
	if got := decide(endpoint, flow); got.Verdict != connect.EgressVerdictLocalTcp || got.LocalTcp != endpoint || got.Target.IsValid() ||
		got.RuleTag != egressTestHostedTag(egressTestUntagged, "100.80.1.2") {
		t.Fatalf("device endpoint: %+v", got)
	}
	if got := decide(nil, flow); got.Verdict != connect.EgressVerdictDeny || got.Target.IsValid() {
		t.Fatalf("unbound service reached a dial: %+v", got)
	}
	for name, change := range map[string]func(*connect.EgressFlow){
		"plaintext":     func(f *connect.EgressFlow) { f.Sealed = false },
		"missing seal":  func(f *connect.EgressFlow) { f.SourceSubjectSidecarHeld = false },
		"wrong source":  func(f *connect.EgressFlow) { f.SourceSubject = sidecartest.BridgeFixtureClientId(egressTestTagged) },
		"foreign":       func(f *connect.EgressFlow) { f.SourceNetwork = connect.NewId() },
		"no delegation": func(f *connect.EgressFlow) { f.Principal = nil },
		"shared":        func(f *connect.EgressFlow) { f.ProvideMode = protocol.ProvideMode_FriendsAndFamily },
		"not network":   func(f *connect.EgressFlow) { f.ProvideMode = protocol.ProvideMode_Service },
		"tagged": func(f *connect.EgressFlow) {
			*f = *egressTestFlow(egressTestTagged, connect.IpProtocolTcp, "100.80.1.2:22")
			f.SourceSubjectSidecarHeld = true
		},
	} {
		other := *flow
		change(&other)
		if got := decide(endpoint, &other); got.Verdict != connect.EgressVerdictDeny || got.LocalTcp != nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := decide(endpoint, egressTestFlow(egressTestUntagged, connect.IpProtocolTcp, "100.80.1.2:5432")); got.Verdict != connect.EgressVerdictMap || got.LocalTcp != nil {
		t.Fatalf("changed an unrelated destination: %+v", got)
	}
}

// The bridge's own hook, which a daemon's provider installs, tells the host why it refused its SSH port, at its policy
// and at its local limit, and tells nothing of a flow to another port.
func TestBridgeDeviceSshTellsWhyItRefused(t *testing.T) {
	told := []string{}
	test := newRouteTest(t, routeTestFixture(), func(settings *device.BridgeSettings) {
		settings.PolicyProfile = device.BridgePolicyProfileHost
		settings.DeviceSsh = &device.BridgeDeviceSsh{
			Endpoint: connect.NewEgressTcpEndpoint(func(context.Context, connect.BridgePrincipal) (net.Conn, error) { return nil, net.ErrClosed }),
			Refused:  func(_ connect.Id, reason string) { told = append(told, reason) },
		}
	})
	hook := test.bridge.EgressHook()
	resolve := func(to string) {
		t.Helper()
		if decision := hook.ResolveEgress(egressTestFlow(egressTestUntagged, connect.IpProtocolTcp, to)); decision.LocalTcp != nil {
			t.Fatalf("a flow to %s was taken: %+v", to, decision)
		}
	}
	resolve("100.80.1.2:80")
	if len(told) != 0 {
		t.Fatalf("another port's refusal was told: %q", told)
	}
	resolve("100.80.1.2:22")
	test.bridge.SetLocalReachRefusals(1, nil, true)
	resolve("100.80.1.2:22")
	if len(told) != 2 || told[0] == told[1] || !strings.Contains(told[1], "not proven yet") {
		t.Fatalf("told %q", told)
	}
}

// A signed sender link can be present without any inbound listener.
// The SDK gets no server endpoint, even while its outbound witness
// proves the exact same-network address and key.
func TestBridgeAppSshOutboundRoute(t *testing.T) {
	netId := connect.Id(routeTestNetworkId)
	peer := connect.Id(sidecartest.BridgeFixtureSidecarId(4))
	sdkHost := func(settings *device.BridgeSettings) { settings.PolicyProfile = device.BridgePolicyProfileSdkHost }
	test := newRouteTest(t, routeTestFixture(), sdkHost)
	route, ok := test.bridge.AppSshRoute(netId, peer, false)
	if !ok || route.Address.String() != "100.80.1.4:22" || route.Sender == (connect.Id{}) || route.Target.SidecarId != peer || route.Target.ClientId != sidecartest.BridgeFixtureClientId(4) {
		t.Fatalf("missing app outbound route: %+v", route)
	}
	if _, ok := test.bridge.DeviceSshAddress(netId, peer); ok {
		t.Fatal("app opened an inbound endpoint")
	}
	if _, ok := test.bridge.AppSshRoute(netId, peer, true); ok {
		t.Fatal("untagged peer accepted as enclave")
	}
	if _, ok := test.bridge.AppSshRoute(connect.NewId(), peer, false); ok {
		t.Fatal("used a different network")
	}
	for _, seed := range []byte{5, 6, 7, 8} {
		if _, ok := test.bridge.AppSshRoute(netId, connect.Id(sidecartest.BridgeFixtureSidecarId(seed)), false); ok {
			t.Fatalf("used a shared, advertised or unknown target %d", seed)
		}
	}
	test.bridge.SetLocalReachRefusals(1, []connect.Id{peer}, false)
	if _, ok := test.bridge.AppSshRoute(netId, peer, false); ok {
		t.Fatal("withdrawn route remained usable")
	}

	fixture := routeTestFixture()
	fixture.Entries[2].Links[0].Tagged = true
	enclave := newRouteTest(t, fixture, sdkHost)
	if _, ok := enclave.bridge.AppSshRoute(netId, peer, false); ok {
		t.Fatal("tagged peer accepted as a device")
	}
	if _, ok := enclave.bridge.AppSshRoute(netId, peer, true); ok {
		t.Fatal("ordinary tagged route supplied enclave authority")
	}

	desktop := newRouteTest(t, routeTestFixture(), func(settings *device.BridgeSettings) {
		settings.PolicyProfile = device.BridgePolicyProfileHost
		settings.DeviceSsh = &device.BridgeDeviceSsh{}
	})
	if _, ok := desktop.bridge.AppSshRoute(netId, peer, false); ok {
		t.Fatal("desktop provided a VPN witness")
	}
	if addr, ok := desktop.bridge.DeviceSshAddress(netId, peer); !ok || addr != route.Address {
		t.Fatal("listener-independent desktop resolution failed")
	}
}

// Where a session's delegation gave no principal, the refusal of its flow to the SSH port says what was wrong with it, at
// each place a delegation is refused: the person sees which of the two devices to look at.
func TestBridgeDeviceSshTellsTheDelegationsFault(t *testing.T) {
	expired := principalTestDelegation()
	expired.NotAfterMs = egressTestTimeMs - 1
	otherClient := principalTestContractOf(3, principalTestSigned(t, principalTestDelegation()))
	otherClient.sealedSubject = sidecartest.BridgeFixtureClientId(egressTestTagged)
	peer := connect.Peer{
		ProvideMode: protocol.ProvideMode_Network, ContractClass: connect.ContractClassData, SourceSubject: sidecartest.BridgeFixtureClientId(egressTestUntagged),
		SourceNetwork: connect.Id(egressTestNetworkId), WindowDelegation: principalTestSigned(t, principalTestDelegation()),
	}
	told := []string{}
	for _, c := range []struct {
		name   string
		verify func(policy *device.BridgeEgressPolicy) *connect.BridgePrincipal
		why    string
	}{
		{name: "no session key", verify: func(policy *device.BridgeEgressPolicy) *connect.BridgePrincipal {
			return policy.VerifyPrincipal(connect.TransferPath{SourceId: principalTestWindowId}, peer)
		}, why: "verified no key"},
		{name: "no delegation", verify: verifyContractForTest(principalTestContractOf(1, nil)), why: "carries no delegation"},
		{name: "an expired delegation", verify: verifyContractForTest(principalTestContractOf(2, principalTestSigned(t, expired))), why: bridge.ErrWindowDelegationExpired.Error()},
		{name: "another device's client", verify: verifyContractForTest(otherClient), why: "not the delegation's device's"},
	} {
		test := newEgressTest(t, device.BridgePolicyProfileHost, device.PostureEnforcingNoDocument, egressTestFixture())
		told = told[:0]
		settings := device.DefaultBridgeSettings()
		settings.Clock = test.clock
		settings.DeviceSsh = &device.BridgeDeviceSsh{
			Endpoint: connect.NewEgressTcpEndpoint(func(context.Context, connect.BridgePrincipal) (net.Conn, error) { return nil, net.ErrClosed }),
			Refused:  func(_ connect.Id, reason string) { told = append(told, reason) },
		}
		policy := device.NewBridgeEgressPolicy(device.BridgePolicyProfileHost, settings)
		policy.Publish(test.input)
		flow := egressTestFlow(egressTestUntagged, connect.IpProtocolTcp, "100.80.1.2:22")
		flow.SourceSubjectSidecarHeld = true
		if flow.Principal = c.verify(policy); flow.Principal != nil {
			t.Fatalf("%s gave a principal", c.name)
		}
		if decision := policy.ResolveEgress(flow); decision.LocalTcp != nil {
			t.Fatalf("%s: the flow was taken", c.name)
		}
		if len(told) != 1 || !strings.Contains(told[0], "no delegation that checks: ") || !strings.Contains(told[0], c.why) {
			t.Errorf("%s: told %q", c.name, told)
		}
	}
}

// What a policy says of contract's principal.
func verifyContractForTest(contract principalTestContract) func(policy *device.BridgeEgressPolicy) *connect.BridgePrincipal {
	return func(policy *device.BridgeEgressPolicy) *connect.BridgePrincipal {
		return policy.VerifyPrincipalForTest(contract.sourceId, contract.sessionKey, contract.sealedNetwork, contract.sealedSubject, contract.delegation)
	}
}
