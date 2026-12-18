// A daemon's reserved overlay destination never falls back to a host
// dial or a map. Tests use synthetic rules and never dial a socket.

package device_test

import (
	"context"
	"net"
	"testing"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/device"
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
