//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar_test

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
)

// A paired phone's own window at the laptop's actual hook, on an island with no document (BOT-5; HOME-2; D-ACL-29): its
// flow to the laptop's SSH port is taken by the daemon's endpoint, and not as another device's client, to another
// address, or once the laptop refuses the pairing.
func TestPairedDevicesWindowReachesTheHostsSshEndpoint(t *testing.T) {
	fixture := sidecar.CompilePairedHost(t)
	endpoint := connect.NewEgressTcpEndpoint(func(context.Context, connect.BridgePrincipal) (net.Conn, error) {
		return nil, net.ErrClosed
	})
	settings := device.DefaultBridgeSettings()
	settings.Clock = fixture.Clock
	settings.DeviceSsh = &device.BridgeDeviceSsh{Endpoint: endpoint}
	policy := device.NewBridgeEgressPolicy(device.BridgePolicyProfileHost, settings)
	flow := func() *connect.EgressFlow {
		return &connect.EgressFlow{
			ProvideMode: protocol.ProvideMode_Network, ContractClass: connect.ContractClassData, Sealed: true,
			SourceSubject: connect.Id(fixture.PhoneClientId), SourceSubjectSidecarHeld: true, SourceNetwork: connect.Id(fixture.NetworkId),
			Principal: &connect.BridgePrincipal{
				Subject: connect.Id(fixture.PhoneId), Network: connect.Id(fixture.NetworkId), NotAfter: fixture.Clock.Now().Add(time.Hour),
			},
			Protocol: connect.IpProtocolTcp, To: netip.AddrPortFrom(fixture.Address, 22),
		}
	}
	publish := func(standing bool) {
		state := fixture.Standing
		if !standing {
			state = fixture.Refused
		}
		rules, err := device.ParseBridgeRules(state.GetRules(), settings)
		if err != nil {
			t.Fatal(err)
		}
		policy.Publish(&device.BridgePolicyInput{
			State: device.PostureEnforcingNoDocument, BridgeState: state, Rules: rules,
			NetworkId: fixture.NetworkId.Bytes(), SidecarId: fixture.HostId.Bytes(),
		})
	}
	publish(true)
	if decision := policy.ResolveEgress(flow()); decision.Verdict != connect.EgressVerdictLocalTcp || decision.LocalTcp != endpoint {
		t.Fatalf("the paired phone's session: %+v", decision)
	}
	for what, change := range map[string]func(flow *connect.EgressFlow){
		"another device's client": func(flow *connect.EgressFlow) { flow.SourceSubject = connect.Id(fixture.OtherClientId) },
		"another address":         func(flow *connect.EgressFlow) { flow.To = netip.AddrPortFrom(fixture.Address.Next(), 22) },
	} {
		other := flow()
		change(other)
		if decision := policy.ResolveEgress(other); decision.LocalTcp != nil {
			t.Errorf("%s: %+v", what, decision)
		}
	}
	publish(false)
	if decision := policy.ResolveEgress(flow()); decision.Verdict != connect.EgressVerdictDeny {
		t.Errorf("a refused pairing's session: %+v", decision)
	}
}
