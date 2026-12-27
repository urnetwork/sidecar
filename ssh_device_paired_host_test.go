//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar_test

// A paired phone's window at the laptop's ssh endpoint.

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
	for name, claimed := range map[string]bool{"an address of its own": true, "only the address it states": false} {
		func() {
			defer sidecar.NameTestCaseForTest(t, name)()
			holdPairedHostsSsh(t, sidecar.CompilePairedHost(t, claimed), claimed)
		}()
	}
}

// See TestPairedDevicesWindowReachesTheHostsSshEndpoint. A host that claimed no address takes nothing but the session.
func holdPairedHostsSsh(t *testing.T, fixture *sidecar.PairedHostFixture, claimed bool) {
	endpoint := connect.NewEgressTcpEndpoint(func(context.Context, connect.BridgePrincipal) (net.Conn, error) {
		return nil, net.ErrClosed
	})
	settings := device.DefaultBridgeSettings()
	settings.Clock = fixture.Clock
	refusedFor, reason := connect.Id{}, ""
	settings.DeviceSsh = &device.BridgeDeviceSsh{Endpoint: endpoint, Refused: func(sidecarId connect.Id, why string) {
		refusedFor, reason = sidecarId, why
	}}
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
	if decision := policy.ResolveEgress(flow()); decision.Verdict != connect.EgressVerdictLocalTcp || decision.LocalTcp != endpoint || reason != "" {
		t.Fatalf("the paired phone's session: %+v, %q", decision, reason)
	}
	service := flow()
	service.To = netip.AddrPortFrom(fixture.Address, 8080)
	if decision := policy.ResolveEgress(service); claimed != (decision.Verdict == connect.EgressVerdictMap) || !claimed && decision.Verdict != connect.EgressVerdictDeny {
		t.Errorf("another port of the host, claimed %t: %+v", claimed, decision)
	}
	for want, change := range map[string]func(flow *connect.EgressFlow){
		"the contract names another device than the delegation": func(flow *connect.EgressFlow) { flow.SourceSubject = connect.Id(fixture.OtherClientId) },
		"the contract names no enrolled device":                 func(flow *connect.EgressFlow) { flow.SourceSubjectSidecarHeld = false },
		"the link carries no delegation that checks":            func(flow *connect.EgressFlow) { flow.Principal = nil },
		"the address is not this device's own": func(flow *connect.EgressFlow) {
			flow.To = netip.AddrPortFrom(fixture.Address.Next(), 22)
		},
	} {
		other := flow()
		change(other)
		if decision := policy.ResolveEgress(other); decision.LocalTcp != nil || reason != want {
			t.Errorf("%s: %+v, told %q", want, decision, reason)
		}
	}
	publish(false)
	// with its one paired device refused, a host that claimed no address answers nowhere
	want := "the address is not this device's own"
	if claimed {
		want = "the contract's client is no device's current one"
	}
	if decision := policy.ResolveEgress(flow()); decision.Verdict != connect.EgressVerdictDeny ||
		refusedFor != (connect.Id{}) || reason != want {
		t.Errorf("a refused pairing's session: %+v, told %q of %s", decision, reason, refusedFor)
	}
}
