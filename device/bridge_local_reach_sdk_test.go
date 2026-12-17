//go:build sidecar_testhooks

// A local reach refusal at an sdk provider before C16 (D-ACL-27; §17.6's subject row): the provider verifies no
// principal, so the limit finds a flow's subject as the policy does, C13's sealed subject through the compiled client
// ids, and refuses a refused sidecar's new flows at once, while the run loop's publish is still held, by the driver's
// barriers rather than by timing. Another subject's Network flows go on, and the public role's flows are no island
// reach, so neither a refusal nor a pending limit touches them.

package device_test

import (
	"slices"
	"testing"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A second member device beside egressTestUntagged, with the same exit row: the refusal's twin.
const localReachSdkTestTwin byte = 0x21

func TestBridgeLocalReachRefusalHoldsAnSdkProvidersSealedSubject(t *testing.T) {
	fixture := egressTestFixture()
	fixture.Subjects = append(fixture.Subjects, sidecartest.BridgeRulesFixtureSubject{
		Sidecar: localReachSdkTestTwin,
		Exit:    []sidecartest.BridgeRulesFixtureReach{{Ports: "*"}},
	})
	test := newStateTestWithSettings(t, fixture, true, func(settings *device.BridgeSettings) {
		settings.PolicyProfile = device.BridgePolicyProfileSdkProvider
	})
	hook := test.bridge.EgressHook()
	// an sdk provider's flow: C13's sealed subject, no principal
	sealed := func(subjectSeed byte, mode protocol.ProvideMode) *connect.EgressFlow {
		flow := test.flow(subjectSeed, connect.IpProtocolTcp, "203.0.113.9:443")
		flow.Principal = nil
		flow.ProvideMode = mode
		return flow
	}
	refused := sealed(egressTestUntagged, protocol.ProvideMode_Network)
	twin := sealed(localReachSdkTestTwin, protocol.ProvideMode_Network)
	public := sealed(egressTestUntagged, protocol.ProvideMode_Public)
	before := hook.ResolveEgress(refused)
	if before.Verdict != connect.EgressVerdictPass || before.RuleTag != egressTestTag(egressTestUntagged, []byte{device.BridgeRuleExit}) {
		t.Fatalf("the refused subject's sealed flow before: %+v", before)
	}
	for _, flow := range []*connect.EgressFlow{twin, public} {
		if decision := hook.ResolveEgress(flow); decision.Verdict != connect.EgressVerdictPass {
			t.Fatalf("a %v flow of subject %x before: %+v", flow.ProvideMode, flow.SourceSubject, decision)
		}
	}

	driver := sidecartest.NewBarrierDriver(nil)
	defer driver.Close()
	remove, err := sidecartest.InstallTestHooks(nil, driver.Hit)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	publish := sidecartest.BarrierSite("bridge_egress.publish.before", "")
	if err := driver.Arm(publish, "", 0); err != nil {
		t.Fatal(err)
	}
	test.bridge.SetLocalReachRefusals(1, []connect.Id{connect.Id(sidecartest.BridgeFixtureSidecarId(egressTestUntagged))}, false)
	// run's publish of the narrowed policy waits before its swap: what follows is the limit's alone
	if err := driver.AwaitHeld(t.Context(), publish, ""); err != nil {
		t.Fatal(err)
	}
	if tags, _ := test.closer.take(); !slices.Contains(tags, before.RuleTag) {
		t.Fatalf("the refused subject's flows were left open: %v", tags)
	}
	if decision := hook.ResolveEgress(refused); decision.Verdict != connect.EgressVerdictDeny {
		t.Fatalf("a refused sidecar's sealed subject still reaches the sdk provider before the publish: %+v", decision)
	}
	if decision := hook.ResolveEgress(twin); decision.Verdict != connect.EgressVerdictPass {
		t.Fatalf("the twin's sealed subject is refused with the other's: %+v", decision)
	}
	if decision := hook.ResolveEgress(public); decision.Verdict != connect.EgressVerdictPass {
		t.Fatalf("the refused subject's Public flow, no island reach, was refused: %+v", decision)
	}
	if err := driver.Release(publish); err != nil {
		t.Fatal(err)
	}
	test.awaitChange()
	// published: the policy's own overlay refuses it too, and keeps the rest
	if test.verdict(refused) != connect.EgressVerdictDeny || test.verdict(twin) != connect.EgressVerdictPass ||
		test.verdict(public) != connect.EgressVerdictPass {
		t.Fatal("after the narrowed policy's publish")
	}

	// a pending limit holds every Network flow and leaves the public role's
	test.bridge.SetLocalReachRefusals(2, nil, true)
	if test.verdict(twin) != connect.EgressVerdictDeny {
		t.Fatal("a pending limit let a Network flow through")
	}
	if test.verdict(public) != connect.EgressVerdictPass {
		t.Fatal("a pending limit refused the public role's flow")
	}
}

// The host's twin: a refusal keys on the verified principal, refusing that subject alone.
func TestBridgeLocalReachRefusalAtAHostKeysOnThePrincipal(t *testing.T) {
	fixture := egressTestFixture()
	fixture.Subjects = append(fixture.Subjects, sidecartest.BridgeRulesFixtureSubject{
		Sidecar: localReachSdkTestTwin,
		Exit:    []sidecartest.BridgeRulesFixtureReach{{Ports: "*"}},
	})
	test := newStateTest(t, fixture, true)
	refused := test.flow(egressTestUntagged, connect.IpProtocolTcp, "203.0.113.9:443")
	twin := test.flow(localReachSdkTestTwin, connect.IpProtocolTcp, "203.0.113.9:443")
	if test.verdict(refused) != connect.EgressVerdictPass || test.verdict(twin) != connect.EgressVerdictPass {
		t.Fatal("before the refusal")
	}
	test.bridge.SetLocalReachRefusals(1, []connect.Id{connect.Id(sidecartest.BridgeFixtureSidecarId(egressTestUntagged))}, false)
	if test.verdict(refused) != connect.EgressVerdictDeny {
		t.Fatal("the refused principal still reaches the host")
	}
	if test.verdict(twin) != connect.EgressVerdictPass {
		t.Fatal("the twin's principal is refused with the other's")
	}
	// a host has no public role: a pending limit holds its flows whatever their mode
	test.bridge.SetLocalReachRefusals(2, nil, true)
	if test.verdict(twin) != connect.EgressVerdictDeny {
		t.Fatal("a pending limit let a host's flow through")
	}
}
