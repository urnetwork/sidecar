//go:build sidecar_testhooks

// A publish's swap is the policy's linearization point, and nothing on the packet path waits on it: a flow resolved
// while a publish is held before its swap is decided whole by the state in force, at its generation, and the next one
// after the swap by the new state, by the driver's barriers rather than by timing.

package device_test

import (
	"slices"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestBridgeEgressResolvesWhileAPublishIsHeld(t *testing.T) {
	driver := sidecartest.NewBarrierDriver(nil)
	t.Cleanup(driver.Close)
	actors := sidecartest.NewActorTable(sidecartest.NewFakeClock(sidecartest.DefaultClockStart()), driver)
	remove, err := sidecartest.InstallTestHooks(nil, driver.Hit)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()

	test := newEgressTest(t, device.BridgePolicyProfileHost, device.PostureEnforcingNoDocument, egressTestFixture())
	lan := func() *connect.EgressFlow {
		return egressTestFlow(egressTestUntagged, connect.IpProtocolTcp, "192.168.77.20:443")
	}
	test.expectPass("before", lan(), egressTestTag(egressTestUntagged, []byte{device.BridgeRuleAllowAll}))

	site := sidecartest.BarrierSite("bridge_egress.publish.before", "")
	if err := driver.Arm(site, "", 0); err != nil {
		t.Fatal(err)
	}
	documented := *test.input
	documented.State = device.PostureEnforcingDocument
	run := driver.Start(actors.Actor(t.Context(), "publisher"), func() error {
		test.policy.Publish(&documented)
		return nil
	})
	if err := driver.AwaitHeld(t.Context(), site, ""); err != nil {
		t.Fatal(err)
	}
	// held before its swap: the old state decides, at its own generation, and the resolve returns
	if decision := test.policy.ResolveEgress(lan()); decision.Verdict != connect.EgressVerdictPass || decision.PolicyGeneration != 1 {
		t.Fatalf("while held: %+v", decision)
	}
	if err := driver.Release(site); err != nil {
		t.Fatal(err)
	}
	<-run.Ended()
	if decision := test.policy.ResolveEgress(lan()); decision.Verdict != connect.EgressVerdictDeny || decision.PolicyGeneration != 2 {
		t.Fatalf("after the swap: %+v", decision)
	}
	if violations := driver.Violations(); len(violations) != 0 {
		t.Errorf("the sites broke the naming rule: %v", violations)
	}
}

// A flow begun before a local reach refusal cannot read the new generation with the old permission decision.
func TestBridgePairedEgressDecisionKeepsOneReachRevision(t *testing.T) {
	test := newStateTest(t, egressTestFixture(), true)
	hook := test.bridge.EgressHook()
	flow := test.flow(egressTestUntagged, connect.IpProtocolTcp, "203.0.113.9:443")
	before := hook.ResolveEgress(flow)
	if before.Verdict != connect.EgressVerdictPass {
		t.Fatalf("initial flow is not permitted: %+v", before)
	}
	driver := sidecartest.NewBarrierDriver(nil)
	defer driver.Close()
	actors := sidecartest.NewActorTable(sidecartest.NewFakeClock(sidecartest.DefaultClockStart()), driver)
	remove, err := sidecartest.InstallTestHooks(nil, driver.Hit)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	resolve := sidecartest.BarrierSite("bridge_local_reach.resolve.before", "")
	publish := sidecartest.BarrierSite("bridge_egress.publish.before", "")
	for _, site := range []string{resolve, publish} {
		if err := driver.Arm(site, "", 0); err != nil {
			t.Fatal(err)
		}
	}
	result := make(chan connect.EgressDecision, 1)
	unchanged := driver.Start(actors.Actor(t.Context(), "ordinary resolver"), func() error {
		result <- hook.ResolveEgress(flow)
		return nil
	})
	if err := driver.AwaitHeld(t.Context(), resolve, ""); err != nil {
		t.Fatal(err)
	}
	test.bridge.SetLocalReachRefusals(1, nil, false)
	if err := driver.Release(resolve); err != nil {
		t.Fatal(err)
	}
	<-unchanged.Ended()
	if got := <-result; got.Verdict != connect.EgressVerdictPass || got.PolicyGeneration != before.PolicyGeneration {
		t.Fatalf("a version without a reach restriction changed an ordinary decision: %+v", got)
	}
	if err := driver.Arm(resolve, "", 0); err != nil {
		t.Fatal(err)
	}
	run := driver.Start(actors.Actor(t.Context(), "old resolver"), func() error {
		result <- hook.ResolveEgress(flow)
		return nil
	})
	if err := driver.AwaitHeld(t.Context(), resolve, ""); err != nil {
		t.Fatal(err)
	}
	test.bridge.SetLocalReachRefusals(2, []connect.Id{flow.Principal.Subject}, false)
	if err := driver.AwaitHeld(t.Context(), publish, ""); err != nil {
		t.Fatal(err)
	}
	if hook.PolicyGeneration() <= before.PolicyGeneration {
		t.Fatal("the new refusal did not advance the first-byte fence")
	}
	if tags, _ := test.closer.take(); !slices.Contains(tags, before.RuleTag) {
		t.Fatalf("the previous flow was left open while adoption waited: %v", tags)
	}
	if err := driver.Release(resolve); err != nil {
		t.Fatal(err)
	}
	<-run.Ended()
	if got := <-result; got.Verdict != connect.EgressVerdictDeny || got.PolicyGeneration != before.PolicyGeneration {
		t.Fatalf("an old decision carried newer reach authority: %+v", got)
	}
	if err := driver.Release(publish); err != nil {
		t.Fatal(err)
	}
}
