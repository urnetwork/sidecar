//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"testing"
	"time"
)

// A source that tells which policy versions it was asked for.
type testPlanAskedSource struct {
	*testAttestMemorySource
	asked chan uint64
}

func (self *testPlanAskedSource) Policy(ctx context.Context, version uint64) ([]byte, []byte, error) {
	self.asked <- version
	return self.testAttestMemorySource.Policy(ctx, version)
}

// The test line's plans, over the gate a device's own definitions read.
type testPlanGateDefinitions struct {
	*testPlanDefinitions
	source *PlanPolicyDefinitionSource
}

func (self *testPlanGateDefinitions) WantPlanDefinitions() {
	self.source.WantPlanDefinitions()
}

// A person who uses a plan and no compute of URnetwork's still hears from the next policy, which is what turns a plan
// off (§30.4). A device with no plan fetches nothing, and one whose policy ran out finds the login all the same.
func TestPlanLoginHasTheDeviceFetchPolicies(t *testing.T) {
	ctx := t.Context()
	attest := newTestAttestGateWorld(t, false)
	source := NewPlanPolicyDefinitionSource(attest.gate, nil)
	document, signature := attest.policy(t, 4)
	asked := &testPlanAskedSource{testAttestMemorySource: &testAttestMemorySource{policies: map[uint64][2][]byte{4: {document, signature}}}, asked: make(chan uint64, 4)}
	fetching, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		attest.fetcher(t, asked).run(fetching, attest.clock)
	}()
	defer func() {
		stop()
		<-done
	}()

	world := newTestDeviceSealWorld(t)
	member := NewId()
	definitions := &testPlanGateDefinitions{testPlanDefinitions: newTestPlanDefinitions(t), source: source}
	desktop := newTestPlanDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, definitions, nil, false)
	// what a device whose policy ran out joins to its models: no plan, whose definition it no longer has
	expired, err := newPlanStore(&planStoreArgs{Connections: desktop.store, Definitions: source})
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultPlanSettings()
	settings.SignInOn = true
	path := &planPath{settings: settings, infer: DefaultInferSettings(), clock: attest.clock, store: func() (*PlanStore, error) { return expired, nil }}
	attest.clock.Set(testAttestSitting.Add(400 * 24 * time.Hour))
	models := func() {
		t.Helper()
		base := &InferCatalog{}
		if joined := path.join(ctx, base, ""); joined != base {
			t.Fatal("a plan is listed under a policy that ran out")
		}
	}

	models()
	if entries, err := desktop.plans.List(ctx); err != nil || len(entries) != 0 {
		t.Fatalf("a person with no plan holds %d logins: %v", len(entries), err)
	}
	select {
	case <-attest.gate.Wanted():
		t.Fatal("a device whose person has no plan fetches policies")
	default:
	}

	if _, err := desktop.plans.Save(ctx, testPlanChatGptSave("renewal-canary-want", "access-canary-want", testPlanHostIdDesktop)); err != nil {
		t.Fatal(err)
	}
	models()
	// it asks for the version after the one it took
	for _, want := range []uint64{4, 5} {
		select {
		case version := <-asked.asked:
			if version != want {
				t.Fatalf("the device asked for policy %d, not %d", version, want)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("a device with a plan asks for no policy %d", want)
		}
	}
	if newest := attest.policyStore.Newest(); newest == nil || newest.Version != 4 {
		t.Fatalf("the device holds %+v, not the policy published", newest)
	}
}
