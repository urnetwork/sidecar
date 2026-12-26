//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Which devices of a plan fetch the signed policy.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// A source that tells which policy versions it was asked for.
type testPlanAskedSource struct {
	*testAttestMemorySource
	asked chan uint64
}

// Notes the version asked for, and answers from the source behind it.
func (self *testPlanAskedSource) Policy(ctx context.Context, version uint64) ([]byte, []byte, error) {
	self.asked <- version
	return self.testAttestMemorySource.Policy(ctx, version)
}

// A person who uses a plan and no compute of URnetwork's still hears from the next policy, which is what turns a plan
// off (§30.4). A device with no plan fetches nothing, and one whose policy ran out finds the login all the same.
func TestPlanLoginHasTheDeviceFetchPolicies(t *testing.T) {
	ctx := t.Context()
	attest := newTestAttestGateWorld(t, false)
	source := NewPlanPolicyDefinitionSource(attest.gate, nil)
	// the policy the device holds has run out, the certificate of the key that signs them has not, and the next policy
	// runs for 90 days from here
	now := testAttestSitting.Add(90 * 24 * time.Hour)
	attest.clock.Set(now)
	document := testAttestPolicyVersion(t, 4)
	held := []byte(`"not_after_ms": 1801440000000`)
	if bytes.Count(document, held) != 1 {
		t.Fatal("policy.json has no deadline to rewrite")
	}
	document = bytes.Replace(document, held, fmt.Appendf(nil, `"not_after_ms": %d`, now.Add(90*24*time.Hour).UnixMilli()), 1)
	signer, namespace := attest.signer()
	signature := testAttestSign(t, signer, namespace, document)
	asked := &testPlanAskedSource{testAttestMemorySource: &testAttestMemorySource{policies: map[uint64][2][]byte{4: {document, signature}}}, asked: make(chan uint64, 4)}
	fetcher := attest.fetcher(t, asked)
	fetching, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		fetcher.run(fetching, attest.clock)
	}()
	defer func() {
		stop()
		<-done
	}()

	world := newTestDeviceSealWorld(t)
	member := NewId()
	desktop := newTestPlanDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, newTestPlanDefinitions(t), nil, false)
	// the same logins on a device whose policy ran out, which has no definition of any plan
	expired, err := newPlanStore(&planStoreArgs{Connections: desktop.store, Definitions: source})
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultPlanSettings()
	settings.SignInOn = true
	path := &planPath{settings: settings, infer: DefaultInferSettings(), clock: attest.clock, store: func() (*PlanStore, error) { return expired, nil }}

	path.join(ctx, &InferCatalog{}, "")
	select {
	case <-attest.gate.Wanted():
		t.Fatal("a device whose person has no plan fetches policies")
	default:
	}

	if _, err := desktop.plans.Save(ctx, testPlanChatGptSave("renewal-canary-want", "access-canary-want", testPlanHostIdDesktop)); err != nil {
		t.Fatal(err)
	}
	path.join(ctx, &InferCatalog{}, "")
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

// A first plan is kept only once its sign-in is through, so the start of one asks for the policies itself: the device whose
// policy ran out would otherwise refuse every sign-in, and so never hold the login that has it fetch the next one.
func TestPlanSigninHasTheDeviceFetchPolicies(t *testing.T) {
	attest := newTestAttestGateWorld(t, false)
	attest.clock.Set(testAttestSitting.Add(90 * 24 * time.Hour))
	member := NewId()
	desktop := newTestPlanDevice(t, newTestDeviceSealWorld(t), &testDeviceSealDeviceArgs{member: &member, consented: true}, newTestPlanDefinitions(t), nil, false)
	plans, err := newPlanStore(&planStoreArgs{Connections: desktop.store, Definitions: NewPlanPolicyDefinitionSource(attest.gate, nil)})
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultPlanSettings()
	settings.SignInOn = true
	signin := &PlanSignin{store: plans, settings: settings, clock: attest.clock, approvalCapable: func() (bool, error) { return true, nil }}
	wanted := func() bool {
		select {
		case <-attest.gate.Wanted():
			return true
		default:
			return false
		}
	}
	if wanted() {
		t.Fatal("a device nobody signs in on fetches policies")
	}
	if _, err := signin.BeginBrowser(t.Context(), &PlanSigninArgs{PlanId: PlanIdChatGpt, Origin: SidecarActConfirmed}); !errors.Is(err, ErrPlanOff) {
		t.Fatalf("a sign-in under a policy that ran out: %v", err)
	}
	if !wanted() {
		t.Fatal("the start of a sign-in asks for no newer policy")
	}
}
