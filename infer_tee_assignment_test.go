//go:build !ios_extension && !sidecar_http && !js

// The TEE path past its evidence endpoint's rate (DESIGN-COMPUTE §5.6; infer_tee_assignment.go), through the router
// over the real verifier and the beacon world's synthetic chain and VMs: a device that verified its instances once goes
// on with the broker's beacon evidence for them, and one that did not, or whose relayed evidence is another VM's, is
// refused with nothing sealed.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The time a refused evidence read says to wait.
const testTeeEvidenceRetryAfter = 40 * time.Second

// The beacon world whose broker relays evidence only to a prepare that asks for it, and whose evidence endpoint can be
// set past its rate.
type testTeeAssignmentWorld struct {
	*testTeeBeaconWorld

	limitLock sync.Mutex
	limited   bool
	// the broker relays none, as one whose settings keep the beacon off
	off bool
}

// A dialer's world whose assignments the test refuses or changes.
func newTestTeeAssignmentWorld(t *testing.T, change func(world *testTeePathWorld)) *testTeeAssignmentWorld {
	t.Helper()
	self := &testTeeAssignmentWorld{}
	self.testTeeBeaconWorld = newTestTeeBeaconWorld(t, nil, func(world *testTeePathWorld) {
		world.evidenceRefused = func(writer http.ResponseWriter) bool {
			self.limitLock.Lock()
			defer self.limitLock.Unlock()
			if self.limited {
				writer.Header().Set("Retry-After", "40")
				writer.WriteHeader(http.StatusTooManyRequests)
			}
			return self.limited
		}
		if change != nil {
			change(world)
		}
	})
	self.broker.answer = func(request *inferTeePrepareRequest, answer *inferTeePrepareAnswer) (*inferTeePrepareAnswer, error) {
		self.limitLock.Lock()
		off := self.off
		self.limitLock.Unlock()
		if request.NonceAuthority != inferTeeNonceAuthorityBeacon {
			return answer, nil
		}
		if off {
			return nil, &ComputeServiceError{Route: "POST /v1/infer/prepare", Status: http.StatusServiceUnavailable,
				Code: string(InferErrorCapacity), Reason: inferTeeBrokerNoBeacon, RetryAfter: time.Second}
		}
		return self.relay(request, answer)
	}
	return self
}

// Sets whether the evidence endpoint is past its rate, and whether the broker relays beacon evidence.
func (self *testTeeAssignmentWorld) set(limited bool, relays bool) {
	self.limitLock.Lock()
	defer self.limitLock.Unlock()
	self.limited, self.off = limited, !relays
}

// The evidence reads the provider received.
func (self *testTeeAssignmentWorld) reads() int {
	count := 0
	for _, endpoint := range self.endpointsOf("teeone") {
		if endpoint == "evidence" {
			count += 1
		}
	}
	return count
}

// Fails unless the authorities the prepares asked for are want, each under a request id of its own.
func (self *testTeeAssignmentWorld) requirePrepares(t *testing.T, want ...inferTeeNonceAuthority) {
	t.Helper()
	prepares, _ := self.broker.asked()
	asked, ids := []inferTeeNonceAuthority{}, map[Id]bool{}
	for _, prepare := range prepares {
		asked = append(asked, prepare.NonceAuthority)
		ids[prepare.RequestId] = true
	}
	if !slices.Equal(asked, want) || len(ids) != len(want) {
		t.Fatalf("the prepares asked for %q under %d request ids, want %q", asked, len(ids), want)
	}
}

// Fails unless a call ends capacity with the endpoint's retry time and seals nothing.
func (self *testTeeAssignmentWorld) requireRate(t *testing.T, why string) {
	t.Helper()
	_, before := self.broker.asked()
	_, err := self.infer(t, "teeone")
	var refused *InferError
	if !errors.As(err, &refused) || refused.Code != InferErrorCapacity ||
		refused.RetryAtMs != self.chutes.tdx.clock.Now().Add(testTeeEvidenceRetryAfter).UnixMilli() {
		t.Fatalf("%s: wanted capacity with the endpoint's retry time, got %v", why, err)
	}
	if _, invokes := self.broker.asked(); len(invokes) != len(before) {
		t.Fatalf("%s: a call with no verified instance was sent", why)
	}
}

// A device that verified the instances with a read of its own keeps serving once the endpoint refuses its reads: the
// refused call goes on with the broker's evidence for the window's round, the next asks the broker alone and leaves the
// endpoint be, and each shows the relayed evidence it verified. A broker that serves none ends the call with the
// endpoint's retry time, and once the endpoint answers again the device's own read is its proof again.
func TestTeePathGoesOnWithBeaconEvidencePastTheEndpointsRate(t *testing.T) {
	world := newTestTeeAssignmentWorld(t, nil)
	if _, err := world.infer(t, "teeone"); err != nil {
		t.Fatal(err)
	}
	world.set(true, true)
	for i := range 2 {
		events, err := world.infer(t, "teeone")
		if err != nil {
			t.Fatalf("call %d past the rate: %v", i, err)
		}
		_, invokes := world.broker.asked()
		instanceId := invokes[len(invokes)-1].InstanceId
		relayed, err := ParseAttestChutesInstanceEvidence(world.relayedDocument(instanceId), world.chutes.tdx.settings)
		if err != nil {
			t.Fatal(err)
		}
		attestations := testTeeEventsOf(events, InferEventAttestation)
		evidence := sha256.Sum256(relayed.Instance(instanceId).AttestedBody)
		if len(attestations) != 1 || attestations[0].Attest.GetInstanceId() != instanceId ||
			!slices.Equal(attestations[0].Attest.GetEvidenceSha256(), evidence[:]) {
			t.Fatalf("call %d does not show the relayed evidence it was sealed under", i)
		}
	}
	if reads := world.reads(); reads != 2 {
		t.Fatalf("the endpoint was read %d times, wanted once before its rate and once at it", reads)
	}
	device, beacon := inferTeeNonceAuthorityDevice, inferTeeNonceAuthorityBeacon
	world.requirePrepares(t, device, beacon, beacon)

	world.set(true, false)
	world.requireRate(t, "a broker that relays none")
	world.requirePrepares(t, device, beacon, beacon, beacon)
	world.set(false, true)
	if _, err := world.infer(t, "teeone"); err != nil {
		t.Fatal(err)
	}
	world.requirePrepares(t, device, beacon, beacon, beacon, device)
	world.requireNoPromptOutside(t)
	world.requireNoOtherPath(t)
}

// Hardware makers' records whose read a run's limit cuts.
type testCutRecords struct{}

// Cut short by the run's limit.
func (self testCutRecords) Get(ctx context.Context, ref *AttestCollateralRef, policy *ComputePolicy) (*AttestCollateralItem, error) {
	return nil, attestCollateralRefusal(ref, AttestCollateralCheckUnavailable, "the cache gave none: %w", errHarnessWaitRunLimit)
}

// A run whose limit cuts the read of the hardware makers' records leaves the instances the device's own read assigned: the
// next call past the endpoint's rate still goes on with the broker's evidence for them.
func TestTeePathKeepsItsAssignmentPastARunsLimit(t *testing.T) {
	world := newTestTeeAssignmentWorld(t, nil)
	if _, err := world.infer(t, "teeone"); err != nil {
		t.Fatal(err)
	}
	world.set(true, true)
	records := world.verifier.collateral
	world.verifier.collateral = testCutRecords{}
	if _, err := world.infer(t, "teeone"); InferErrorCodeOf(err) != InferErrorCanceled {
		t.Fatalf("a call its run's limit cut answered %v", err)
	}
	world.verifier.collateral = records
	if _, err := world.infer(t, "teeone"); err != nil {
		t.Fatalf("the call after it: %v", err)
	}
	world.requireNoPromptOutside(t)
	world.requireNoOtherPath(t)
}

// A device with no verified read of its own takes no evidence on the broker's word: past the rate its call fails
// capacity with the time to ask again, the broker never asked, as it does once the kept instances are past their age.
func TestTeePathTakesNoBeaconEvidenceWithoutItsOwnRead(t *testing.T) {
	world := newTestTeeAssignmentWorld(t, func(world *testTeePathWorld) {
		world.settings.Tee.AssignmentMaxAge = time.Minute
	})
	world.set(true, true)
	world.requireRate(t, "a device that never read the evidence")
	world.requirePrepares(t)

	world.set(false, true)
	if _, err := world.infer(t, "teeone"); err != nil {
		t.Fatal(err)
	}
	world.set(true, true)
	world.chutes.tdx.clock.Set(world.chutes.tdx.clock.Now().Add(time.Minute))
	world.requireRate(t, "a device whose read is past AssignmentMaxAge")
	world.requirePrepares(t, inferTeeNonceAuthorityDevice)
}

// Past the rate the relayed evidence is the only proof, so what does not hold refuses: another provider VM's valid
// evidence under the listed ids, a round past BeaconMaxAge, and a key prepare did not give each refuse tee_unverified,
// and the device then trusts only a read of its own. Evidence for too few instances is no failed check: that call waits
// for the endpoint.
func TestTeePathHoldsBeaconEvidenceToTheVmItsReadAssigned(t *testing.T) {
	for _, test := range []struct {
		why     string
		rewrite func(world *testTeeAssignmentWorld, answer *inferTeePrepareAnswer)
		want    string
	}{
		{why: "another model's VM under the listed ids", rewrite: func(world *testTeeAssignmentWorld, answer *inferTeePrepareAnswer) {
			for i, record := range answer.Beacon {
				instance := world.provider("teeone").instance(record.InstanceId)
				answer.Beacon[i].Document = world.documentOf(record.InstanceId, world.vms["instance-b1"], instance.publicKey(), record.Round)
			}
		}, want: "(" + AttestCheckInstance},
		{why: "a round past BeaconMaxAge", rewrite: func(world *testTeeAssignmentWorld, answer *inferTeePrepareAnswer) {
			round := world.rounds[1100]
			for i, record := range answer.Beacon {
				answer.Beacon[i].Round = round
				answer.Beacon[i].Document = world.document(world.provider("teeone").instance(record.InstanceId), round)
			}
		}, want: "(" + AttestCheckNonce},
		{why: "keys the evidence does not bind", rewrite: func(world *testTeeAssignmentWorld, answer *inferTeePrepareAnswer) {
			other := world.provider("teetwo").instance("instance-b1").publicKey()
			for i, record := range answer.Beacon {
				answer.Beacon[i].Document = world.documentOf(record.InstanceId, world.vms[record.InstanceId], other, record.Round)
			}
		}, want: AttestTeeCheckBinding},
		{why: "evidence for one instance of three", rewrite: func(world *testTeeAssignmentWorld, answer *inferTeePrepareAnswer) {
			answer.Beacon = answer.Beacon[:1]
		}},
	} {
		world := newTestTeeAssignmentWorld(t, nil)
		if _, err := world.infer(t, "teeone"); err != nil {
			t.Fatal(err)
		}
		_, before := world.broker.asked()
		world.set(true, true)
		world.rewriteWith(func(answer *inferTeePrepareAnswer) *inferTeePrepareAnswer {
			test.rewrite(world, answer)
			return answer
		})
		if test.want == "" {
			world.requireRate(t, test.why)
			continue
		}
		_, err := world.infer(t, "teeone")
		var refused *InferError
		if !errors.As(err, &refused) || refused.Code != InferErrorTeeUnverified || !strings.Contains(refused.Message, test.want) {
			t.Fatalf("%s: wanted tee_unverified naming %q, got %v", test.why, test.want, err)
		}
		if _, invokes := world.broker.asked(); len(invokes) != len(before) {
			t.Fatalf("%s: the call was sent", test.why)
		}
		world.rewriteWith(nil)
		prepares, _ := world.broker.asked()
		world.requireRate(t, test.why+", then honest evidence")
		if after, _ := world.broker.asked(); len(after) != len(prepares) {
			t.Fatalf("%s: the device asked for relayed evidence again", test.why)
		}
	}
}

// The kept instances are bounded: past AssignmentMaxCount the oldest read is forgotten, a newer read replaces one, each
// signed policy has its own, and a bound of none keeps nothing.
func TestInferTeeAssignmentsKeepAtMostTheirCount(t *testing.T) {
	settings := DefaultInferTeeSettings()
	settings.AssignmentMaxCount = 2
	assignments := newInferTeeAssignments(settings)
	scope := func(model string, document string) *inferTeeScope {
		return &inferTeeScope{policy: &ComputePolicy{document: []byte(document)}, provider: "teeone", providerModelId: model}
	}
	keep := func(model string, after time.Duration) {
		assignments.keep(scope(model, "one"), &inferTeeAssignment{listed: []string{model}, read: testAttestNow.Add(after)})
	}
	keep("a", 0)
	keep("b", time.Second)
	assignments.limit(scope("a", "one"), true)
	keep("a", 2*time.Second)
	keep("c", 3*time.Second)
	now := testAttestNow.Add(4 * time.Second)
	if assignments.current(scope("a", "one"), now) == nil || assignments.current(scope("c", "one"), now) == nil ||
		assignments.current(scope("b", "one"), now) != nil || len(assignments.assigned) != 2 {
		t.Fatal("the oldest read was not the one forgotten")
	}
	if assignments.limited(scope("a", "one")) || assignments.current(scope("a", "two"), now) != nil {
		t.Fatal("a newer read kept the endpoint limited, or served another policy")
	}
	assignments.forget(scope("a", "one"))
	if assignments.current(scope("a", "one"), now) != nil {
		t.Fatal("a forgotten assignment is current")
	}
	settings.AssignmentMaxAge = 0
	keep("d", 4*time.Second)
	if assignments.current(scope("d", "one"), now) != nil || len(assignments.assigned) != 1 {
		t.Fatal("an age of none kept an assignment")
	}
}
