//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Covers the native daemon's signed-record input for an already-verified
// result. The private router script does not perform hardware verification.
package sidecar

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"google.golang.org/protobuf/proto"
)

// The synthetic, already-verified result at the remote path's output boundary.
func testDaemonTeeReceiptAttestation() *protocol.AttestationResult {
	evidence := sha256.Sum256([]byte("private daemon test evidence"))
	key := sha256.Sum256([]byte("private daemon test instance key"))
	return &protocol.AttestationResult{
		Provider: "chutes", ProviderModelId: "private-model-fixture", Label: string(ComputeLabelAp),
		Scheme: "fixture-tee-v1", Cpu: ComputePolicyCpuTdx, ProfileId: "private-profile-fixture",
		ProfileReview: ComputePolicyReviewReproduced, PolicyVersion: 1, VerifiedMillis: 1,
		InstanceId: "private-instance-fixture", Verifier: "fixture",
		EvidenceSha256: evidence[:], KeySha256: key[:],
	}
}

const testDaemonTeeReceiptModel = "qwen3.8-27b-tee"

// Supplies the fact that the real checker holds on a call, independently of
// its catalog snapshot. The remote test path supplies the result of verification.
type testDaemonTeeReceiptChecker struct {
	testInferPassChecker
	policy *ComputePolicy
	floor  ComputeLabel
}

// Keeps the exact verifier input on the call that the real router dispatches.
func (self *testDaemonTeeReceiptChecker) check(_ context.Context, call *InferCall, _ bool) error {
	call.Policy, call.Floor = self.policy, self.floor
	return nil
}

// The immutable verifier input after the route has passed admission.
func testDaemonTeeReceiptPolicy(result *protocol.AttestationResult, label ComputeLabel, custody bool) *ComputePolicy {
	policy := &ComputePolicy{
		Version: result.GetPolicyVersion(),
		Providers: []*ComputePolicyProvider{{
			Id: result.GetProvider(), Label: label,
			Models:   []*ComputePolicyModel{{Model: testDaemonTeeReceiptModel, ProviderModelId: result.GetProviderModelId()}},
			Profiles: []*ComputePolicyProfile{{Id: result.GetProfileId(), Cpu: result.GetCpu(), Review: result.GetProfileReview()}},
		}},
	}
	if custody {
		policy.Custody = []*ComputePolicyCustody{{Provider: result.GetProvider(), Registry: "private-custody-fixture"}}
	}
	return policy
}

// One deterministically scripted router stream through the real infer.run
// collector. Only the path, opened-run store, and append sink are fixtures.
func testDaemonTeeReceipt(t *testing.T, policy *ComputePolicy, floor ComputeLabel, staleCatalog bool,
	before, after []*protocol.AttestationResult) (*testInferDaemonHost, *DaemonInferRunReply) {
	t.Helper()
	const requestModel = "chutes-" + testDaemonTeeReceiptModel
	provider := policy.Providers[0]
	catalogModelId, catalogProfileId := provider.Models[0].ProviderModelId, provider.Profiles[0].Id
	if staleCatalog {
		catalogModelId, catalogProfileId = "old-private-catalog-model", "old-private-catalog-profile"
	}
	world := newTestInferRouterWorld(t, func(world *testInferRouterWorld) {
		world.remote[0].Label = provider.Label
		world.remote[0].Remote.ProviderModelId = catalogModelId
		world.remote[0].Remote.Profiles = []string{catalogProfileId}
		world.checker = &testDaemonTeeReceiptChecker{policy: policy, floor: floor}
		world.tee.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
			emit(&InferEvent{Kind: InferEventStart})
			for _, result := range before {
				emit(&InferEvent{Kind: InferEventAttestation, Attest: result})
			}
			emit(&InferEvent{Kind: InferEventText, Text: "The private model answered."})
			for _, result := range after {
				emit(&InferEvent{Kind: InferEventAttestation, Attest: result})
			}
			emit(&InferEvent{Kind: InferEventUsage, Usage: &InferUsage{InputTokens: 3, OutputTokens: 1}})
			return nil
		}
	})
	host := newTestInferDaemonHost(world.router)
	reply, err := daemonInferRun(t.Context(), host.host, &DaemonInferRunParams{Model: requestModel, Prompt: "Synthetic question."}, host.notify)
	if err != nil {
		t.Fatal(err)
	}
	if reply.Error != nil || reply.Model != requestModel+"-high" || len(world.tee.called()) != 1 ||
		len(world.direct.called()) != 0 || len(world.engine.called()) != 0 || testInferText(host.events) != "The private model answered." ||
		reply.Usage == nil || reply.Usage.InputTokens != 3 || reply.Usage.OutputTokens != 1 {
		t.Fatalf("the ordinary selected stream did not complete: %+v", reply)
	}
	checked := world.tee.called()[0]
	if checked.Policy != policy || checked.Floor != floor || checked.Entry.Remote.ProviderModelId != catalogModelId {
		t.Fatal("the actual path did not use the selected policy and catalog control snapshots")
	}
	return host, reply
}

// The verified event reaches the terminal before content and is preserved
// unchanged in the native model receipt for the same run. An identical
// repeated notification must not introduce conflicting evidence.
func TestDaemonInferRunKeepsVerifiedTeeReceipt(t *testing.T) {
	expected := testDaemonTeeReceiptAttestation()
	host, reply := testDaemonTeeReceipt(t, testDaemonTeeReceiptPolicy(expected, ComputeLabelAp, false), ComputeLabelAp, false,
		[]*protocol.AttestationResult{expected, proto.Clone(expected).(*protocol.AttestationResult)}, nil)
	checkDaemonTeeReceipt(t, host, reply, expected)
	badges := 0
	for _, event := range host.events {
		switch event.Kind {
		case InferEventAttestation:
			if !proto.Equal(event.Attest, expected) {
				t.Fatal("the terminal's attestation was changed")
			}
			badges++
		case InferEventText:
			if badges != 2 {
				t.Fatal("the terminal did not observe the scripted attestation events before content")
			}
		}
	}
}

// The reply carries what is to be said of the machine's GPUs, for ur to say
// beside the answer, and nothing where there is nothing to say.
func TestDaemonInferRunSaysWhatIsKnownOfTheGpus(t *testing.T) {
	for _, unrepaired := range []bool{false, true} {
		result := testDaemonTeeReceiptAttestation()
		result.GpuDriverUnrepaired = unrepaired
		_, reply := testDaemonTeeReceipt(t, testDaemonTeeReceiptPolicy(result, ComputeLabelAp, false), ComputeLabelAp, false, []*protocol.AttestationResult{result}, nil)
		want := ""
		if unrepaired {
			want = attestGpuDriverNote("chutes").Text
		}
		if got := AttestGpuNotesText(reply.GpuNotes); got != want {
			t.Errorf("unrepaired %t: the reply says %q, wanted %q", unrepaired, got, want)
		}
	}
}

// A stale catalog's model ID and profile are not the policy that actually
// checked this call. The record must keep the dispatched call's newer result.
func TestDaemonInferRunUsesDispatchedPolicyForTeeReceipt(t *testing.T) {
	expected := testDaemonTeeReceiptAttestation()
	expected.PolicyVersion = 2
	host, reply := testDaemonTeeReceipt(t, testDaemonTeeReceiptPolicy(expected, ComputeLabelAp, false), ComputeLabelAp, true,
		[]*protocol.AttestationResult{expected}, nil)
	checkDaemonTeeReceipt(t, host, reply, expected)
}

// Verified custody can raise an A1 provider's instance to the A2 floor.
func TestDaemonInferRunKeepsCustodyTeeReceiptAtA2(t *testing.T) {
	expected := testDaemonTeeReceiptAttestation()
	expected.Label = string(ComputeLabelA2)
	host, reply := testDaemonTeeReceipt(t, testDaemonTeeReceiptPolicy(expected, ComputeLabelA1, true), ComputeLabelA2, false,
		[]*protocol.AttestationResult{expected}, nil)
	checkDaemonTeeReceipt(t, host, reply, expected)
}

// The native receipt must retain exactly the proof for the run the daemon opened.
func checkDaemonTeeReceipt(t *testing.T, host *testInferDaemonHost, reply *DaemonInferRunReply, expected *protocol.AttestationResult) {
	t.Helper()
	if !reply.Recorded || reply.RecordError != "" || len(host.writer.drafts) != 1 {
		t.Fatalf("the verified TEE call did not append exactly one receipt: recorded=%t appends=%d error=%q",
			reply.Recorded, len(host.writer.drafts), reply.RecordError)
	}
	if len(host.runs) != 1 || host.runs[0].RunId != reply.RunId || host.runs[0].Harness != daemonInferRunHarness {
		t.Fatal("the daemon did not open the same native run")
	}
	draft := host.writer.drafts[0]
	body, ok := draft.Body.(*protocol.ModelCallBody)
	if !ok || draft.Kind != RecordKindModelCall || draft.Source != RecordSourceObserved ||
		draft.RunId == nil || *draft.RunId != reply.RunId || body.GetRequestId() == "" || body.GetModel() != reply.Model ||
		body.GetRoute() != RecordModelCallRouteTee || body.GetProvider() != expected.GetProvider() ||
		body.GetInputTokens() != 3 || body.GetOutputTokens() != 1 || body.GetPlatform().GetEvidence() != RecordModelEvidenceAttested ||
		body.GetPlatform().GetValue() != expected.GetProfileId() || !proto.Equal(body.GetAttestation(), expected) {
		t.Fatalf("the model receipt did not preserve this run or its exact attestation: %+v", draft)
	}
}

// Having reached the selected stream is not permission to sign a TEE receipt
// when its evidence is absent, wrong, late, or inconsistent across events.
func TestDaemonInferRunRefusesInvalidTeeReceipt(t *testing.T) {
	verified := testDaemonTeeReceiptAttestation()
	policy := testDaemonTeeReceiptPolicy(verified, ComputeLabelAp, false)
	revoked := testDaemonTeeReceiptPolicy(verified, ComputeLabelAp, false)
	revoked.Revoked.Profiles = []string{verified.GetProfileId()}
	custody := testDaemonTeeReceiptPolicy(verified, ComputeLabelA1, true)
	wrong := func(update func(*protocol.AttestationResult)) *protocol.AttestationResult {
		result := proto.Clone(verified).(*protocol.AttestationResult)
		update(result)
		return result
	}
	asEvents := func(results ...*protocol.AttestationResult) []*protocol.AttestationResult { return results }
	cases := []struct {
		name   string
		policy *ComputePolicy
		floor  ComputeLabel
		before []*protocol.AttestationResult
		after  []*protocol.AttestationResult
		reason string
	}{
		{name: "absent", reason: "no verified attestation"},
		{name: "wrong provider", before: asEvents(wrong(func(result *protocol.AttestationResult) {
			result.Provider = "other-private-fixture"
		})), reason: "does not match the resolved TEE model"},
		{name: "wrong model", before: asEvents(wrong(func(result *protocol.AttestationResult) {
			result.ProviderModelId = "other-private-model"
		})), reason: "does not match the resolved TEE model"},
		{name: "wrong profile", before: asEvents(wrong(func(result *protocol.AttestationResult) {
			result.ProfileId = "other-private-profile"
		})), reason: "does not match the resolved TEE model"},
		{name: "A2 claimed by an AP provider", before: asEvents(wrong(func(result *protocol.AttestationResult) {
			result.Label = string(ComputeLabelA2)
		})), reason: "does not match the resolved TEE model"},
		{name: "A1 falls below the dispatched A2 floor", policy: custody, floor: ComputeLabelA2,
			before: asEvents(wrong(func(result *protocol.AttestationResult) {
				result.Label = string(ComputeLabelA1)
			})), reason: "does not match the resolved TEE model"},
		{name: "wrong policy version", before: asEvents(wrong(func(result *protocol.AttestationResult) {
			result.PolicyVersion++
		})), reason: "does not match the resolved TEE model"},
		{name: "revoked profile", policy: revoked, before: asEvents(verified),
			reason: "does not match the resolved TEE model"},
		{name: "missing key digest", before: asEvents(wrong(func(result *protocol.AttestationResult) {
			result.KeySha256 = nil
		})), reason: "does not match the resolved TEE model"},
		{name: "late", after: asEvents(verified), reason: "conflicting or late TEE attestation"},
		{name: "conflicting after output", before: asEvents(verified), after: asEvents(wrong(func(result *protocol.AttestationResult) {
			other := sha256.Sum256([]byte("a different private test instance key"))
			result.KeySha256 = other[:]
		})), reason: "conflicting or late TEE attestation"},
	}
	for _, testCase := range cases {
		casePolicy, floor := testCase.policy, testCase.floor
		if casePolicy == nil {
			casePolicy = policy
		}
		if floor == "" {
			floor = ComputeLabelAp
		}
		host, reply := testDaemonTeeReceipt(t, casePolicy, floor, false, testCase.before, testCase.after)
		if reply.Recorded || len(host.writer.drafts) != 0 || !strings.Contains(reply.RecordError, testCase.reason) {
			t.Errorf("%s: recorded=%t appends=%d error=%q, want no receipt with %q",
				testCase.name, reply.Recorded, len(host.writer.drafts), reply.RecordError, testCase.reason)
		}
	}
}

// The existing direct route still streams and writes its normal receipt with
// no TEE result.
func TestDaemonInferRunRecordsDirectWithoutTeeReceipt(t *testing.T) {
	world := newTestInferRouterWorld(t, nil)
	host := newTestInferDaemonHost(world.router)
	reply, err := daemonInferRun(t.Context(), host.host, &DaemonInferRunParams{Model: "engy-glm-5.2-off", Prompt: "Synthetic question."}, host.notify)
	if err != nil {
		t.Fatal(err)
	}
	if reply.Error != nil || !reply.Recorded || len(host.writer.drafts) != 1 ||
		len(world.direct.called()) != 1 || len(world.tee.called()) != 0 || testInferText(host.events) != "direct" {
		t.Fatalf("the ordinary direct call did not stream and record: %+v", reply)
	}
	body, ok := host.writer.drafts[0].Body.(*protocol.ModelCallBody)
	if !ok || body.GetRoute() != RecordModelCallRouteDirect || body.GetAttestation() != nil {
		t.Fatalf("the direct receipt has the wrong route or evidence: %v", body)
	}
}

// A TEE or direct call whose stream breaks before its usage can still be charged, so its record names the request id its
// events carried, never one the daemon makes up, which no charge holds (DESIGN-COMPUTE.md 6.8, 9.4).
func TestDaemonInferRunNamesTheRequestOfACutCall(t *testing.T) {
	verified := testDaemonTeeReceiptAttestation()
	policy := testDaemonTeeReceiptPolicy(verified, ComputeLabelAp, false)
	for _, model := range []string{"chutes-" + testDaemonTeeReceiptModel, "engy-glm-5.2-off"} {
		requestId := NewId()
		world := newTestInferRouterWorld(t, func(world *testInferRouterWorld) {
			world.remote[0].Label = policy.Providers[0].Label
			world.remote[0].Remote.ProviderModelId = verified.GetProviderModelId()
			world.remote[0].Remote.Profiles = []string{verified.GetProfileId()}
			world.checker = &testDaemonTeeReceiptChecker{policy: policy, floor: ComputeLabelAp}
			world.tee.script = func(_ context.Context, _ *InferCall, emit InferEmit) error {
				emit(&InferEvent{Kind: InferEventAttestation, Attest: verified, requestId: requestId})
				emit(&InferEvent{Kind: InferEventText, Text: "The private"})
				return newInferError(InferErrorEngineFailed, "the provider's stream broke")
			}
			world.direct.script = func(_ context.Context, _ *InferCall, emit InferEmit) error {
				emit(&InferEvent{Kind: InferEventStart, requestId: requestId})
				emit(&InferEvent{Kind: InferEventText, Text: "The private"})
				return newInferError(InferErrorEngineFailed, "the provider's stream broke")
			}
		})
		host := newTestInferDaemonHost(world.router)
		reply, err := daemonInferRun(t.Context(), host.host, &DaemonInferRunParams{Model: model, Prompt: "Synthetic question."}, host.notify)
		if err != nil {
			t.Fatal(err)
		}
		if reply.Error == nil || reply.Usage != nil || !reply.Recorded || len(host.writer.drafts) != 1 || testInferText(host.events) != "The private" {
			t.Fatalf("%s: the cut call did not fail and record: %+v", model, reply)
		}
		if body, ok := host.writer.drafts[0].Body.(*protocol.ModelCallBody); !ok || body.GetRequestId() != requestId.String() {
			t.Fatalf("%s: the record names the request %q, not the call's own %s", model, body.GetRequestId(), requestId)
		}
	}
}
