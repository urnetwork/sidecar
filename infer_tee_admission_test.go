//go:build !ios_extension && !sidecar_http

// Signed policy routing and device-owned TDX evidence for the typed side of TEE prepare.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The synthetic provider presents freshly signed evidence through the verifier's
// TLS dialer. Its policy uses a test release key and pins three distinct hosts.
func testInferTeeAdmissionWorld(t *testing.T, failed []string) (*testChutesWorld, *InferCall, *AttestVerifier, *testAttestDialer) {
	t.Helper()
	world := newTestChutesWorld(t)
	provider := world.tdx.provider
	provider.Id = "teeadmit"
	provider.Transport = testComputePolicyTeeTransport()
	world.tdx.policy = testInferTeeAdmissionSign(t, world.tdx.policy)
	world.tdx.serve()
	if failed == nil {
		failed = []string{}
	}

	dialer := newTestAttestDialer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		wantPath := strings.Replace(provider.Transport.Evidence.Path, "{model}", testChutesChuteId, 1)
		nonce, err := hex.DecodeString(request.URL.Query().Get("nonce"))
		if request.Method != http.MethodGet || request.Host != provider.Transport.Evidence.Host || request.URL.Path != wantPath ||
			err != nil || len(nonce) != 32 || request.Header.Get("Authorization") != "" || request.Header.Get("DPoP") != "" {
			t.Error("evidence request did not use the signed GET with only the device nonce")
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		// The request nonce belongs to this answer. The rest of the synthetic
		// platform is the same one whose root and measurements the policy pins.
		response := *world
		tdx := *world.tdx
		response.tdx = &tdx
		response.nonce = nonce
		response.bodyNonce = hex.EncodeToString(nonce)
		err = json.NewEncoder(writer).Encode(map[string]any{
			"evidence":            []any{response.entry()},
			"failed_instance_ids": failed,
		})
		if err != nil {
			t.Error(err)
		}
	}))
	verifier, err := NewAttestVerifier(&AttestVerifierArgs{
		Policy:     func() (*ComputePolicy, error) { return world.tdx.policy, nil },
		Collateral: world.tdx.client,
		Dialer:     dialer,
		Settings:   world.tdx.settings,
		Clock:      world.tdx.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return world, testInferTeeCatalogCall(world.tdx.policy, provider.Id), verifier, dialer
}

// Joins a synthetic catalog model with its signed policy through the device's normal join.
func testInferTeeCatalogCall(policy *ComputePolicy, provider string) *InferCall {
	model := &protocol.InferCatalogModel{
		Provider: provider, Model: testChutesModel, Kind: protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE,
		Label: string(ComputeLabelAp), Efforts: []string{"off"}, DefaultEffort: "off", ProviderModelId: "unsigned-catalog-id",
	}
	entry := inferJoinCatalogEntry(&InferCatalogAnswerEntry{Model: model, Entry: inferCatalogModelEntry(model)}, policy)
	return &InferCall{
		Request: &InferRequest{}, Entry: entry, Effort: InferEffortOff, Name: entry.Name(InferEffortOff),
		Policy: policy, Floor: ComputeLabelAp,
	}
}

// Tests use the same encoding, certified signer and verifier as signed policy fixtures.
func testInferTeeAdmissionSign(t *testing.T, policy *ComputePolicy) *ComputePolicy {
	t.Helper()
	document, err := computePolicyCanonical(policy)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := testAttestVerifyDocument(t, document)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// The normalized broker records for the synthetic model, with deliberately
// mutable slices to check ownership at the device handoff.
func testInferTeePrepared(world *testChutesWorld) []inferTeePreparedInstance {
	return []inferTeePreparedInstance{{
		InstanceId: world.instanceId, E2ePublicKey: bytes.Clone(world.e2eKey), Nonces: []string{"fixture-invoke-nonce"},
	}}
}

func TestInferTeeAdmissionUsesSignedRouteAndBoundInstance(t *testing.T) {
	world, call, verifier, dialer := testInferTeeAdmissionWorld(t, []string{"instance-down"})
	ctx := context.Background()
	admission, err := beginInferTeeAdmission(ctx, call, verifier)
	if err != nil {
		t.Fatal(err)
	}
	scope := admission.scope
	transport := world.tdx.provider.Transport
	if scope.provider != world.tdx.provider.Id || scope.name != call.Name || scope.providerModelId != testChutesChuteId ||
		scope.binding != AttestSchemeChutesE2e || scope.invoke != transport.Invoke || scope.envelope != transport.Envelope ||
		scope.instanceList.Host != transport.InstanceList.Host || scope.instanceList.Path != "/instances/"+testChutesChuteId ||
		!slices.Equal(scope.invokeHeaders, transport.InvokeHeaders) {
		t.Fatal("the device did not resolve the exact signed model and transport")
	}
	if got := dialer.asked(); !slices.Equal(got, []string{transport.Evidence.Host + ":443"}) {
		t.Fatalf("device tunnel addressed %v", got)
	}
	prepared := testInferTeePrepared(world)
	prepared = append(prepared, inferTeePreparedInstance{InstanceId: "unlisted-instance", E2ePublicKey: []byte("other-key"), Nonces: []string{"other-nonce"}})
	copyOfAdmission := *admission
	invoke, err := copyOfAdmission.takeInvocation(ctx, prepared, http.MethodPost, transport.Invoke, transport.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	prepared[0].E2ePublicKey[0] ^= 1
	prepared[0].Nonces[0] = "changed-after-prepare"
	key := sha256.Sum256(world.e2eKey)
	if invoke.instanceId != world.instanceId || invoke.nonce != "fixture-invoke-nonce" || !bytes.Equal(invoke.publicKey, world.e2eKey) ||
		invoke.attestation.GetProviderModelId() != testChutesChuteId || invoke.attestation.GetProvider() != scope.provider ||
		invoke.attestation.GetInstanceId() != world.instanceId || !bytes.Equal(invoke.attestation.GetKeySha256(), key[:]) {
		t.Fatal("the invoke did not bind the independently attested instance and key")
	}
	if again, err := admission.takeInvocation(ctx, prepared, http.MethodPost, transport.Invoke, transport.Envelope); again != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified {
		t.Fatalf("a second handoff took the same admission: %v", err)
	}
}

func TestInferTeeAdmissionRefusesBelowHalfIndependentList(t *testing.T) {
	world, call, verifier, _ := testInferTeeAdmissionWorld(t, []string{"instance-down-a", "instance-down-b"})
	ctx := context.Background()
	admission, err := beginInferTeeAdmission(ctx, call, verifier)
	if err != nil {
		t.Fatal(err)
	}
	transport := world.tdx.provider.Transport
	invoke, err := admission.takeInvocation(ctx, testInferTeePrepared(world), http.MethodPost, transport.Invoke, transport.Envelope)
	if invoke != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified || !strings.Contains(err.Error(), "covers 1 of 3 instances") {
		t.Fatalf("a prepared key below half the independent list yielded %v, %v", invoke, err)
	}
}

func TestInferTeeAdmissionRefusesUnboundKey(t *testing.T) {
	world, call, verifier, _ := testInferTeeAdmissionWorld(t, nil)
	ctx := context.Background()
	admission, err := beginInferTeeAdmission(ctx, call, verifier)
	if err != nil {
		t.Fatal(err)
	}
	prepared := testInferTeePrepared(world)
	prepared[0].E2ePublicKey[0] ^= 1
	transport := world.tdx.provider.Transport
	if invoke, err := admission.takeInvocation(ctx, prepared, http.MethodPost, transport.Invoke, transport.Envelope); invoke != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified {
		t.Fatalf("the device handed off a key the real verifier could not bind: %v", err)
	}
}

func TestInferTeeAdmissionRefusesRogueRouteAndPolicyTurnover(t *testing.T) {
	world, call, verifier, _ := testInferTeeAdmissionWorld(t, nil)
	ctx := context.Background()
	transport := world.tdx.provider.Transport
	prepared := testInferTeePrepared(world)
	for _, route := range []struct {
		method   string
		endpoint ComputePolicyTeeEndpoint
		envelope string
	}{
		{method: http.MethodGet, endpoint: transport.Invoke, envelope: transport.Envelope},
		{method: http.MethodPost, endpoint: transport.InstanceList, envelope: transport.Envelope},
		{method: http.MethodPost, endpoint: transport.Invoke, envelope: "different-envelope"},
	} {
		admission, err := beginInferTeeAdmission(ctx, call, verifier)
		if err != nil {
			t.Fatal(err)
		}
		if invoke, err := admission.takeInvocation(ctx, prepared, route.method, route.endpoint, route.envelope); invoke != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified {
			t.Fatalf("a rogue route received an invocation: %v", err)
		}
		if invoke, err := admission.takeInvocation(ctx, prepared, http.MethodPost, transport.Invoke, transport.Envelope); invoke != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified {
			t.Fatalf("the admission fell back after a rogue route: %v", err)
		}
	}
	admission, err := beginInferTeeAdmission(ctx, call, verifier)
	if err != nil {
		t.Fatal(err)
	}
	newer := *world.tdx.policy
	newer.Version++
	world.tdx.policy = testInferTeeAdmissionSign(t, &newer)
	if invoke, err := admission.takeInvocation(ctx, prepared, http.MethodPost, transport.Invoke, transport.Envelope); invoke != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified {
		t.Fatalf("the admission handed off an old policy scope: %v", err)
	}
}

func TestInferTeeAdmissionRefusesAlteredSignedSelection(t *testing.T) {
	_, call, verifier, dialer := testInferTeeAdmissionWorld(t, nil)
	altered := *call
	altered.Entry = call.Entry.clone()
	altered.Entry.Remote.ProviderModelId = "rogue-model"
	if admission, err := beginInferTeeAdmission(context.Background(), &altered, verifier); admission != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified {
		t.Fatalf("an altered signed selection obtained admission: %v", err)
	}
	if dialed := dialer.asked(); len(dialed) != 0 {
		t.Fatalf("the device made an evidence request before refusing the altered selection: %v", dialed)
	}
}

func TestInferTeeScopeSeparatesSignedProviders(t *testing.T) {
	world, _, verifier, _ := testInferTeeAdmissionWorld(t, nil)
	first := world.tdx.policy.Providers[0]
	second := *first
	second.Id = "teesecond"
	second.Models = []*ComputePolicyModel{{Model: testChutesModel, ProviderModelId: "chute-fixture-two"}}
	profile := *first.Profiles[0]
	profile.Id = "tee-second-test-profile"
	second.Profiles = []*ComputePolicyProfile{&profile}
	second.Transport = testComputePolicyTeeTransport()
	second.Transport.Evidence.Host = "evidence-two.example"
	second.Transport.InstanceList.Host = "instances-two.example"
	second.Transport.Invoke.Host = "invoke-two.example"
	second.Transport.Envelope = "test-tee-envelope-two"
	dual := *world.tdx.policy
	dual.Providers = []*ComputePolicyProvider{first, &second}
	policy := testInferTeeAdmissionSign(t, &dual)

	call := testInferTeeCatalogCall(policy, first.Id)
	firstScope, err := inferTeeScopeOf(call, verifier.settings)
	if err != nil {
		t.Fatal(err)
	}
	secondCall := testInferTeeCatalogCall(policy, second.Id)
	secondScope, err := inferTeeScopeOf(secondCall, verifier.settings)
	if err != nil {
		t.Fatal(err)
	}
	if firstScope.providerModelId == secondScope.providerModelId || firstScope.evidence.Host == secondScope.evidence.Host ||
		firstScope.instanceList.Host == secondScope.instanceList.Host || firstScope.invoke == secondScope.invoke ||
		firstScope.envelope == secondScope.envelope {
		t.Fatal("two signed providers resolved a shared model or route")
	}
	call.Entry = secondCall.Entry
	if scope, err := inferTeeScopeOf(call, verifier.settings); scope != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified {
		t.Fatalf("one provider's canonical call acquired another's scope: %v", err)
	}
}
