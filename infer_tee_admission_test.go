//go:build !ios_extension && !sidecar_http && !js

// Signed policy routing and device-owned TDX evidence for the typed side of TEE prepare.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The synthetic provider presents freshly signed evidence through the verifier's
// TLS dialer. Its policy uses a test release key and pins three distinct hosts.
func testInferTeeAdmissionWorld(t *testing.T, failed []string, otherInstances ...string) (*testChutesWorld, *InferCall, *AttestVerifier, *testAttestDialer) {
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
		entries := []any{response.entry()}
		for _, instance := range otherInstances {
			response.instanceId = instance
			entries = append(entries, response.entry())
		}
		err = json.NewEncoder(writer).Encode(map[string]any{
			"evidence":            entries,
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
	return world, testInferTeeCatalogCall(t, world.tdx.policy, provider.Id, world.tdx.clock.Now()), verifier, dialer
}

// Joins a synthetic catalog model with its signed policy through the device's normal join.
func testInferTeeCatalogCall(t *testing.T, policy *ComputePolicy, provider string, now time.Time) *InferCall {
	t.Helper()
	model := &protocol.InferCatalogModel{
		Provider: provider, Model: testChutesModel, Kind: protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE,
		Label: string(ComputeLabelAp), Efforts: []string{"off"}, DefaultEffort: "off", ProviderModelId: "unsigned-catalog-id",
	}
	entry := inferJoinCatalogEntry(&InferCatalogAnswerEntry{Model: model, Entry: inferCatalogModelEntry(model)}, policy, now)
	if entry == nil {
		t.Fatalf("signed catalog omitted the admission fixture for %q", provider)
	}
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
	if pass := verifier.Passes().Get(scope.provider, world.instanceId, key, call.Policy.Version); pass != nil {
		t.Fatal("a successful provisional handoff published a pass in the shared verifier")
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

// A dialer whose tunnel the broker refuses.
type testInferTeeRefusedDialer struct {
	err error
}

// The broker's refusal.
func (self *testInferTeeRefusedDialer) DialTls(ctx context.Context, address string) (*tls.Conn, error) {
	return nil, self.err
}

// An evidence read refused for its rate fails the call capacity with the time to ask again, which a run waits out
// (D-TEEP-10), whether the broker refused the tunnel or the provider the fetch; any other refusal leaves the call
// unverified, with no time.
func TestInferTeeAdmissionBacksOffRefusedEvidence(t *testing.T) {
	host := func(status int, retryAfter string) attestTlsDialer {
		return newTestAttestDialer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if retryAfter != "" {
				writer.Header().Set("Retry-After", retryAfter)
			}
			writer.WriteHeader(status)
		}))
	}
	broker := func(status int, code string, retryAfter time.Duration) attestTlsDialer {
		return &testInferTeeRefusedDialer{err: &ComputeServiceError{Route: "GET /v1/tunnel", Status: status, Code: code, RetryAfter: retryAfter}}
	}
	for _, test := range []struct {
		name       string
		dialer     attestTlsDialer
		code       InferErrorCode
		retryAfter time.Duration
	}{
		{name: "the broker's rate", dialer: broker(http.StatusTooManyRequests, ComputeRefusalRateLimited, 41*time.Second), code: InferErrorCapacity, retryAfter: 41 * time.Second},
		{name: "the provider's rate", dialer: host(http.StatusTooManyRequests, "17"), code: InferErrorCapacity, retryAfter: 17 * time.Second},
		{name: "the provider's rate for longer than a duration holds", dialer: host(http.StatusTooManyRequests, "9223372037"), code: InferErrorCapacity},
		{name: "the provider's rate for a time that would wrap to a moment", dialer: host(http.StatusTooManyRequests, "18446744074"), code: InferErrorCapacity},
		{name: "the provider's rate with no time", dialer: host(http.StatusTooManyRequests, ""), code: InferErrorCapacity},
		{name: "a host off the allowlist", dialer: broker(http.StatusForbidden, "tunnel_refused", 0), code: InferErrorTeeUnverified},
		{name: "a provider's failure", dialer: host(http.StatusBadGateway, "17"), code: InferErrorTeeUnverified},
	} {
		world, call, verifier, _ := testInferTeeAdmissionWorld(t, nil)
		verifier.dialer = test.dialer
		admission, err := beginInferTeeAdmission(context.Background(), call, verifier)
		var failure *InferError
		if admission != nil || !errors.As(err, &failure) || failure.Code != test.code {
			t.Fatalf("%s: admission %v, %v, want %s", test.name, admission != nil, err, test.code)
		}
		want := int64(0)
		if 0 < test.retryAfter {
			want = world.tdx.clock.Now().Add(test.retryAfter).UnixMilli()
		}
		if failure.RetryAtMs != want {
			t.Errorf("%s: asks again at %d, want %d", test.name, failure.RetryAtMs, want)
		}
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

func TestInferTeeAdmissionRefusesClaimedMajorityWithOneVerifiedKey(t *testing.T) {
	world, call, verifier, _ := testInferTeeAdmissionWorld(t,
		[]string{"instance-down-a", "instance-down-b", "instance-down-c"}, "instance-other")
	ctx := context.Background()
	admission, err := beginInferTeeAdmission(ctx, call, verifier)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey := bytes.Clone(world.e2eKey)
	wrongKey[0] ^= 1
	prepared := append(testInferTeePrepared(world),
		inferTeePreparedInstance{InstanceId: "instance-other", E2ePublicKey: wrongKey, Nonces: []string{"other-invoke-nonce"}},
		inferTeePreparedInstance{InstanceId: "instance-down-a", E2ePublicKey: wrongKey, Nonces: []string{"down-invoke-nonce"}},
	)
	transport := world.tdx.provider.Transport
	invoke, err := admission.takeInvocation(ctx, prepared, http.MethodPost, transport.Invoke, transport.Envelope)
	if invoke != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified || !strings.Contains(err.Error(), "verified 1 of 5") {
		t.Fatalf("three prepare rows with only one verified key yielded %v, %v", invoke, err)
	}
	key := sha256.Sum256(world.e2eKey)
	if pass := verifier.Passes().Get(call.Entry.Provider, world.instanceId, key, call.Policy.Version); pass != nil {
		t.Fatal("the failed quorum published its singleton pass in the shared verifier")
	}
}

// A GPU verifier whose every report holds: each names the device that signed it.
type testInferTeeGpus struct {
	claims AttestGpuClaims
}

// See attestGpuVerifier.
func (self *testInferTeeGpus) verifyGpus(ctx context.Context, args *attestGpuArgs) (*attestGpuVerdict, error) {
	devices, err := attestReadDevices("GPU", args.Evidence.Items, args.Nonce)
	if err != nil {
		return nil, err
	}
	verdict := &attestGpuVerdict{verifier: "synthetic"}
	for index, device := range devices {
		gpu := self.claims
		gpu.Index, gpu.Serial, gpu.chip = index, device.serial, device.chip
		verdict.gpus = append(verdict.gpus, &gpu)
	}
	return verdict, nil
}

// One GPU can answer for two machines, and each machine's own evidence holds. It is in one of them at most, so neither
// gets the prompt while both checks are current, whether one call read them or two.
func TestInferTeeAdmissionRefusesOneGpuBehindTwoMachines(t *testing.T) {
	world, _, verifier, _ := testInferTeeAdmissionWorld(t, nil)
	reviewed, _, _, gpus := testAttestGpuPlacement(1)
	reviewed.GpuModel, gpus[0].Model = "b200", "b200"
	profile := world.tdx.policy.Provider(world.tdx.provider.Id).Profiles[0]
	profile.GpuModel, profile.GpuCount, profile.GpuTopology = reviewed.GpuModel, reviewed.GpuCount, reviewed.GpuTopology
	profile.GpuDriverMin, profile.GpuVbiosReleases = reviewed.GpuDriverMin, reviewed.GpuVbiosReleases
	world.tdx.policy.Provider(world.tdx.provider.Id).Models[0].GpuCount = 1
	world.tdx.policy = testInferTeeAdmissionSign(t, world.tdx.policy)
	call := testInferTeeCatalogCall(t, world.tdx.policy, world.tdx.provider.Id, world.tdx.clock.Now())
	verifier.gpus = &testInferTeeGpus{claims: *gpus[0]}

	type machine struct {
		id  string
		pck *testCollateralPki
		gpu *testDevice
	}
	shared, own := newTestCards(t, attestChipBlackwell, 1)[0], newTestDevice(t, attestChipBlackwell, "1650035000009")
	own.signMode(attestDeviceModeSingle)
	first := machine{id: "instance-first", pck: world.tdx.pck, gpu: shared}
	second := machine{id: "instance-second", pck: newTestTdxPck(t, world.tdx.platformCa, bytes.Repeat([]byte{0x5b}, 16)), gpu: shared}
	third := machine{id: "instance-third", pck: newTestTdxPck(t, world.tdx.platformCa, bytes.Repeat([]byte{0x5c}, 16)), gpu: own}
	transport := world.tdx.provider.Transport
	take := func(machines ...machine) (*inferTeeVerifiedInvocation, error) {
		t.Helper()
		verifier.dialer = newTestAttestDialer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			nonce, err := hex.DecodeString(request.URL.Query().Get("nonce"))
			if err != nil {
				t.Error(err)
			}
			entries := []any{}
			for _, machine := range machines {
				response, tdx := *world, *world.tdx
				tdx.pck = machine.pck
				response.tdx, response.instanceId, response.nonce, response.bodyNonce = &tdx, machine.id, nonce, hex.EncodeToString(nonce)
				response.gpus = []*testDevice{machine.gpu}
				entries = append(entries, response.entry())
			}
			if err := json.NewEncoder(writer).Encode(map[string]any{"evidence": entries, "failed_instance_ids": []string{}}); err != nil {
				t.Error(err)
			}
		}))
		admission, err := beginInferTeeAdmission(context.Background(), call, verifier)
		if err != nil {
			t.Fatal(err)
		}
		prepared := []inferTeePreparedInstance{}
		for _, machine := range machines {
			prepared = append(prepared, inferTeePreparedInstance{InstanceId: machine.id, E2ePublicKey: bytes.Clone(world.e2eKey), Nonces: []string{"nonce-of-" + machine.id}})
		}
		return admission.takeInvocation(context.Background(), prepared, http.MethodPost, transport.Invoke, transport.Envelope)
	}
	requireRefused := func(name string, count int, machines ...machine) {
		t.Helper()
		invoke, err := take(machines...)
		want := fmt.Sprintf("verified 0 of %d independently listed TEE instances, need 1 (%s)", count, AttestCheckGpuHost)
		if invoke != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified || !strings.Contains(err.Error(), want) {
			t.Errorf("%s yielded %v, %v, wanted %q", name, invoke, err, want)
		}
	}

	if invoke, err := take(first); err != nil || invoke.instanceId != first.id {
		t.Fatalf("a machine with a GPU of its own: %v, %v", invoke, err)
	}
	requireRefused("a second machine the next call finds the GPU behind", 1, second)
	requireRefused("the first one after it", 1, first)
	requireRefused("both in one call", 2, first, second)
	for range 3 {
		if invoke, err := take(first, second, third); err == nil || !strings.Contains(err.Error(), "verified 1 of 3") {
			t.Errorf("one sound machine beside the two yielded %v, %v", invoke, err)
		}
		if invoke, err := take(second, third); err != nil || invoke.instanceId != third.id {
			t.Errorf("the prompt went to %v, %v, wanted the machine with a GPU of its own", invoke, err)
		}
	}
	// what the checks saw counts as long as the checks do
	world.tdx.clock.Set(world.tdx.clock.Now().Add(verifier.settings.PassLifetime))
	if invoke, err := take(second); err != nil || invoke.instanceId != second.id {
		t.Errorf("the GPU's one machine once the other's check has lapsed: %v, %v", invoke, err)
	}
}

func TestInferTeeAdmissionBoundsHandoffToEvidenceChallenge(t *testing.T) {
	world, call, verifier, _ := testInferTeeAdmissionWorld(t, nil)
	ctx := context.Background()
	firstExpires := world.tdx.clock.Now().Add(verifier.settings.PassLifetime)
	admission, err := beginInferTeeAdmission(ctx, call, verifier)
	if err != nil {
		t.Fatal(err)
	}
	world.tdx.clock.Set(firstExpires.Add(-time.Nanosecond))
	transport := world.tdx.provider.Transport
	prepared := testInferTeePrepared(world)
	invoke, err := admission.takeInvocation(ctx, prepared, http.MethodPost, transport.Invoke, transport.Envelope)
	if err != nil || invoke == nil || !invoke.expires.Equal(firstExpires) {
		t.Fatalf("late prepare did not keep the original challenge lifetime: %v, %v", invoke, err)
	}
	secondExpires := world.tdx.clock.Now().Add(verifier.settings.PassLifetime)
	admission, err = beginInferTeeAdmission(ctx, call, verifier)
	if err != nil {
		t.Fatal(err)
	}
	world.tdx.clock.Set(secondExpires)
	if invoke, err := admission.takeInvocation(ctx, prepared, http.MethodPost, transport.Invoke, transport.Envelope); invoke != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified {
		t.Fatalf("the device handed off an expired evidence challenge: %v", err)
	}
}

func TestInferTeeAdmissionRefusesProfileExpiredAfterVerification(t *testing.T) {
	world, _, verifier, _ := testInferTeeAdmissionWorld(t, nil)
	profileExpires := world.tdx.clock.Now().Add(verifier.settings.PassLifetime / 2)
	policy := *world.tdx.policy
	provider := *policy.Providers[0]
	profile := *provider.Profiles[0]
	profile.ExpiresMs = profileExpires.UnixMilli()
	provider.Profiles = []*ComputePolicyProfile{&profile}
	policy.Providers = []*ComputePolicyProvider{&provider}
	world.tdx.policy = testInferTeeAdmissionSign(t, &policy)
	call := testInferTeeCatalogCall(t, world.tdx.policy, provider.Id, world.tdx.clock.Now())
	ctx := context.Background()
	admission, err := beginInferTeeAdmission(ctx, call, verifier)
	if err != nil {
		t.Fatal(err)
	}

	// Advance the trusted test clock after the real verifier has produced a
	// pass. This leaves the evidence challenge and pass lifetime current.
	admissionVerifier := admission.state.Load().verifier
	readPolicy := admissionVerifier.policy
	key := sha256.Sum256(world.e2eKey)
	verified := false
	admissionVerifier.policy = func() (*ComputePolicy, error) {
		policy, err := readPolicy()
		if policy != nil && admissionVerifier.Passes().Get(provider.Id, world.instanceId, key, policy.Version) != nil {
			verified = true
			world.tdx.clock.Set(profileExpires)
		}
		return policy, err
	}
	transport := provider.Transport
	invoke, err := admission.takeInvocation(ctx, testInferTeePrepared(world), http.MethodPost, transport.Invoke, transport.Envelope)
	if !verified || invoke != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified {
		t.Fatalf("a verified instance whose profile expired before handoff yielded %v, %v", invoke, err)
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

	call := testInferTeeCatalogCall(t, policy, first.Id, world.tdx.clock.Now())
	firstScope, err := inferTeeScopeOf(call, verifier.settings)
	if err != nil {
		t.Fatal(err)
	}
	secondCall := testInferTeeCatalogCall(t, policy, second.Id, world.tdx.clock.Now())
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
