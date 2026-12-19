//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A running Sidecar refuses direct inference before authorization if its policy has lapsed,
// the provider has no adapter or the selected route is unavailable (INFER-M12-03, §30.8).

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// A gate that lets remote work run.
type testDirectOpenGate struct{}

func (self testDirectOpenGate) RemoteWork(ctx context.Context, operation ComputeRemoteOperation) error {
	return nil
}

// The least half that writes a request.
type testDirectBareHalf struct{}

func (self testDirectBareHalf) Provider() string { return "engy" }
func (self testDirectBareHalf) Efforts() map[InferEffort]string {
	return map[InferEffort]string{InferEffortOff: "none"}
}
func (self testDirectBareHalf) BuildRequest(args *InferProviderRequestArgs) (*InferProviderRequest, error) {
	return &InferProviderRequest{Method: http.MethodPost, Path: "/v1/chat/completions", Body: []byte(`{"model":"` + args.ProviderModelId + `"}`)}, nil
}
func (self testDirectBareHalf) ReadStream(ctx context.Context, answer *InferProviderAnswer, emit InferEmit) (*InferProviderStreamEnd, error) {
	return nil, newInferError(InferErrorEngineFailed, "no stream here")
}
func (self testDirectBareHalf) CheckReceipt(args *InferProviderReceiptArgs) (*InferProviderReceipt, error) {
	return nil, newInferError(InferErrorModelRefused, "no receipt here")
}
func (self testDirectBareHalf) Envelope() InferProviderEnvelope { return nil }

func TestDirectPathOnASidecarFailsClosed(t *testing.T) {
	if !slices.ContainsFunc(inferRemotePathRegistrations, func(registration *inferRemotePathRegistration) bool {
		return registration.kind == InferCatalogKindDirect
	}) {
		t.Fatal("no direct path is registered")
	}
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestSidecarPlatform()
	settings := testSidecarSettings(platform)
	// the gate's refresh fetches from no serving path, so a test reaches no host
	settings.Attest = DefaultAttestSettings()
	settings.Attest.FetchBaseUrls = nil
	sidecar, err := NewSidecar(context.Background(), &testSidecarHost{store: instance.Store(&enrollment.networkId)}, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), sidecarTestTimeout)
		defer cancel()
		sidecar.CloseAndWait(ctx)
	})
	constructed, err := newSidecarInferDirectPath(sidecar, DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	path := constructed.(*InferDirectPath)
	runId := NewId()
	call := &InferCall{
		Request: &InferRequest{Model: "engy-glm-5.2-off", RunId: &runId},
		Entry: &InferCatalogEntry{
			Provider: "engy", Model: "glm-5.2", Kind: InferCatalogKindDirect, Label: ComputeLabelNone,
			Efforts: []InferEffort{InferEffortOff}, DefaultEffort: InferEffortOff, ContextWindow: 1000, MaxOutput: 100,
		},
		Effort: InferEffortOff,
		Name:   "engy-glm-5.2-off",
		Policy: &ComputePolicy{Version: 1, Direct: ComputePolicyDirectLine{Providers: []*ComputePolicyDirect{{
			Slug: "engy", ApiHost: "api.engy.example", ReceiverHotkey: "5Receiver",
			Targets: []*ComputePolicyDirectTarget{{Method: http.MethodPost, Path: "/v1/chat/completions"}},
			Models:  []*ComputePolicyDirectModel{{Model: "glm-5.2", ProviderModelId: "glm-5.2"}},
		}}}},
	}
	emit := func(event *InferEvent) {
		t.Errorf("an event %s from a refused call", event.Kind)
	}
	// a fresh Sidecar holds no verified policy's ticket: the gate refuses remote work
	err = path.Infer(context.Background(), call, emit)
	if refused, ok := err.(*InferError); !ok || refused.Code != InferErrorModelRefused || refused.Reason != InferRefusedRulePolicy {
		t.Fatalf("with the gate lapsed: %v", err)
	}
	// with the gate open, a provider no half serves is refused
	path.gate = testDirectOpenGate{}
	SetInferDirectPathHalvesForTest(path, map[string]InferProviderHalfConstructor{})
	err = path.Infer(context.Background(), call, emit)
	if InferErrorCodeOf(err) != InferErrorModelRefused || !strings.Contains(err.Error(), "reaches no provider") {
		t.Fatalf("with no half: %v", err)
	}
	// A legacy call uses auto and reports capacity. An explicit choice keeps the
	// same route but reports egress_unavailable. Exercise the Sidecar's real
	// route checks through the entire wait without sleeping.
	clock := &testModelExitClock{}
	path.egress.clock = clock
	want := (&ModelEgressUnavailable{Choice: ModelEgressAuto}).Error()
	for i, halves := range []map[string]InferProviderHalfConstructor{
		{"engy": func(settings *InferSettings) (InferProviderHalf, error) { return testDirectBareHalf{}, nil }},
		inferProviderHalfRegistrations,
	} {
		SetInferDirectPathHalvesForTest(path, halves)
		for _, test := range []struct {
			choice ModelEgress
			code   InferErrorCode
		}{
			{code: InferErrorCapacity},
			{choice: ModelEgressAuto, code: InferErrorEgressUnavailable},
		} {
			call.Egress = test.choice
			start := clock.Now()
			err = path.Infer(context.Background(), call, emit)
			if refused, ok := err.(*InferError); !ok || refused.Code != test.code || refused.Message != want {
				t.Fatalf("half %d, choice %q: want %s for unavailable auto, got %v", i, test.choice, test.code, err)
			}
			if waited := clock.Now().Sub(start); waited != path.egress.settings.EgressWaitMax {
				t.Fatalf("half %d, choice %q: waited %v, want %v", i, test.choice, waited, path.egress.settings.EgressWaitMax)
			}
		}
	}
}
