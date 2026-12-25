//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

const gate3DirectProvenanceModel = "engy-glm-5.2-high"

// A completed response of the offline fixture provider. The throwaway key and
// provider data exist only inside the test. No provider or broker is opened.
func gate3DirectProvenanceFixture(t *testing.T, serial byte) (*inferDirectPlan, *inferDirectResult) {
	t.Helper()
	half, err := newInferProviderEngy(DefaultInferProviderOpenAiSettings(), DefaultInferEngySettings())
	if err != nil {
		t.Fatal(err)
	}
	bodyHash := sha256.Sum256([]byte(fmt.Sprintf("gate3 fixture provider turn %d", serial)))
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{76}, ed25519.SeedSize))
	receipt := &InferEngyReceipt{
		Version:   InferEngyReceiptVersion,
		Kind:      InferEngyReceiptKind,
		EngyKey:   hex.EncodeToString(key.Public().(ed25519.PublicKey)),
		Path:      InferProviderChatCompletionsPath,
		Status:    http.StatusOK,
		ReqSha256: hex.EncodeToString(bodyHash[:]),
		RequestId: fmt.Sprintf("fixture-provider-turn-%d", serial),
		Model:     "glm-5.2",
		Usage:     &InferOpenAiUsage{PromptTokens: 12, CompletionTokens: 3},
		Served:    InferEngyReceiptServed{Zdr: true},
	}
	payload, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	signed := base64.RawURLEncoding.EncodeToString(payload) + "." + hex.EncodeToString(ed25519.Sign(key, payload))
	policyModel := &ComputePolicyDirectModel{Model: "glm-5.2", ProviderModelId: "glm-5.2", ZeroRetention: true}
	return &inferDirectPlan{
		half: half, policyModel: policyModel, bodySha256: bodyHash[:],
		requestId: Id{0x11, serial},
	}, &inferDirectResult{
		opKey: Id{0x22, serial}, catalogVersion: 70 + uint64(serial),
		end: &InferProviderStreamEnd{Complete: true, Receipt: []byte(signed), Usage: &InferUsage{InputTokens: 99}},
	}
}

// No broker answers here, so each usage says its charge has not come, and says it to the device alone.
func TestDirectCompletionCapturesPrivateReceiptReference(t *testing.T) {
	call := &InferCall{Name: gate3DirectProvenanceModel}
	path := &InferDirectPath{settings: DefaultInferSettings()}
	for serial, sample := range []struct {
		name       string
		streamOnly bool
		bounded    bool
		incomplete bool
	}{
		{name: "checked completion"},
		{name: "ordinary stream counts", streamOnly: true},
		{name: "bounded stream", bounded: true},
		{name: "incomplete stream", incomplete: true},
	} {
		func(t *testing.T) {
			plan, result := gate3DirectProvenanceFixture(t, byte(serial))
			if sample.streamOnly {
				plan.policyModel.ZeroRetention = false
				result.end.Receipt = nil
			}
			result.bounded = sample.bounded
			result.end.Complete = !sample.incomplete
			recorderCtx := withInferDirectReceiptCapture(t.Context())
			sourceCtx, cancel := context.WithCancel(recorderCtx)
			defer cancel()
			var events []*InferEvent
			err := path.finish(sourceCtx, call, plan, result, func(event *InferEvent) {
				events = append(events, event)
			}, time.Time{})
			failed := sample.bounded || sample.incomplete
			if (err != nil) != failed || len(events) != 1 || events[0].Kind != InferEventUsage {
				t.Fatalf("unexpected completion result or events: %v, %d", err, len(events))
			}
			usage := inferEventEmitted(events[0]).Usage
			wantUsage := InferUsage{InputTokens: 12, OutputTokens: 3, chargeUnknown: true}
			if sample.streamOnly {
				wantUsage = InferUsage{InputTokens: 99, chargeUnknown: true}
			}
			// it names the version the broker authorized the call under and its request id (DESIGN-COMPUTE 6.8)
			wantUsage.catalogVersion, wantUsage.requestId = result.catalogVersion, plan.requestId
			if usage.catalogVersion == 0 || usage.requestId == (Id{}) || *usage != wantUsage {
				t.Fatalf("the ordinary usage changed: %+v, not %+v", *usage, wantUsage)
			}
			ref := inferDirectReceiptOf(recorderCtx)
			if sample.streamOnly || failed {
				if ref != nil {
					t.Fatal("no broker operation should be captured without a completed checked receipt")
				}
			} else {
				if !ref.validFor(call.Name) || ref.requestId != plan.requestId || ref.opKey != result.opKey ||
					ref.catalogVersion != result.catalogVersion || ref.validFor("engy-other-model-high") {
					t.Fatal("the private receipt reference did not carry its own authorized operation")
				}
			}
			actual, err := json.Marshal(usage)
			if err != nil {
				t.Fatal(err)
			}
			want, err := json.Marshal(&wantUsage)
			if err != nil || !bytes.Equal(actual, want) {
				t.Fatal("private direct receipt information reached the usage JSON")
			}
		}(t)
	}
}

// Hold the relay until the native producer has queued all three events. This
// measures the same pending bytes regardless of whether final usage has a
// checked receipt, and the final usage is what crosses the +1 boundary.
func TestDirectReceiptKeepsPendingStreamBudget(t *testing.T) {
	const budget = 512
	const eventBase = 64 // the existing Start, Text and Usage charge per event
	for serial, sample := range []struct {
		name    string
		checked bool
		extra   int
	}{
		{name: "checked at limit", checked: true},
		{name: "checked one byte over", checked: true, extra: 1},
		{name: "ordinary at limit"},
		{name: "ordinary one byte over", extra: 1},
	} {
		func(t *testing.T) {
			settings := DefaultInferSettings()
			settings.EventPendingMaxByteCount = budget
			settings.EventBufferCount = 1
			call := &InferCall{Name: gate3DirectProvenanceModel}
			path := &InferDirectPath{settings: settings}
			plan, result := gate3DirectProvenanceFixture(t, byte(serial))
			wantUsage := InferUsage{InputTokens: 12, OutputTokens: 3, chargeUnknown: true}
			if !sample.checked {
				plan.policyModel.ZeroRetention = false
				result.end.Receipt = nil
				wantUsage = InferUsage{InputTokens: 99, chargeUnknown: true}
			}
			// it names the version the broker authorized the call under and its request id (DESIGN-COMPUTE 6.8)
			wantUsage.catalogVersion, wantUsage.requestId = result.catalogVersion, plan.requestId
			if wantUsage.catalogVersion == 0 {
				t.Fatal("the authorized call has no catalog version")
			}
			recorderCtx := withInferDirectReceiptCapture(t.Context())
			sourceCtx, cancel := context.WithCancel(recorderCtx)
			defer cancel()
			stream := newInferStream(settings, call.Name, cancel)
			text := strings.Repeat("x", budget-3*eventBase+sample.extra)
			stream.emit(&InferEvent{Kind: InferEventStart})
			stream.emit(&InferEvent{Kind: InferEventText, Text: text})
			if sourceCtx.Err() != nil || stream.pendingByteCount != budget-eventBase+sample.extra {
				t.Fatal("the stream did not queue at the intended boundary before the final usage")
			}
			if err := path.finish(sourceCtx, call, plan, result, stream.emit, time.Time{}); err != nil {
				t.Fatal(err)
			}
			ref := inferDirectReceiptOf(recorderCtx)
			if sample.extra == 0 {
				if sourceCtx.Err() != nil || stream.pendingByteCount != budget || (ref != nil) != sample.checked {
					t.Fatal("a call at the established stream limit did not stay queued with its own receipt state")
				}
				if sample.checked && (!ref.validFor(call.Name) || ref.requestId != plan.requestId ||
					ref.opKey != result.opKey || ref.catalogVersion != result.catalogVersion) {
					t.Fatal("the checked completion lost its reference at the stream limit")
				}
			} else if sourceCtx.Err() != context.Canceled || stream.pendingByteCount != 0 || ref != nil {
				t.Fatal("one byte over the stream limit must cancel and drop the queue without capturing provenance")
			}
			stream.finish(nil)
			go stream.run(recorderCtx)
			events := testInferDrain(t, stream.out)
			if sample.extra == 0 {
				want := []InferEventKind{InferEventStart, InferEventText, InferEventUsage, InferEventEnd}
				if !slices.Equal(testInferKinds(events), want) || events[1].Text != text ||
					events[2].Usage == nil || *events[2].Usage != wantUsage {
					t.Fatal("the complete events did not survive exactly at the original limit")
				}
			} else if len(events) != 1 || events[0].Kind != InferEventError || events[0].Error == nil ||
				events[0].Error.Code != InferErrorCanceled || !strings.Contains(events[0].Error.Message, "behind the model") {
				t.Fatal("one byte over the limit must preserve the existing slow-reader terminal error")
			}
		}(t)
	}
}

// The production router and gateway recorder see ordinary Responses calls.
// They use in-process test identities and verified fixture receipts and write
// to the test record sink. There is no provider, paid hold, or settlement.
func TestGatewayDirectReceiptCatalogStaysWithOwnResponse(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	world := newTestGatewayRecordWorld(t)
	binder := &testGatewaySessionBinder{
		testGatewayBinder: world.binder, runs: world.network.runs, sessionRunIds: map[string]Id{},
	}
	world.server.SetRunBinder(binder)
	peerHandle := &GatewayRunHandle{Process: ProcessIdentity{Pid: 4243, StartMillis: 8}}
	peerToken, _, err := world.network.grants.Mint(ctx, world.grant.GrantId, peerHandle)
	if err != nil {
		t.Fatal(err)
	}
	peer := world.callerOf(peerToken)
	peer.Network = world.network
	sessions := []struct {
		name   string
		caller *GatewayCaller
	}{
		{name: "fixture-shared-first", caller: world.caller},
		{name: "fixture-shared-second", caller: peer},
	}
	type providerTurn struct {
		plan   *inferDirectPlan
		result *inferDirectResult
	}
	turns := make(map[string]providerTurn, len(sessions))
	for i, session := range sessions {
		plan, result := gate3DirectProvenanceFixture(t, byte(i))
		turns[session.caller.Token.Handle.Key()] = providerTurn{plan: plan, result: result}
	}
	path := &InferDirectPath{settings: DefaultInferSettings()}
	inference := newTestInferRouterWorld(t, func(r *testInferRouterWorld) {
		r.direct.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
			if call.Request.Binding == nil {
				return fmt.Errorf("the ordinary direct call had no binding")
			}
			turn, ok := turns[call.Request.Binding.Handle]
			if !ok {
				return fmt.Errorf("no fixture receipt for the ordinary direct call")
			}
			emit(&InferEvent{Kind: InferEventStart})
			emit(&InferEvent{Kind: InferEventText, Text: "The fixture map shows a trail."})
			return path.finish(ctx, call, turn.plan, turn.result, emit, time.Time{})
		}
	})
	world.front.router = inference.router
	body := fmt.Sprintf(`{"model":%q,"store":false,"stream":true,"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"Read the local fixture map."}]}]}`, gate3DirectProvenanceModel)
	post := func(index int) string {
		t.Helper()
		session := sessions[index]
		response := world.serveAs(ctx, session.caller, gatewayResponsesFront{}, body,
			map[string]string{"Session-Id": session.name, "Idempotency-Key": "fixture-map-operation"})
		if response.Code != http.StatusOK {
			t.Fatalf("session %d did not complete, HTTP %d", index, response.Code)
		}
		turn := turns[session.caller.Token.Handle.Key()]
		if strings.Contains(response.Body.String(), turn.plan.requestId.String()) ||
			strings.Contains(response.Body.String(), turn.result.opKey.String()) {
			t.Fatal("a private operation reference reached the wire response")
		}
		return testGatewayCompleted(t, response.Body.String()).responseId
	}
	ids := []string{post(0), post(1)}
	if ids[0] == "" || ids[1] == "" || ids[0] == ids[1] || post(0) != ids[0] {
		t.Fatal("the two independently authorized sessions did not retain their own response IDs")
	}
	firstRun, secondRun := binder.sessionRunIds[sessions[0].name], binder.sessionRunIds[sessions[1].name]
	if firstRun == (Id{}) || secondRun == (Id{}) || firstRun == secondRun {
		t.Fatal("the two authorized sessions did not bind to separate runs")
	}
	records := world.modelCalls()
	drafts := world.drafts(RecordKindModelCall)
	if len(inference.direct.called()) != len(sessions) || len(records) != len(sessions) || len(drafts) != len(sessions) {
		t.Fatal("a retained retry must not dispatch or record another call")
	}
	for i, record := range records {
		turn := turns[sessions[i].caller.Token.Handle.Key()]
		if drafts[i].RunId == nil || *drafts[i].RunId != binder.sessionRunIds[sessions[i].name] ||
			record.GetRequestId() != ids[i] || record.GetRoute() != RecordModelCallRouteDirect ||
			record.GetCatalogVersion() != turn.result.catalogVersion ||
			record.GetInputTokens() != 12 || record.GetOutputTokens() != 3 {
			t.Fatal("direct catalog provenance did not stay with its own gateway response and run")
		}
		if seen, err := world.sessions.HookModelCall(ctx, "codex", *drafts[i].RunId, ids[i]); err != nil || !seen {
			t.Fatal("the native recorder no longer finds the call by the front's response ID")
		}
	}
}
