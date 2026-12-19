//go:build !ios_extension && !sidecar_http

// Stream and journal boundaries for the private Responses adapter.
package sidecar

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The provider's private item survives an encrypted journal's JSON round trip,
// never visible as thinking or sent on a change to another company's model.
func TestPlanReasoningRoundTrips(t *testing.T) {
	path := &planPath{settings: DefaultPlanSettings()}
	call := &InferCall{Request: &InferRequest{}, Entry: &InferCatalogEntry{Provider: PlanIdGrok, Model: "plain", Kind: InferCatalogKindPlan}, Effort: InferEffortOff, Egress: ModelEgressDevice}
	raw := `data: {"type":"response.created","sequence_number":0,"response":{"id":"one","model":"plain"}}
data: {"type":"response.output_text.delta","sequence_number":1,"delta":"yes"}
data: {"type":"response.completed","sequence_number":2,"response":{"id":"one","model":"plain","status":"completed","usage":{"input_tokens":1},"output":[{"type":"reasoning","encrypted_content":"opaque","summary":[{"text":"secret"}]},{"type":"message","content":[{"type":"output_text","text":"yes"}]}]}}
`
	var usage *InferUsage
	err := path.responses(strings.NewReader(raw), call, func(event *InferEvent) {
		if event.Kind == InferEventReasoning {
			t.Fatal("visible thinking")
		}
		if event.Kind == InferEventUsage {
			usage = inferEventEmitted(event).Usage
		}
	})
	if err != nil || usage == nil || usage.planReasoning == nil || usage.modelExit != ModelEgressDevice {
		t.Fatalf("missing personal receipt: %v", err)
	}
	message := NewHarnessPiAssistantMessage(&HarnessPiAssistant{Provider: PlanIdGrok, Model: "grok-plain-off", Content: []*HarnessPiBlock{NewHarnessPiTextBlock("yes")}})
	message.object.set(harnessPlanReasoningMember, usage.planReasoning)
	entry := NewHarnessPiMessageEntry("a", "", time.Unix(1, 0), message)
	journal, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := sessionHarnessMessage(&SessionRenderItem{Item: journal}, false, true)
	if err != nil || rendered == nil || rendered.Text() != "yes" || rendered.Reasoning != "" {
		t.Fatalf("assistant replay %v", err)
	}
	call.Request.Messages = []*InferMessage{rendered}
	same, err := planResponseBody(call)
	if err != nil || !bytes.Contains(same, usage.planReasoning.Items[0]) {
		t.Fatalf("same-provider replay lost its reasoning: %v", err)
	}
	call.Entry.Provider = PlanIdChatGpt
	other, err := planResponseBody(call)
	public, publicErr := json.Marshal(call.Request)
	if err != nil || publicErr != nil || bytes.Contains(other, []byte("opaque")) || bytes.Contains(other, []byte("secret")) || bytes.Contains(public, []byte("opaque")) {
		t.Fatal("reasoning escaped its original provider")
	}
}

// A tool is usable only on a complete stream for the requested model.
func TestPlanStreamUsesOnlyOfferedFunctions(t *testing.T) {
	path := &planPath{settings: DefaultPlanSettings()}
	call := &InferCall{Request: &InferRequest{Tools: []*InferTool{{Name: "lookup"}}}, Entry: &InferCatalogEntry{Provider: PlanIdGrok, Model: "plain"}}
	raw := `data: {"type":"response.created","sequence_number":0,"response":{"id":"one","model":"plain"}}
data: {"type":"response.completed","sequence_number":1,"response":{"id":"one","model":"plain","status":"completed","usage":{"input_tokens":1},"output":[{"type":"function_call","call_id":"a","name":"lookup","arguments":"{}"}]}}
`
	calls := 0
	emit := func(event *InferEvent) {
		if event.Kind == InferEventToolCallEnd {
			calls++
		}
	}
	if err := path.responses(strings.NewReader(raw), call, emit); err != nil || calls != 1 {
		t.Fatal("offered tool missing")
	}
	for _, input := range []string{strings.ReplaceAll(raw, "lookup", "hidden"), strings.ReplaceAll(raw, "plain", "wrong"), raw + "data: {}\n", strings.Split(raw, "\n")[0]} {
		if err := path.responses(strings.NewReader(input), call, emit); err == nil || calls != 1 {
			t.Fatal("an invalid stream dispatched a tool")
		}
	}
}

// Arbitrary frames cannot leak provider text, dispatch unoffered tools or
// manufacture any payment.
func FuzzPlanResponsesStream(f *testing.F) {
	f.Add([]byte("data: {}\n\n"))
	f.Add([]byte("event: response.failed\ndata: {\"type\":\"response.failed\"}\n\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		path := &planPath{settings: DefaultPlanSettings()}
		call := &InferCall{Request: &InferRequest{}, Entry: &InferCatalogEntry{Provider: PlanIdGrok, Model: "plain"}}
		err := path.responses(bytes.NewReader(raw), call, func(event *InferEvent) {
			if event.ToolCall != nil || event.Kind == InferEventReasoning || event.Usage != nil && event.Usage.ChargeNanoUsd != 0 {
				t.Fatal("unexpected plan event")
			}
		})
		if err != nil && err != errPlanStream {
			t.Fatal("provider data in error")
		}
	})
}

// The same exact provider id must survive validation and dispatch.
func TestPlanModelWireId(t *testing.T) {
	path := &planPath{infer: DefaultInferSettings()}
	rows := path.entries(&planSelection{path: path}, &PlanDefinition{Id: PlanIdGrok, Name: "Grok"}, &PlanLogin{ModelsAtMs: 1, Models: []planListedModel{{Id: "Org/Plain_2-tee", Visible: true, ContextWindow: 4096}}})
	if len(rows) != 1 || rows[0].Model != "plain-2" {
		t.Fatalf("normalized rows: %+v", rows)
	}
	raw, err := planResponseBody(&InferCall{Entry: rows[0], Request: &InferRequest{}, Effort: InferEffortOff})
	if err != nil || !bytes.Contains(raw, []byte("Org/Plain_2-tee")) {
		t.Fatalf("lost the exact provider id: %v", err)
	}
}
