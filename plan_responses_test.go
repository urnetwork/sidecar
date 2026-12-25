//go:build !ios_extension && !sidecar_http

// Stream and journal boundaries for the private Responses adapter.
package sidecar

import (
	"bytes"
	"encoding/json"
	"slices"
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
	rendered, err := sessionHarnessMessage(&SessionRenderItem{Item: journal}, false)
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

// The head is a developer message, never instructions. A change of effort is an
// item where it happened, so the bytes before it and the request's own effort
// are those of the request before (D-CACHE-26, D-CACHE-27).
func TestPlanHeadAndEffortKeepThePrefix(t *testing.T) {
	request := &InferRequest{Messages: []*InferMessage{
		testCacheFormText(InferRoleSystem, "[ur:salt]\nThe head."), testCacheFormText(InferRoleUser, "First."),
	}}
	entry := &InferCatalogEntry{Provider: PlanIdChatGpt, Model: "plain", Kind: InferCatalogKindPlan}
	type planBody struct {
		Instructions json.RawMessage   `json:"instructions"`
		Reasoning    json.RawMessage   `json:"reasoning"`
		Input        []json.RawMessage `json:"input"`
	}
	build := func(effort InferEffort) *planBody {
		t.Helper()
		raw, err := planResponseBody(&InferCall{Entry: entry, Request: request, Effort: effort})
		body := &planBody{}
		if err != nil || json.Unmarshal(raw, body) != nil {
			t.Fatalf("build at %s: %v", effort, err)
		}
		return body
	}
	before := build(InferEffortLow)
	if before.Instructions != nil || len(before.Input) != 2 || string(before.Input[0]) != `{"content":"[ur:salt]\nThe head.","role":"developer"}` ||
		string(before.Reasoning) != `{"effort":"low"}` {
		t.Fatalf("the first request: %s", before.Input)
	}
	request.Messages = append(request.Messages, testCacheFormText(InferRoleAssistant, "One."))
	request.noteCacheEffort("chatgpt-plain-low", "chatgpt-plain-high")
	request.Messages = append(request.Messages, testCacheFormText(InferRoleUser, "Second."))
	after := build(InferEffortHigh)
	if len(after.Input) != 5 || string(after.Reasoning) != string(before.Reasoning) ||
		string(after.Input[3]) != `{"reasoning":{"effort":"high"},"type":"configuration_update"}` {
		t.Fatalf("the change of effort: %s with %s", after.Input, after.Reasoning)
	}
	for i, item := range before.Input {
		if !bytes.Equal(item, after.Input[i]) {
			t.Fatalf("item %d moved: %s", i, after.Input[i])
		}
	}
	// a change to off says so, and a call made at another effort than the journal's last states its own
	request.noteCacheEffort("chatgpt-plain-high", "chatgpt-plain-off")
	if off := build(InferEffortOff); string(off.Reasoning) != `{"effort":"low"}` ||
		string(off.Input[len(off.Input)-1]) != `{"reasoning":{"effort":"none"},"type":"configuration_update"}` {
		t.Fatalf("the change to off: %s with %s", off.Input, off.Reasoning)
	}
	if other := build(InferEffortMedium); len(other.Input) != 4 || string(other.Reasoning) != `{"effort":"medium"}` {
		t.Fatalf("a call at its own effort: %s with %s", other.Input, other.Reasoning)
	}
}

// Nothing shows that xAI's Responses takes configuration_update, so a Grok plan's change of effort is the next
// request's own, and its turn loop counts a planned break (§50.4 rule 2).
func TestPlanGrokEffortIsTheRequestsOwn(t *testing.T) {
	request := &InferRequest{Messages: []*InferMessage{testCacheFormText(InferRoleUser, "First.")}}
	request.noteCacheEffort("grok-plain-low", "grok-plain-high")
	request.Messages = append(request.Messages, testCacheFormText(InferRoleUser, "Second."))
	for _, each := range []struct {
		provider string
		inBand   bool
	}{{provider: PlanIdChatGpt, inBand: true}, {provider: PlanIdGrok, inBand: false}} {
		entry := &InferCatalogEntry{Provider: each.provider, Model: "plain", Kind: InferCatalogKindPlan}
		raw, err := planResponseBody(&InferCall{Entry: entry, Request: request, Effort: InferEffortHigh})
		if err != nil {
			t.Fatal(err)
		}
		want := `"reasoning":{"effort":"high"}`
		if each.inBand {
			want = `"reasoning":{"effort":"low"}`
		}
		if bytes.Contains(raw, []byte("configuration_update")) != each.inBand || !bytes.Contains(raw, []byte(want+`,"store"`)) ||
			InferApiResponses.changesEffortInBand(entry) != each.inBand {
			t.Fatalf("a change of effort on %s: %s", each.provider, raw)
		}
	}
	if !InferApiResponses.changesEffortInBand(&InferCatalogEntry{Provider: "openai", Kind: InferCatalogKindDirect}) ||
		InferApiChatCompletions.changesEffortInBand(nil) {
		t.Fatal("a direct seller's form no longer decides")
	}
}

// An answer the company cut at its output limit is an answer: its text, its reasoning and its usage come whole, a call the
// cut fell in is dropped, and the usage says it was cut. Any other incomplete answer is a broken one.
func TestPlanAnswerCutAtItsOutputLimit(t *testing.T) {
	path := &planPath{settings: DefaultPlanSettings()}
	call := &InferCall{Request: &InferRequest{Tools: []*InferTool{{Name: "lookup"}}}, Entry: &InferCatalogEntry{Provider: PlanIdGrok, Model: "plain"}}
	raw := `data: {"type":"response.created","sequence_number":0,"response":{"id":"one","model":"plain"}}
data: {"type":"response.output_text.delta","sequence_number":1,"delta":"half"}
data: {"type":"response.incomplete","sequence_number":2,"response":{"id":"one","model":"plain","status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":1,"output_tokens":9},"output":[{"type":"reasoning","status":"completed","encrypted_content":"opaque"},{"type":"message","status":"incomplete","content":[{"type":"output_text","text":"half"}]},{"type":"function_call","status":"completed","call_id":"a","name":"lookup","arguments":"{}"},{"type":"function_call","status":"incomplete","call_id":"b","name":"lookup","arguments":"{\"pa"}]}}
`
	var usage *InferUsage
	calls := []string{}
	emit := func(event *InferEvent) {
		switch event.Kind {
		case InferEventUsage:
			usage = inferEventEmitted(event).Usage
		case InferEventToolCallEnd:
			calls = append(calls, event.ToolCall.Id)
		}
	}
	if err := path.responses(strings.NewReader(raw), call, emit); err != nil || usage == nil || !usage.outputCut || usage.OutputTokens != 9 || usage.planReasoning == nil {
		t.Fatalf("an answer cut at its output limit: %+v, %v", usage, err)
	}
	if !slices.Equal(calls, []string{"a"}) {
		t.Fatalf("the calls of a cut answer: %q", calls)
	}
	if stop := (&harnessStream{actualUsage: usage}).finalStopReason(nil, false, false); stop != HarnessPiStopLength {
		t.Errorf("the agent reads a cut answer as %q", stop)
	}
	// the reasoning the cut fell in, and the one before a call it cut, go back to no company: nothing follows them
	const opaque = `{"type":"reasoning","status":"completed","encrypted_content":"opaque"}`
	const half = `{"type":"message","status":"incomplete","content":[{"type":"output_text","text":"half"}]}`
	for _, test := range []struct {
		output string
		text   string
		want   int
	}{
		{output: `{"type":"reasoning","status":"incomplete","encrypted_content":"cut"}`},
		{output: opaque + `,{"type":"function_call","status":"incomplete","call_id":"b","name":"lookup","arguments":"{\"pa"}`},
		{output: opaque + `,` + half + `,{"type":"reasoning","status":"incomplete","encrypted_content":"cut"}`, text: "half", want: 1},
	} {
		cut := `data: {"type":"response.created","sequence_number":0,"response":{"id":"one","model":"plain"}}
data: {"type":"response.output_text.delta","sequence_number":1,"delta":"` + test.text + `"}
data: {"type":"response.incomplete","sequence_number":2,"response":{"id":"one","model":"plain","status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":1,"output_tokens":9},"output":[` + test.output + `]}}
`
		usage = nil
		if err := path.responses(strings.NewReader(cut), call, emit); err != nil || usage == nil || !usage.outputCut {
			t.Fatalf("an answer cut in %s: %+v, %v", test.output, usage, err)
		}
		kept := 0
		if usage.planReasoning != nil {
			kept = len(usage.planReasoning.Items)
			if kept == 0 || !bytes.Contains(usage.planReasoning.Items[kept-1], []byte("opaque")) {
				t.Errorf("an answer cut in %s keeps %q", test.output, usage.planReasoning.Items)
			}
		}
		if kept != test.want {
			t.Errorf("an answer cut in %s keeps %d reasoning items, want %d", test.output, kept, test.want)
		}
	}
	for _, broken := range []string{strings.ReplaceAll(raw, "max_output_tokens", "content_filter"), strings.ReplaceAll(raw, `"status":"incomplete","incomplete_details"`, `"status":"completed","incomplete_details"`)} {
		if err := path.responses(strings.NewReader(broken), call, emit); err == nil {
			t.Error("a broken answer was taken for a cut one")
		}
	}
}

// A plan signed in to again reads its own list at once, whatever the login before it left: a list that failed a moment
// ago, or one its company has yet to answer.
func TestPlanListWaitsForItsOwnLoginAlone(t *testing.T) {
	clock := newTlsCertTestClock()
	path := &planPath{settings: DefaultPlanSettings(), clock: clock}
	path.settings.SignInOn = true
	earlier, now, login := NewId(), NewId(), &PlanLogin{}
	release, begun := path.beginList(earlier)
	if !begun {
		t.Fatal("the first list does not begin")
	}
	if _, begun := path.beginList(earlier); begun {
		t.Error("two lists of one login at once")
	}
	other, begun := path.beginList(now)
	if !begun {
		t.Fatal("the new login waits for the list of the one before it")
	}
	other()
	path.listAnswered(earlier, false)
	release()
	if path.listDue(earlier, login) || !path.listDue(now, login) {
		t.Errorf("past a failed list: the login's own is due %t, the new login's %t", path.listDue(earlier, login), path.listDue(now, login))
	}
	clock.advance(path.settings.ModelListRetryInterval)
	if !path.listDue(earlier, login) {
		t.Error("the login's own is not due after its wait")
	}
	if release, begun := path.beginList(earlier); !begun {
		t.Error("an answered list still holds the next")
	} else {
		release()
	}
}
