//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The Harness labels each main call's cache miss from the bytes the call sent (DESIGN-SECOND-PASS.md entry 25 §50.5,
// D-CACHE-23; CACHE-19's device half), names a planned break by what the run did since its last call, and keeps the
// label in the run's record on the device and on the usage event, the latest a run's usage shows.

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

// A router that writes each request as engy's half writes its body, its effort's parameter as the direct path gives
// it, and records those bytes as the direct path does at its send, then answers from its scripted router; where alterNext is set, the next call's head moves by one byte
// before it is recorded, as a half that wrote a varying byte would.
type harnessCacheTestRouter struct {
	*harnessScriptedRouter
	half *inferProviderEngy

	stateLock sync.Mutex
	alterNext bool
}

// The router over engy's glm-5.2 and Chutes' kimi-3.
func newHarnessCacheTestRouter(t *testing.T) *harnessCacheTestRouter {
	t.Helper()
	scripted := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh),
		testInferRemoteEntry("chutes", "kimi-3", ComputeLabelNone, InferEffortHigh))
	half, err := newInferProviderEngy(DefaultInferProviderOpenAiSettings(), DefaultInferEngySettings())
	if err != nil {
		t.Fatal(err)
	}
	return &harnessCacheTestRouter{harnessScriptedRouter: scripted, half: half}
}

// Moves a byte of the next call's head.
func (self *harnessCacheTestRouter) alter() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.alterNext = true
}

// Writes request's body, records it, and answers the next scripted call.
func (self *harnessCacheTestRouter) Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
	resolution, err := self.catalog.Resolve(request.Model, request.Reasoning)
	if err != nil {
		return nil, err
	}
	built, err := self.half.BuildRequest(&InferProviderRequestArgs{
		Call:            &InferCall{Request: request, Entry: resolution.Entry, Effort: resolution.Effort, Name: resolution.Name},
		ProviderModelId: resolution.Entry.Remote.ProviderModelId,
		// the effort's parameter, as the direct path gives the half (a setting the prefix counts, D-CACHE-27)
		EffortParameter: self.half.Efforts()[resolution.Effort],
		CacheSaltLine:   "[ur:00112233445566778899aabbccddeeff]",
		CallerValue:     bytes.Repeat([]byte{7}, 16),
	})
	if err != nil {
		return nil, err
	}
	body := built.Body
	self.stateLock.Lock()
	alter := self.alterNext
	self.alterNext = false
	self.stateLock.Unlock()
	if alter {
		body = bytes.Replace(body, []byte("[ur:0011"), []byte("[ur:0012"), 1)
	}
	inferObserveCacheBody(ctx, body)
	return self.harnessScriptedRouter.Infer(ctx, request)
}

// A text answer whose usage reports input tokens of which cached were read from the cache.
func harnessCacheTextCall(text string, input uint64, cached uint64) *harnessScriptedCall {
	call := harnessTextCall(text)
	call.events[2].Usage = &InferUsage{InputTokens: input, CachedTokens: cached, OutputTokens: 2}
	return call
}

// A run's calls, each labeled: the first none; one served the last request whole none; one served nothing of it a
// provider miss; one whose head moved with nothing planned an unplanned change; the call after a compaction a planned
// break of that type; the call after a model change a planned break of that type. Each label is the call's usage
// event's and its assistant message's in the run's record, the terminal shows it, and the meter's share is reads over
// all input.
func TestHarnessLabelsEachCallsCacheMiss(t *testing.T) {
	router := newHarnessCacheTestRouter(t)
	world := newHarnessRecordTestWorld(t, router, nil)
	agent := world.agent(t, &HarnessAgentSpec{Name: "cached"})
	log := harnessCollect(t, agent)
	events := []*HarnessEvent{}
	prompt := func(text string, call *harnessScriptedCall) {
		t.Helper()
		router.script(call)
		harnessPromptIdle(t, agent, text)
		events = append(events, log.until(t, HarnessEventAgentSettled)...)
		if err := agent.WaitForIdle(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	prompt("one", harnessCacheTextCall("first", 4000, 0))
	prompt("two", harnessCacheTextCall("second", 4300, 4000))
	prompt("three", harnessCacheTextCall("third", 4600, 0))
	router.alter()
	prompt("four", harnessCacheTextCall("fourth", 4900, 0))
	router.script(harnessCacheTextCall("the summary", 777, 0))
	if err := agent.Compact(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	prompt("five", harnessCacheTextCall("fifth", 3000, 2000))
	if err := agent.SetModel("chutes-kimi-3-high"); err != nil {
		t.Fatal(err)
	}
	prompt("six", harnessCacheTextCall("sixth", 3100, 0))

	want := map[uint64]string{
		4000: "none",
		4300: "none",
		4600: "provider miss",
		4900: "unplanned change",
		3000: "planned break (compaction)",
		3100: "planned break (model_change)",
	}
	text := func(miss *InferCacheMiss) string {
		if miss == nil {
			return "none"
		}
		return miss.Text()
	}
	renderer, out := newTestHarnessRenderer(false, nil)
	seen := map[uint64]string{}
	for _, event := range events {
		renderer.Render(t.Context(), event)
		if event.Type != HarnessEventUsage {
			continue
		}
		var input uint64
		event.Decode("inputTokens", &input)
		if _, main := want[input]; main {
			seen[input] = text(event.CacheMiss())
		}
	}
	for input, label := range want {
		if seen[input] != label {
			t.Errorf("the call of %d input tokens: usage event labeled %q, want %q", input, seen[input], label)
		}
	}
	if !strings.Contains(out.String(), "cache miss: provider miss, 4.3K tokens not read from the cache") ||
		!strings.Contains(out.String(), "cache miss: planned break (model_change)") {
		t.Fatalf("the terminal did not show the labels:\n%s", out.String())
	}

	// the labels are in the run's record on the device, on each call's assistant message
	recorded := map[uint64]string{}
	for _, node := range harnessMeterRecordedNodes(t, world) {
		message := node.Entry.Message()
		if message == nil || message.Role() != HarnessPiRoleAssistant {
			continue
		}
		response := harnessResponseUsageOf(message)
		if response == nil || response.Call == nil {
			continue
		}
		if _, main := want[response.Call.InputTokens]; main {
			recorded[response.Call.InputTokens] = text(response.Call.CacheMiss)
		}
	}
	for input, label := range want {
		if recorded[input] != label {
			t.Errorf("the call of %d input tokens: recorded %q, want %q", input, recorded[input], label)
		}
	}
	// the record's model_call bodies carry the counts and no label: a model_call is no place for one
	calls, _ := world.record.ofKind(RecordKindModelCall)
	for _, draft := range calls {
		encoded, err := json.Marshal(draft)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(encoded, []byte("provider_miss")) || bytes.Contains(encoded, []byte("planned_break")) {
			t.Fatalf("a model_call carries a label: %s", encoded)
		}
	}
}
