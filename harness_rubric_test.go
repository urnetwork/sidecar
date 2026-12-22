//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"strings"
	"testing"
)

// Require a literal source for each criterion and a boolean verdict.
func TestHarnessRubricVerifiedEvidence(t *testing.T) {
	for _, item := range []struct{ answer, want string }{
		{answer: testRubricAnswer("blue sky", "blue sky", true), want: "passed"},
		{answer: `[{"criterion":"blue sky","met":true,"evidence":"blue sky"}]`, want: "none"},
		{answer: testRubricAnswer("blue sky", "green sky", false), want: "failed"},
		{answer: testRubricAnswer("green sky", "green sky", true), want: "none"},
		{answer: `[{"criterion":"blue sky","evidence":"blue sky"}]`, want: "none"},
		{answer: `[]`, want: "none"},
	} {
		if got := harnessRubricVerdict(DefaultHarnessSettings(), item.answer, "actual file: blue sky", "green sky"); got.status != item.want {
			t.Fatalf("%s yielded %+v", item.answer, got)
		}
	}
}

// The worker can speculate on its first turn. The single grading turn
// sees the final file and request, never the worker's discarded draft.
func TestHarnessRubricIsolatedDelivery(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{"write": harnessToolSpecs["write"]}, nil)
	agent := world.agent(t, nil)
	router.script(harnessToolsCall([3]string{"draft", "write", `{"path":"color.txt","content":"discarded draft"}`}),
		harnessToolsCall([3]string{"final", "write", `{"path":"color.txt","content":"blue sky"}`}),
		harnessTextCall("Wrote color.txt"),
		harnessTextCall(testRubricAnswer("blue sky", "requested color", true)))
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Save the requested color in color.txt.", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventAgentSettled)
	var verdict string
	for _, event := range events {
		if event.Type == HarnessEventAgentEnd {
			event.Decode("check", &verdict)
		}
	}
	requests := router.made()
	if len(requests) != 4 || verdict != "passed" {
		t.Fatalf("calls %d, result %q", len(requests), verdict)
	}
	judgment := requests[3]
	data, err := json.Marshal(judgment.Messages)
	if err != nil || strings.Contains(string(data), "discarded draft") || !strings.Contains(string(data), "blue sky") || !strings.Contains(string(data), "Save the requested color") || len(judgment.Tools) > 0 {
		t.Fatalf("grading prompt %s, %v", data, err)
	}
}
