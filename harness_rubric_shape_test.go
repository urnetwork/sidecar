//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"strings"
	"testing"
)

// The fixture names the six required categories independently of the grader.
func testRubricAnswer(quote, shape string, met bool) string {
	var rows []map[string]any
	for _, category := range []string{"delivery", "shape", "faithfulness", "consistency", "usability", "finish"} {
		criterion := category
		if category == "shape" {
			criterion = shape
		}
		rows = append(rows, map[string]any{"category": category, "criterion": criterion, "met": category != "shape" || met, "evidence": quote})
	}
	data, _ := json.Marshal(rows)
	return string(data)
}

// HIMP-11. Even a complete table with accurate information fails a request for bullets.
// A grader cannot promote style above shape or manufacture a source citation from the answer.
func TestHarnessRubricShapeOrder(t *testing.T) {
	settings := DefaultHarnessSettings()
	answer := testRubricAnswer("a table", "three bullet points were requested", false)
	result := harnessRubricVerdict(settings, answer, "a table of numbers", "a table")
	if result.status != "failed" || !strings.Contains(result.detail, "shape: three bullet points") {
		t.Fatalf("shape %+v", result)
	}
	skipped := strings.Replace(answer, `"category":"shape"`, `"category":"finish"`, 1)
	if result := harnessRubricVerdict(settings, skipped, "a table of numbers", "a table"); result.status != "none" {
		t.Fatalf("skipped shape %+v", result)
	}
	if result := harnessRubricVerdict(settings, answer, "a different source", "a table"); result.status != "none" {
		t.Fatalf("uncited faithfulness %+v", result)
	}
}

// The judge receives the named source and the current CSV. Replacing the CSV fixes its shape,
// and neither an old draft nor the worker's conversation is presented as current evidence.
func TestHarnessRubricWrongShapeGetsOneCorrection(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{"read": harnessToolSpecs["read"], "write": harnessToolSpecs["write"]}, nil)
	agent := world.agent(t, nil)
	if _, err := agent.(*harnessAgent).workspace.WriteFile("vendors.md", []byte("Violet uses Basic for 12 credits.")); err != nil {
		t.Fatal(err)
	}
	router.script(
		harnessToolsCall([3]string{"source", "read", `{"path":"vendors.md"}`}),
		harnessToolsCall([3]string{"draft", "write", `{"path":"vendors.csv","content":"name,price,plan,notes\nViolet,12,Basic,extra\n"}`}),
		harnessTextCall("Wrote vendors.csv"),
		harnessTextCall(testRubricAnswer("name,price,plan,notes", "extra notes column and wrong price order", false)),
		harnessToolsCall([3]string{"corrected", "write", `{"path":"vendors.csv","content":"name,plan,price\nViolet,Basic,12\n"}`}),
		harnessTextCall("Wrote vendors.csv"),
		harnessTextCall(testRubricAnswer("name,plan,price", "requested columns and order", true)),
	)
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Make vendors.csv from vendors.md with columns name, plan, price in that order.", nil); err != nil {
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
	if len(requests) != 7 || verdict != "passed" {
		t.Fatalf("%d calls, result %q", len(requests), verdict)
	}
	for _, index := range []int{3, 6} {
		data, err := json.Marshal(requests[index].Messages)
		if err != nil || len(requests[index].Tools) > 0 || !strings.Contains(string(data), "Violet uses Basic") ||
			!strings.Contains(string(data), "delivery, shape, faithfulness, consistency, usability, finish") ||
			(index == 3) != strings.Contains(string(data), "name,price,plan,notes") {
			t.Fatalf("judge input %d: %s %v", index, data, err)
		}
	}
}

// Only a completed native read of a requested, retained source can support
// grading. The launch receipt or a non-retained result cannot fill its place.
func TestHarnessRubricCompletedSource(t *testing.T) {
	agent := &harnessAgent{harness: &Harness{settings: DefaultHarnessSettings()}}
	agent.memory.task.text = "Review vendors.md"
	call := &HarnessPiToolCall{Id: "read-1", Name: "read", Arguments: []byte(`{"path":"vendors.md"}`)}
	result := &harnessCallResult{builtIn: true, text: "retained vendor"}
	agent.recordOutcome(result)
	result.executed = call
	agent.recordOutcome(result)
	result.builtIn, result.keep = false, true
	agent.recordOutcome(result)
	if len(agent.amplifier.rubricSources) != 0 {
		t.Fatal("credited a pending, withheld or non-native source")
	}
	result.builtIn = true
	agent.recordOutcome(result)
	if got := agent.amplifier.rubricSources["vendors.md"]; got != result.text {
		t.Fatalf("completed source %q", got)
	}
}
