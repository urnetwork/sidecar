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

// HIMP-11. A paired mentor that fails a result grades the repaired one. Once a result passes, no delivery grade is left.
func TestHarnessRubricMentorGradesRepairedResult(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh))
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Mentor: "engy-mentor-high"}).(*harnessAgent)
	log := harnessCollect(t, agent)
	router.script(harnessTextCall("Ready."), harnessTextCall("PASS"))
	if err := agent.Prompt(t.Context(), "Say when you are ready.", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	// the grades below are the run's own, as those of a new item are
	agent.stateLock.Lock()
	agent.mentor.consults, agent.mentor.delivered, agent.mentor.changed = 0, false, false
	agent.stateLock.Unlock()
	router.script(harnessTextCall(testRubricAnswer("name,price", "price before plan", false)),
		harnessTextCall(testRubricAnswer("name,plan", "columns in the requested order", true)))
	for _, row := range []struct{ result, want string }{
		{result: "name,price", want: "failed"},
		{result: "name,plan", want: "passed"},
		{result: "name,plan", want: "none"},
	} {
		checks := agent.amplifier.checks
		if got := agent.withGrade(t.Context(), checks, agent.grade(t.Context(), row.result, row.result, checks)); got.status != row.want {
			t.Fatalf("the mentor's grade of %q is %+v, want %s", row.result, got, row.want)
		}
	}
	requests := router.made()
	if len(requests) != 4 || requests[2].Model != "engy-mentor-high" || requests[3].Model != "engy-mentor-high" {
		t.Fatalf("%d calls were made, want one grade of each result by the mentor", len(requests))
	}
}

// BOT-12. A paired mentor that grades by criteria is asked below its grade how the work was done, which the memory's
// entry of a passed result says.
func TestHarnessRubricMentorSaysHowForTheMemory(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh))
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Mentor: "engy-mentor-high"}).(*harnessAgent)
	log := harnessCollect(t, agent)
	router.script(harnessTextCall("Ready."), harnessTextCall("PASS"))
	if err := agent.Prompt(t.Context(), "Say when you are ready.", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	// the grade below is of a new item, in a run whose person keeps a memory
	agent.stateLock.Lock()
	agent.mentor.consults, agent.mentor.delivered, agent.mentor.changed = 0, false, false
	agent.stateLock.Unlock()
	agent.memory.vault = NewId()
	const approach = "Read plan.md first.\nThen wrote the columns in its order."
	router.script(harnessTextCall(testRubricAnswer("name,plan", "columns in the requested order", true) + "\nHOW\n" + approach))
	checks := agent.amplifier.checks
	if got := agent.withGrade(t.Context(), checks, agent.grade(t.Context(), "name,plan", "name,plan", checks)); got.status != "passed" || agent.memory.approach != approach {
		t.Fatalf("the grade is %+v, and the memory says the work was done by %q", got, agent.memory.approach)
	}
	requests := router.made()
	asked := requests[len(requests)-1]
	if text := asked.Messages[len(asked.Messages)-1].Text(); asked.Model != "engy-mentor-high" || !strings.Contains(text, harnessMemoryGradeAsk) {
		t.Fatalf("%s was not asked how the work was done", asked.Model)
	}
}
