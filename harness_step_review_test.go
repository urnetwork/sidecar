//go:build !ios_extension && !sidecar_http && !js

// Check the scope and lifetime of each advisory wait.
package sidecar

import (
	"strings"

	"sync"
	"testing"
)

// Completion has one edge per finished step, including across a reopened step.
func TestHarnessAmplifierReviewEdges(t *testing.T) {
	reviews := newHarnessStepReviews(t.Context(), 5)
	defer reviews.close()
	plan := &agentWorkSnapshot{GoalRevision: 1, Steps: []agentWorkStepView{{Id: "one", State: AgentWorkDone}, {Id: "two", State: AgentWorkDoing}}}
	if first := reviews.completed(plan); len(first) != 1 || first[0].Id != "one" {
		t.Fatalf("first %+v", first)
	}
	if len(reviews.completed(plan)) != 0 {
		t.Fatal("repeated completion")
	}
	plan.Steps[0].State = AgentWorkDoing
	plan.Steps[1].State = AgentWorkDone
	if second := reviews.completed(plan); len(second) != 1 || second[0].Id != "two" {
		t.Fatalf("second %+v", second)
	}
	plan.Steps[0].State = AgentWorkDone
	if again := reviews.completed(plan); len(again) != 1 || again[0].Id != "one" {
		t.Fatalf("reopened %+v", again)
	}
	plan.GoalRevision++
	if len(reviews.completed(plan)) != 2 {
		t.Fatal("new goal inherited stale steps")
	}
}

// A background consult holds only the call. A delivery consult waits
// for the mentor before releasing the agent's finished answer.
func TestHarnessAmplifierAdvisoryWait(t *testing.T) {
	testHarnessAmplifierAdvisoryWait(t, harnessAdvisoryMentor, "K-91", HarnessWaitHoldsCall)
}

// Delivery review holds the agent until the advisory answer arrives.
func TestHarnessAmplifierAdvisoryWaitDelivery(t *testing.T) {
	testHarnessAmplifierAdvisoryWait(t, harnessAdvisoryDelivery, "K-92", HarnessWaitHoldsAgent)
}

// The judge holds the agent for the duration of its check.
func TestHarnessAmplifierAdvisoryWaitJudge(t *testing.T) {
	testHarnessAmplifierAdvisoryWait(t, harnessAdvisoryJudge, "K-6", HarnessWaitHoldsAgent)
}

// Match each advisory mode to the registered wait and the work it holds.
func testHarnessAmplifierAdvisoryWait(t *testing.T, mode harnessAdvisoryMode, wait string, holds HarnessWaitHolds) {
	t.Helper()
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	world.router.script(harnessTextCall("answer"))
	harnessPromptIdle(t, agent, "request")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	selection, err := world.harness.modelEntry(t.Context(), agent.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	log := harnessCollect(t, agent)
	reply := harnessTextCall("PASS")
	reply.release = make(chan struct{})
	release := sync.OnceFunc(func() { close(reply.release) })
	defer release()
	world.router.script(reply)
	done := make(chan error, 1)
	go func() {
		_, err := agent.advisoryCall(t.Context(), "Check this result", selection, mode)
		done <- err
	}()
	events := log.until(t, HarnessEventWait)
	start := events[len(events)-1].Wait()
	if start == nil || start.Row != wait || start.Holds != holds || start.Phase != HarnessWaitPhaseStart {
		t.Fatalf("advisory wait %+v", start)
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	events = log.until(t, HarnessEventWait)
	end := events[len(events)-1].Wait()
	if end == nil || end.Id != start.Id || end.Ended != HarnessWaitDone {
		t.Fatalf("advisory response %+v", end)
	}
}

// An incomplete consult must not hold up a worker's next turn. The
// finding appears exactly once in the original prompt when it arrives.
func TestHarnessAmplifierStuckAdviceBesideTurn(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh))
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Mentor: "engy-mentor-high"}).(*harnessAgent)
	reviews := newHarnessStepReviews(t.Context(), world.harness.settings.MentorConsultCount)
	defer reviews.close()
	reply := harnessTextCall("Try reading the current value.")
	reply.release = make(chan struct{})
	release := sync.OnceFunc(func() { close(reply.release) })
	defer release()
	log := harnessCollect(t, agent)
	router.script(reply)
	reviews.consult(agent, "The independent check failed.")
	events := log.until(t, HarnessEventWait)
	before := events[len(events)-1].Wait()
	if before == nil || before.Row != "K-91" || before.Holds != HarnessWaitHoldsCall {
		t.Fatalf("consult wait %+v", before)
	}
	var messages []*HarnessPiMessage
	if ready, err := reviews.deliver(t.Context(), agent, &messages); err != nil || ready || len(messages) != 0 {
		t.Fatalf("delivered before the response: %v, %v", ready, err)
	}
	release()
	reviews.active.Wait()
	if ready, err := reviews.deliver(t.Context(), agent, &messages); err != nil || !ready || len(messages) != 1 || !strings.Contains(messages[0].Text(), "Try reading the current value.") {
		t.Fatalf("missing advice: %v, %v, %v", ready, err, messages)
	}
	if ready, err := reviews.deliver(t.Context(), agent, &messages); err != nil || ready || len(messages) != 1 {
		t.Fatalf("repeated advice: %v, %v", ready, err)
	}
}
