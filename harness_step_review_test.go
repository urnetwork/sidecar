//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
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
	for _, row := range []struct {
		mode  harnessAdvisoryMode
		wait  string
		holds HarnessWaitHolds
	}{
		{harnessAdvisoryMentor, "K-91", HarnessWaitHoldsCall},
		{harnessAdvisoryDelivery, "K-92", HarnessWaitHoldsAgent},
		{harnessAdvisoryJudge, "K-6", HarnessWaitHoldsAgent},
	} {
		t.Run(row.wait, func(t *testing.T) {
			world := newHarnessTestWorld(t, nil, nil, nil)
			agent := world.agent(t, nil).(*harnessAgent)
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
				_, err := agent.advisoryCall(t.Context(), "Check this result", selection, row.mode)
				done <- err
			}()
			events := log.until(t, HarnessEventWait)
			start := events[len(events)-1].Wait()
			if start == nil || start.Row != row.wait || start.Holds != row.holds || start.Phase != HarnessWaitPhaseStart {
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
		})
	}
}
