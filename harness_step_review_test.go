//go:build !ios_extension && !sidecar_http && !js

package sidecar

import "testing"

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
