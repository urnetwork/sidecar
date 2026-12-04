//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"math"
	"testing"
	"time"
)

func TestAgentWorkProgressCountsTerminalAndPartialSteps(t *testing.T) {
	plan := &agentWorkSnapshot{Goal: "Review files", Source: "manifest", Added: 2,
		Counts: agentWorkCounts{Done: 1, Failed: 1, Skipped: 1, Doing: 1, Blocked: 1, Todo: 1},
		Steps: []agentWorkStepView{
			{Id: "done", State: AgentWorkDone},
			{Id: "failed", State: AgentWorkFailed, Count: &AgentWorkCount{Done: 0, Total: 10}},
			{Id: "skipped", State: AgentWorkSkipped},
			{Id: "batch", State: AgentWorkDoing, Count: &AgentWorkCount{Done: 4, Total: 8}},
			{Id: "items", State: AgentWorkBlocked, Items: &agentWorkItemSummary{
				Known: 6, Total: 10, Counts: agentWorkCounts{Done: 1, Failed: 1, Skipped: 1, Blocked: 3},
			}},
			{Id: "todo", State: AgentWorkTodo},
		}}
	view := agentWorkProgressOf(plan, 0)
	if view.Kind != AgentWorkProgressSteps || view.Done != 1 || view.Failed != 1 || view.Skipped != 1 || view.Open != 3 ||
		view.Total != 6 || view.Fraction == nil || math.Abs(*view.Fraction-3.8/6) > 1e-9 ||
		view.Added != 2 || view.Source != "manifest" {
		t.Fatalf("projection: %+v", view)
	}
	plan.Counts.Todo += 2
	plan.Added = 2
	next := agentWorkProgressOf(plan, 0)
	if next.Total != 8 || next.Fraction == nil || *next.Fraction >= *view.Fraction {
		t.Fatalf("growing plan: %+v", next)
	}
}

func TestAgentWorkProgressSingleBatchAndIndefinite(t *testing.T) {
	done24h := 31
	plan := &agentWorkSnapshot{Goal: "Deliver reports", Done24h: &done24h, Counts: agentWorkCounts{Doing: 1},
		Steps: []agentWorkStepView{{Id: "send", State: AgentWorkDoing, Count: &AgentWorkCount{
			Done: math.MaxInt64 - 4, Total: math.MaxInt64, Unit: "reports",
		}}}}
	view := agentWorkProgressOf(plan, 0)
	if view.Kind != AgentWorkProgressCount || view.Open != 4 || view.Total != math.MaxInt64 || view.Unit != "reports" ||
		view.Done24h != nil || view.Fraction == nil {
		t.Fatalf("batch projection: %+v", view)
	}
	plan.OpenEnded = true
	indefinite := agentWorkProgressOf(plan, 3)
	if indefinite.Kind != AgentWorkProgressOpenEnded || indefinite.Open != 1 || indefinite.Fraction != nil ||
		indefinite.Done24h == nil || *indefinite.Done24h != 31 {
		t.Fatalf("open-ended projection: %+v", indefinite)
	}
	noGoal := agentWorkProgressOf(nil, 3)
	if noGoal.Kind != AgentWorkProgressNone || noGoal.Open != 3 || noGoal.Fraction != nil {
		t.Fatalf("no-goal projection: %+v", noGoal)
	}
}

func TestAgentWorkProgressEndDoesNotCompleteOpenSteps(t *testing.T) {
	now := newHarnessTestClock().Now()
	plan := &agentWorkSnapshot{Goal: "Review files", Counts: agentWorkCounts{Done: 1, Todo: 1},
		Steps: []agentWorkStepView{{Id: "done", State: AgentWorkDone}, {Id: "open", State: AgentWorkTodo}}}
	active := agentWorkProgressOf(plan, 0)
	eta := int64(120)
	active.TimeLeftS = &eta
	for _, test := range []struct {
		stop    string
		outcome AgentWorkOutcome
	}{
		{stop: HarnessStopEnded, outcome: AgentWorkOutcomeEnded},
		{stop: HarnessStopAborted, outcome: AgentWorkOutcomeStopped},
		{stop: HarnessStopError, outcome: AgentWorkOutcomeFailed},
		{stop: HarnessStopMaxTurns, outcome: AgentWorkOutcomeEnded},
	} {
		view := active.end(plan, test.stop, now)
		if view.Ended == nil || *view.Ended != test.outcome || view.Open != 1 || view.Done != 1 ||
			view.TimeLeftS != nil || !view.Updated.Equal(now) || *view.Fraction != 0.5 {
			t.Fatalf("terminal %q: %+v", test.stop, view)
		}
	}
	if view := active.end(plan, HarnessStopBackgrounded, now); view.Ended != nil || view.TimeLeftS == nil {
		t.Fatalf("backgrounded run ended: %+v", view)
	}
	plan.Counts.Todo, plan.Counts.Done = 0, 2
	plan.Steps[1].State = AgentWorkDone
	completed := agentWorkProgressOf(plan, 0).end(plan, HarnessStopEnded, now)
	if completed.Ended == nil || *completed.Ended != AgentWorkOutcomeDone {
		t.Fatalf("completed run: %+v", completed)
	}
}

func TestAgentWorkEstimateNeedsEnoughWorkingTimeAndObservedSteps(t *testing.T) {
	settings := DefaultAgentWorkEstimateSettings()
	var estimate agentWorkEstimator
	plan := &agentWorkSnapshot{GoalRevision: 1, Revision: 1, Steps: []agentWorkStepView{
		{Id: "a", State: AgentWorkTodo}, {Id: "b", State: AgentWorkTodo}, {Id: "c", State: AgentWorkTodo},
		{Id: "d", State: AgentWorkTodo}, {Id: "e", State: AgentWorkTodo}, {Id: "f", State: AgentWorkTodo},
	}}
	estimate.observe(plan, 0)
	plan.Revision++
	plan.Steps[0].State = AgentWorkDone
	estimate.observe(plan, 40*time.Second)
	if got := estimate.timeLeft(plan, 70*time.Second, false, settings); got != nil {
		t.Fatalf("one step produced a guess: %d seconds", *got)
	}
	plan.Revision++
	plan.Steps[1].State = AgentWorkSkipped
	estimate.observe(plan, time.Minute-time.Millisecond)
	if got := estimate.timeLeft(plan, time.Minute-time.Millisecond, false, settings); got != nil {
		t.Fatalf("one millisecond early: %d seconds", *got)
	}
	if got := estimate.timeLeft(plan, time.Minute, false, settings); got == nil || *got != 120 {
		t.Fatalf("exact minute guess: %v", got)
	}
	if got := estimate.timeLeft(plan, 20*time.Minute, true, settings); got != nil {
		t.Fatalf("human wait retained a guess: %d seconds", *got)
	}
	plan.GoalRevision, plan.Revision = 4, 4
	estimate.observe(plan, 20*time.Minute)
	if got := estimate.timeLeft(plan, 30*time.Minute, false, settings); got != nil {
		t.Fatalf("a new goal reused the old samples: %d seconds", *got)
	}
}

func TestAgentWorkEstimateUsesItemPaceAndCeilingSample(t *testing.T) {
	settings := DefaultAgentWorkEstimateSettings()
	var estimate agentWorkEstimator
	plan := &agentWorkSnapshot{GoalRevision: 1, Revision: 1, Steps: []agentWorkStepView{
		{Id: "batch", State: AgentWorkTodo, Items: &agentWorkItemSummary{Known: 11, Total: 11}},
	}}
	estimate.observe(plan, 0)
	plan.Revision++
	plan.Steps[0].State = AgentWorkDoing
	estimate.observe(plan, 5*time.Minute)
	plan.Revision++
	plan.Steps[0].Items.Counts.Done = 1
	estimate.observe(plan, 6*time.Minute)
	if got := estimate.timeLeft(plan, 6*time.Minute, false, settings); got != nil {
		t.Fatalf("one of 11 units is under one tenth: %d seconds", *got)
	}
	plan.Revision++
	plan.Steps[0].Items.Counts.Skipped = 1
	estimate.observe(plan, 7*time.Minute)
	if got := estimate.timeLeft(plan, 7*time.Minute, false, settings); got == nil || *got != 600 {
		t.Fatalf("two of 11 units should use the batch's two working minutes and round nine minutes to ten: %v", got)
	}
	if got := estimate.timeLeft(plan, 50*time.Minute, false, settings); got == nil || *got != 600 {
		t.Fatalf("the later projection recharged previously observed work: %v", got)
	}
	plan.OpenEnded = true
	if got := estimate.timeLeft(plan, 50*time.Minute, false, settings); got != nil {
		t.Fatalf("open-ended plan produced a guess: %d seconds", *got)
	}
}

func TestAgentWorkEstimateRoundsToTheSpecifiedBuckets(t *testing.T) {
	settings := DefaultAgentWorkEstimateSettings()
	for _, test := range []struct {
		elapsed time.Duration
		want    time.Duration
	}{
		{elapsed: time.Second, want: time.Minute},
		{elapsed: 90 * time.Second, want: 2 * time.Minute},
		{elapsed: 299 * time.Second, want: 5 * time.Minute},
		{elapsed: 12*time.Minute + 29*time.Second, want: 10 * time.Minute},
		{elapsed: 12*time.Minute + 30*time.Second, want: 15 * time.Minute},
		{elapsed: 25 * time.Minute, want: 30 * time.Minute},
		{elapsed: 38 * time.Minute, want: 45 * time.Minute},
		{elapsed: 52*time.Minute + 30*time.Second, want: time.Hour},
		{elapsed: 90 * time.Minute, want: 2 * time.Hour},
	} {
		got := roundAgentWorkEstimate(test.elapsed.Seconds(), settings)
		if got == nil || time.Duration(*got)*time.Second != test.want {
			t.Errorf("%v rounds to %v seconds, want %v", test.elapsed, got, test.want)
		}
	}
}
