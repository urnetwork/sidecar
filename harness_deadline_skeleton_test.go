//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The skeleton of a plan to a deadline starts first, must work by the first
// check of the fit and is announced once (§35.11, DUE-25).
package sidecar

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// Put these steps in the run's current plan without a model.
func (self *harnessAgent) setTestPlan(steps ...AgentWorkStep) {
	work := &self.run.work
	work.stateLock.Lock()
	defer work.stateLock.Unlock()
	work.current = &agentWorkGoal{goal: "Notes app"}
	for _, step := range steps {
		work.current.steps = append(work.current.steps, agentWorkStepState{step: step})
	}
}

// A feature waits until each skeleton step has started. What the skeleton
// needs goes ahead of it, and a blocked skeleton step holds back nothing.
func TestHarnessDeadlineSkeletonStartsFirst(t *testing.T) {
	plan := func(states ...AgentWorkState) *AgentWorkPlan {
		return &AgentWorkPlan{Steps: []AgentWorkStep{
			{Id: "setup", Title: "Set up", State: states[0]},
			{Id: "store", Title: "Store a note", State: states[1], Skeleton: true, After: []string{"setup"}},
			{Id: "page", Title: "Show a page", State: states[2], Skeleton: true, After: []string{"store"}},
			{Id: "search", Title: "Search", State: AgentWorkTodo},
			{Id: "import", Title: "Import", State: AgentWorkTodo, Pass: AgentWorkLater},
		}}
	}
	for _, test := range []struct {
		states []AgentWorkState
		step   int
		want   []string
	}{
		{states: []AgentWorkState{AgentWorkTodo, AgentWorkTodo, AgentWorkTodo}, step: 3, want: []string{"store", "page"}},
		{states: []AgentWorkState{AgentWorkTodo, AgentWorkTodo, AgentWorkTodo}, step: 0},
		{states: []AgentWorkState{AgentWorkTodo, AgentWorkTodo, AgentWorkTodo}, step: 1},
		{states: []AgentWorkState{AgentWorkTodo, AgentWorkTodo, AgentWorkTodo}, step: 4},
		{states: []AgentWorkState{AgentWorkDone, AgentWorkDone, AgentWorkTodo}, step: 3, want: []string{"page"}},
		{states: []AgentWorkState{AgentWorkDone, AgentWorkDoing, AgentWorkDoing}, step: 3},
		{states: []AgentWorkState{AgentWorkDone, AgentWorkDone, AgentWorkBlocked}, step: 3},
	} {
		plan := plan(test.states...)
		if got := harnessSkeletonFirst(plan, plan.Steps[test.step]); !slices.Equal(got, test.want) {
			t.Fatalf("with %v step %s waits for %v, want %v", test.states, plan.Steps[test.step].Id, got, test.want)
		}
	}
}

// The strong harness refuses the feature and keeps the skeleton's mark. The
// reminder offers only the skeleton. A weak model keeps its own order.
func TestHarnessDeadlinePlanKeepsSkeletonFirst(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now(), text: "in 10 hours", origin: HarnessPersonOrigin()})
	steps := []AgentWorkStep{
		{Id: "search", Title: "Search", State: AgentWorkTodo, Estimate: 30},
		{Id: "store", Title: "Store a note", State: AgentWorkTodo, Estimate: 30, Skeleton: true},
	}
	agent.setTestPlan(steps...)
	next := func(change func(steps []AgentWorkStep)) *agentWorkRun {
		run := &agentWorkRun{current: &agentWorkGoal{goal: "Notes app"}}
		changed := slices.Clone(steps)
		change(changed)
		for _, step := range changed {
			run.current.steps = append(run.current.steps, agentWorkStepState{step: step})
		}
		return run
	}
	early := next(func(steps []AgentWorkStep) { steps[0].State = AgentWorkDoing })
	if err := agent.checkDeadlinePlan(early); err == nil || err.Error() != "start the skeleton first: steps store are open" {
		t.Fatalf("a feature ahead of the skeleton: %v", err)
	}
	together := next(func(steps []AgentWorkStep) { steps[0].State, steps[1].State = AgentWorkDoing, AgentWorkDoing })
	if err := agent.checkDeadlinePlan(together); err != nil {
		t.Fatalf("a feature beside a started skeleton: %v", err)
	}
	if text := agent.run.work.graphReminder(); !strings.Contains(text, `"ready":["store"]`) {
		t.Fatalf("the reminder offers a feature first: %s", text)
	}
	agent.deadline.scope = &agentWorkIntent{FirstPass: []string{"search", "store"}}
	unmarked := next(func(steps []AgentWorkStep) { steps[1].Skeleton = false })
	if err := agent.checkDeadlinePlan(unmarked); err == nil || !strings.Contains(err.Error(), "skeleton") {
		t.Fatalf("a skeleton step lost its mark: %v", err)
	}
	agent.strength = HarnessStrengthWeak
	if err := agent.checkDeadlinePlan(early); err != nil {
		t.Fatalf("a weak model's own order: %v", err)
	}
}

// A child that a feature's step names starts no earlier than its skeleton does, though nothing the step needs is open.
func TestHarnessDeadlineSkeletonHoldsBackAChild(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now(), text: "in 10 hours", origin: HarnessPersonOrigin()})
	agent.setTestPlan(
		AgentWorkStep{Id: "search", Title: "Search", State: AgentWorkTodo, Estimate: 30, Agent: &AgentWorkLaunch{Model: harnessTestModel, Instructions: "Write the search."}},
		AgentWorkStep{Id: "store", Title: "Store a note", State: AgentWorkTodo, Estimate: 30, Skeleton: true},
	)
	if err := agent.startReadySteps(t.Context()); err != nil {
		t.Fatal(err)
	}
	if plan, _ := agent.run.work.deadlinePlan(); plan.Steps[0].State != AgentWorkTodo {
		t.Fatalf("the feature's child started ahead of the skeleton: %+v", plan.Steps[0])
	}
	if _, ready := agent.run.work.readyChildren(false); len(ready) != 1 || ready[0].Id != "search" {
		t.Fatalf("the feature's step waits for more than the skeleton: %+v", ready)
	}
}

// At 25% of the time a skeleton that does not work fails a fit whose forecast
// still holds. One cut answers it, and so does a skeleton that works by then.
func TestHarnessDeadlineSkeletonDueAtFirstCheck(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	start := world.clock.Now()
	agent.startDeadline(&harnessInput{requested: start, text: "in 10 hours", origin: HarnessPersonOrigin()})
	store := AgentWorkStep{Id: "store", Title: "Store a note", State: AgentWorkDoing, Estimate: 30, Skeleton: true}
	check := AgentWorkStep{Id: "check", Title: "Check the app", State: AgentWorkTodo, Estimate: 20, After: []string{"store"}}
	search := AgentWorkStep{Id: "search", Title: "Search", State: AgentWorkTodo, Estimate: 40, After: []string{"store"}}
	agent.setTestPlan(store, check, search)
	quarter := start.Add(150 * time.Minute)
	if fit := agent.deadlineFit(quarter.Add(-time.Second)); !fit.Fits || fit.SkeletonLate {
		t.Fatalf("before the check %+v", fit)
	}
	fit := agent.deadlineFit(quarter)
	if fit.Fits || !fit.SkeletonLate || fit.BehindMinutes != 30 {
		t.Fatalf("at the check %+v", fit)
	}
	if text := agent.reviewFit(quarter); !strings.Contains(text, "Cut the first pass to what fits") || !strings.Contains(text, "The skeleton isn't working yet") {
		t.Fatalf("reminder %q", text)
	}
	current, _ := agent.run.work.deadlinePlan()
	next, _ := agent.run.work.deadlinePlan()
	for i := range next.Steps {
		next.Steps[i].Pass, next.Steps[i].State = AgentWorkLater, AgentWorkTodo
	}
	if cuts := agent.permittedCuts(current, next, quarter); len(cuts) != 1 || !cuts["search"] {
		t.Fatalf("permitted cuts %v", cuts)
	}
	search.Pass = AgentWorkLater
	agent.setTestPlan(store, check, search)
	agent.deadline.cuts = []HarnessPlanCut{{Step: "search", At: quarter}}
	if fit := agent.deadlineFit(quarter); !fit.Fits || len(fit.Cuts) != 1 {
		t.Fatalf("after the cut %+v", fit)
	}
	search.Pass = ""
	agent.setTestPlan(store, check, search)
	agent.deadline.cuts = nil
	agent.deadline.skeleton = true
	if fit := agent.deadlineFit(quarter); !fit.Fits {
		t.Fatalf("with a working skeleton %+v", fit)
	}
	// only the skeleton and the checks are left, so nothing can be cut
	agent.deadline.skeleton = false
	agent.setTestPlan(store, check)
	if fit := agent.deadlineFit(quarter); !fit.Fits {
		t.Fatalf("with nothing left to cut %+v", fit)
	}
}

// The stage goes out once, on the event the design names, and the terminal
// reads it as the skeleton rather than as the delivered first pass.
func TestHarnessDeadlineSkeletonStage(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	log := harnessCollect(t, agent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now(), text: "in 10 hours", origin: HarnessPersonOrigin()})
	agent.resetDelivery()
	steps := []AgentWorkStep{{Id: "store", Title: "Store", State: AgentWorkDone, Skeleton: true}, {Id: "page", Title: "Page", State: AgentWorkDone, Skeleton: true}}
	agent.delivery.passed["store"] = true
	agent.checkSkeleton(steps, world.clock.Now())
	if agent.deadline.skeleton {
		t.Fatal("half a skeleton works")
	}
	agent.delivery.passed["page"] = true
	for range 2 {
		agent.checkSkeleton(steps, world.clock.Now())
	}
	agent.emitClockEvent(newHarnessEventOf(HarnessEventPlanCut, "cut", HarnessPlanCut{Step: "last"}))
	var stages []string
	var screen strings.Builder
	renderer := NewHarnessTerminalRenderer(&HarnessTerminalRendererArgs{Out: &screen})
	for _, event := range log.until(t, HarnessEventPlanCut) {
		if event.Type != HarnessEventFirstPass {
			continue
		}
		stages = append(stages, harnessTerminalString(event, "stage"))
		renderer.Render(t.Context(), event)
		if event.Field("first_pass") != nil || harnessTerminalString(event, "run") != agent.run.Id().String() {
			t.Fatal("the skeleton looks like a delivery")
		}
	}
	if !slices.Equal(stages, []string{HarnessFirstPassSkeleton}) || screen.String() != "Skeleton working\n" {
		t.Fatalf("stages %v on a terminal reading %q", stages, screen.String())
	}
}
