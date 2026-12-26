//go:build !ios_extension && !sidecar_http && !js

// Refuse stale completions and isolate failure to the dependent subgraph.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// Refuse stale completions and isolate failure to the dependent subgraph.
func TestHarnessWorkGraphOwnsOnlyTheCurrentChild(t *testing.T) {
	work := newTestAgentWorkHarness(t)
	plan := strings.Replace(testAgentReleasePlan, `"id":"B"`, `"id":"B","agent":{"model":"engy-glm-5.2-high","instructions":"Set version"}`, 1)
	work.accept(t, AgentToolWorkPlan, "graph", plan)
	state := &work.run.work
	goal, ready := state.readyChildren(false)
	if goal != 1 || len(ready) != 2 {
		t.Fatalf("ready %v", ready)
	}
	now := work.world.clock.Now()
	first := &harnessStepReceipt{Goal: goal, Step: "A", Launch: "first", State: AgentWorkDoing}
	if err := state.applyStep(first, now); err != nil {
		t.Fatal(err)
	}
	work.accept(t, AgentToolWorkPlan, "same", plan)
	if _, ready := state.readyChildren(false); len(ready) != 1 || ready[0].Id != "B" {
		t.Fatal("repeated report launched a duplicate")
	}
	work.accept(t, AgentToolWorkPlan, "replacement", strings.Replace(plan, "Prepare the changelog", "Rewrite the changelog", 1))
	if err := state.applyStep(first.finish(AgentWorkDone), now); !errors.Is(err, ErrHarnessWorkHistory) {
		t.Fatal("late answer completed a different launch")
	}
	next := &harnessStepReceipt{Goal: goal, Step: "A", Launch: "next", State: AgentWorkDoing}
	if err := state.applyStep(next, now); err != nil {
		t.Fatal(err)
	}
	if err := state.applyStep(next.finish(AgentWorkFailed), now); err != nil {
		t.Fatal(err)
	}
	if _, ready := state.readyChildren(false); len(ready) != 1 || ready[0].Id != "B" {
		t.Fatal("independent work stopped after a sibling failed")
	}
	graph := work.snapshot().Graph
	if graph.BlockedBy["C"] != "A" || graph.BlockedBy["D"] != "A" {
		t.Fatalf("failed step lost on projection %#v", graph)
	}
}

// Preserve the settled child's state through the real work journal.
func TestHarnessWorkGraphLaunchAndReplay(t *testing.T) {
	specs := harnessAgentTestSpecs()
	specs[AgentToolWorkPlan] = harnessToolSpecs[AgentToolWorkPlan]
	world := newHarnessTestWorld(t, nil, specs, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
	plan := strings.Replace(testAgentReleasePlan, `"read"`, `"agent_wait"`, 1)
	world.router.script(harnessToolsCall([3]string{"graph", AgentToolWorkPlan, plan}),
		harnessTextCall("Complete."), harnessTextCall("Complete."), harnessTextCall("Complete."))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := parent.Prompt(ctx, "Prepare the release.", nil); err != nil {
		t.Fatal(err)
	}
	if err := parent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	parent.stateLock.Lock()
	var ids []Id
	for id := range parent.childIds {
		ids = append(ids, id)
	}
	parent.stateLock.Unlock()
	if len(ids) != 1 {
		t.Fatalf("launched %d children, expected one", len(ids))
	}
	child, ok := world.harness.agentOf(ids[0])
	if !ok || child.step == nil || child.step.Step != "A" {
		t.Fatal("the ready step did not launch a child")
	}
	if err := child.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if err := parent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	reader := &harnessTestRunReader{journal: world.journal}
	nodes, err := reader.Nodes(ctx, parent.run.Id())
	if err != nil {
		t.Fatal(err)
	}
	replayed := &HarnessRun{runId: parent.run.Id()}
	settings := world.harness.workSettings()
	if _, err := replayed.replayWork(ctx, nodes, 1, settings); err != nil {
		t.Fatal(err)
	}
	for _, run := range []*HarnessRun{parent.run, replayed} {
		view := run.work.snapshot(world.clock.Now(), settings)
		if view == nil || view.Revision != 3 || view.Steps[0].State != AgentWorkDone {
			t.Fatalf("missing child result %#v", view)
		}
		if _, ready := run.work.readyChildren(false); len(ready) != 0 {
			t.Fatal("settled child launched twice")
		}
	}
}

// The reminder separates the parent's work from the automatic child.
// A failed prerequisite blocks descendants and leaves independent work ready.
func TestHarnessWorkGraphReminder(t *testing.T) {
	work := newTestAgentWorkHarness(t)
	work.accept(t, AgentToolWorkPlan, "graph", testAgentReleasePlan)
	state := &work.run.work
	text := state.graphReminder()
	if !strings.Contains(text, `"ready":["B"]`) || strings.Contains(text, "Prepare the changelog") || strings.Contains(text, "Announcement") {
		t.Fatalf("wrong parent steps %s", text)
	}
	receipt := &harnessStepReceipt{Goal: 1, Step: "A", Launch: "first", State: AgentWorkDoing}
	if err := state.applyStep(receipt, work.world.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if err := state.applyStep(receipt.finish(AgentWorkFailed), work.world.clock.Now()); err != nil {
		t.Fatal(err)
	}
	text = state.graphReminder()
	if !strings.Contains(text, `"ready":["B"]`) || !strings.Contains(text, `"blocked_by":{"C":"A","D":"A"}`) {
		t.Fatalf("failed dependency not disclosed %s", text)
	}
}

// A plan may mix pass 1 and older unmarked steps. Both are first-pass
// work, even when a later step has no direct dependency on them.
func TestHarnessWorkGraphImplicitFirstPass(t *testing.T) {
	for _, asChild := range []bool{false, true} {
		work := newTestAgentWorkHarness(t)
		plan := testAgentReleasePlan
		if asChild {
			plan = strings.Replace(plan, `"id":"D"`, `"id":"D","agent":{"model":"engy-glm-5.2-high","instructions":"Announce it"}`, 1)
		}
		work.accept(t, AgentToolWorkPlan, "mixed", plan)
		state := &work.run.work
		receipt := &harnessStepReceipt{Goal: 1, Step: "A", Launch: "first", State: AgentWorkDoing}
		if err := state.applyStep(receipt, work.world.clock.Now()); err != nil {
			t.Fatal(err)
		}
		if err := state.applyStep(receipt.finish(AgentWorkDone), work.world.clock.Now()); err != nil {
			t.Fatal(err)
		}
		if _, ready := state.readyChildren(false); len(ready) != 0 {
			t.Fatalf("later child started while first-pass work remains %v", ready)
		}
		if text := state.graphReminder(); !strings.Contains(text, `"ready":["B"]`) || strings.Contains(text, `"D"`) {
			t.Fatalf("premature later reminder %s", text)
		}
	}
}

// §42.14. A weak model's plan starts in the order it wrote, later steps beside the first pass's. A strong one starts the
// longest chain first and holds the later steps back.
func TestHarnessWorkGraphWeakPlanOrder(t *testing.T) {
	launch := &AgentWorkLaunch{Model: harnessTestModel, Instructions: "Do it"}
	run := &agentWorkRun{current: &agentWorkGoal{goal: "Release"}}
	for _, step := range []AgentWorkStep{
		{Id: "docs", Title: "Write the docs", State: AgentWorkTodo, Pass: AgentWorkLater, Estimate: 1, Agent: launch},
		{Id: "read", Title: "Read the code", State: AgentWorkTodo, Estimate: 1, Agent: launch},
		{Id: "build", Title: "Build it", State: AgentWorkTodo, Estimate: 8, Agent: launch},
		{Id: "check", Title: "Check the build", State: AgentWorkTodo, After: []string{"build"}, Estimate: 3, Agent: launch},
	} {
		run.current.steps = append(run.current.steps, agentWorkStepState{step: step})
	}
	for _, test := range []struct {
		weak bool
		want []string
	}{
		{weak: true, want: []string{"docs", "read", "build"}},
		{weak: false, want: []string{"build", "read"}},
	} {
		_, ready := run.readyChildren(test.weak)
		var got []string
		for _, step := range ready {
			got = append(got, step.Id)
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("weak %t starts %v, want %v", test.weak, got, test.want)
		}
	}
}

// §42.14. The turn of a weak model's agent starts the plan's ready steps in the plan's own order, a later one beside the
// first pass's. It held the later step back, as for a strong model, which reads the plan by its longest chain.
func TestHarnessWorkGraphWeakAgentStartsLaterSteps(t *testing.T) {
	for _, test := range []struct {
		strength HarnessStrength
		want     []string
	}{
		{strength: HarnessStrengthWeak, want: []string{"docs", "read", "build"}},
		{strength: HarnessStrengthStrong, want: []string{"build", "read"}},
	} {
		specs := harnessAgentTestSpecs()
		specs[AgentToolWorkPlan] = harnessToolSpecs[AgentToolWorkPlan]
		world := newHarnessTestWorld(t, nil, specs, nil)
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		lead := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
		lead.stateLock.Lock()
		lead.strength = test.strength
		lead.stateLock.Unlock()
		if weak := lead.weakHarness(); weak != (test.strength == HarnessStrengthWeak) {
			t.Fatalf("a lead of a %s model is weak %t", test.strength, weak)
		}
		// no child is answered: a result would wake the lead, which then starts what is next
		held := make(chan struct{})
		launch := &AgentWorkLaunch{Model: harnessTestModel, Instructions: "Do it"}
		plan := &agentWorkGoal{goal: "Release", revision: 1}
		for _, step := range []AgentWorkStep{
			{Id: "docs", Title: "Write the docs", State: AgentWorkTodo, Pass: AgentWorkLater, Estimate: 1, Agent: launch},
			{Id: "read", Title: "Read the code", State: AgentWorkTodo, Estimate: 1, Agent: launch},
			{Id: "build", Title: "Build it", State: AgentWorkTodo, Estimate: 8, Agent: launch},
		} {
			plan.steps = append(plan.steps, agentWorkStepState{step: step})
			answer := harnessTextCall("Complete.")
			answer.release = held
			world.router.script(answer)
		}
		lead.run.work.current = plan
		if err := lead.startReadySteps(t.Context()); err != nil {
			t.Fatal(err)
		}
		nodes, err := (&harnessTestRunReader{journal: world.journal}).Nodes(t.Context(), lead.run.Id())
		if err != nil {
			t.Fatal(err)
		}
		var steps []string
		for _, node := range nodes {
			if node.Entry.Type() != HarnessPiEntryCustom || node.Entry.object.str("customType") != harnessStepEntry {
				continue
			}
			receipt := &harnessStepReceipt{}
			if !node.Entry.object.decode("data", receipt) {
				t.Fatal("a step's receipt does not decode")
			}
			if receipt.State == AgentWorkDoing {
				steps = append(steps, receipt.Step)
			}
		}
		if !slices.Equal(steps, test.want) {
			t.Errorf("a %s model's lead started %v, want %v", test.strength, steps, test.want)
		}
		// ends the children, whose answers are still held
		world.harness.Close()
	}
}
