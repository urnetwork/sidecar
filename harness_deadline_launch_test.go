//go:build !ios_extension && !sidecar_http && !js

// Child windows under a moving parent deadline.
package sidecar

import (
	"context"
	"strings"
	"testing"
	"time"
)

// DUE-11. Descendants move inside a shortened parent window.
func TestHarnessDeadlineNestedLaunchBounds(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessLaunchTestWorld(t, router, nil)
	root := world.agent(t, &HarnessAgentSpec{Name: "root"}).(*harnessAgent)
	start := world.clock.Now()
	root.startDeadline(&harnessInput{requested: start, text: "in 50 minutes", origin: HarnessPersonOrigin()})
	world.clock.Advance(10 * time.Minute)
	// A child's answer wakes its idle parent. The grandchild's answer
	// therefore takes a turn at both ancestors before the window changes.
	router.script(harnessTextCall("Checked."), harnessTextCall("Noted."),
		harnessTextCall("Checked again."), harnessTextCall("Reported."), harnessTextCall("Noted again."))
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(30*time.Second))
	defer cancel()
	launch := func(parent *harnessAgent, name string) *harnessAgent {
		t.Helper()
		value, err := world.harness.Launch(ctx, parent.Id(), &HarnessLaunchSpec{Name: name, Model: harnessTestModel, Instructions: "Read notes."})
		if err != nil {
			t.Fatal(err)
		}
		for current := value.(*harnessAgent); current != nil; current = current.parent {
			if err := current.WaitForIdle(ctx); err != nil {
				t.Fatalf("waiting for %s: %v", current.name, err)
			}
		}
		return value.(*harnessAgent)
	}
	child := launch(root, "docs")
	before := child.deadlineSnapshot(world.clock.Now())
	if before.Source != HarnessDeadlineParent || !before.Due.Equal(start.Add(45*time.Minute)) {
		t.Fatalf("child before the change %+v", before)
	}
	grandchild := launch(child, "tests")
	calls := router.made()
	order := []Id{child.id, root.id, grandchild.id, child.id, root.id}
	if len(calls) != len(order) {
		t.Fatalf("got %d turns for two launches and three parent replies", len(calls))
	}
	for i, id := range order {
		if calls[i].AgentId == nil || *calls[i].AgentId != id {
			t.Fatalf("turn %d missed its agent", i+1)
		}
	}
	_, err := world.harness.ChangeDeadline(t.Context(), root.id, root.run.Id(), HarnessDeadlineChange{Due: start.Add(30 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	for _, agent := range []*harnessAgent{child, grandchild} {
		now := world.clock.Now()
		parent := agent.parent.deadlineSnapshot(now)
		reading := agent.deadlineSnapshot(now)
		if reading.Due.IsZero() || !reading.Due.Equal(parent.WrapAt) {
			t.Fatalf("child %+v, parent %+v", reading, parent)
		}
		if _, err := agent.changeDeadline(now, HarnessDeadlineChange{Remove: true}); err == nil {
			t.Fatal("child removed the parent's bound")
		}
	}
}

// DUE-15. The children of a first draft that does not fit wait for the turn
// that is asked to cut it, and start on the plan that fits.
func TestHarnessDeadlineDraftLaunchesOnceItFits(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	specs := harnessAgentTestSpecs()
	specs[AgentToolWorkPlan] = harnessToolSpecs[AgentToolWorkPlan]
	world := newHarnessTestWorld(t, router, specs, nil)
	root := world.agent(t, &HarnessAgentSpec{Name: "root"}).(*harnessAgent)
	const plan = `{"goal":"Report","done":"It parses","deadline":"in 20 minutes","first_pass":["count","charts"],"steps":[` +
		`{"id":"count","title":"Count rows","state":"todo","estimate":6,"agent":{"model":"MODEL","instructions":"Count."}},` +
		`{"id":"charts","title":"Draw charts","state":"todo","estimate":9,"after":["count"]}]}`
	draft := strings.Replace(plan, "MODEL", harnessTestModel, 1)
	fitted := strings.Replace(strings.Replace(draft, `["count","charts"]`, `["count"]`, 1), `"estimate":9`, `"estimate":9,"pass":"later"`, 1)
	router.script(harnessToolsCall([3]string{"draft", AgentToolWorkPlan, draft}), harnessToolsCall([3]string{"cut", AgentToolWorkPlan, fitted}))
	// The child's answer can reach its parent before or after the parent's next turn.
	router.script(harnessTextCall("Counted."), harnessTextCall("Noted."), harnessTextCall("Done."))
	log := harnessCollect(t, root)
	if err := root.Prompt(t.Context(), "Count and draw in 20 minutes.", nil); err != nil {
		t.Fatal(err)
	}
	cuts := 0
	for _, event := range log.until(t, HarnessEventAgentSpawned) {
		if event.Type == HarnessEventPlanCut {
			cuts++
		}
	}
	if cuts != 1 {
		t.Fatalf("the draft's child started after %d cuts", cuts)
	}
	for _, agent := range world.harness.Agents() {
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	// A report waits out the interval after the one before it, on a clock that only the test moves. An agent reads idle
	// before its last one is offered, so the close goes on past each that is armed meanwhile.
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		world.harness.Close()
	}()
	for {
		armed := func() <-chan struct{} {
			world.clock.stateLock.Lock()
			defer world.clock.stateLock.Unlock()
			return world.clock.armed
		}()
		world.clock.Advance(world.harness.settings.WorkUpdateMinInterval)
		select {
		case <-closed:
			return
		case <-armed:
		}
	}
}
