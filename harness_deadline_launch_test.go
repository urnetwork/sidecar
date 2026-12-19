//go:build !ios_extension && !sidecar_http && !js

// Child windows under a moving parent deadline.
package sidecar

import (
	"context"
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
