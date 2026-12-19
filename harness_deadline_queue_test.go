//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Admission and expiry at deterministic boundaries.
package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// DUE-3. Paths of launches use the mutation queue's directory rules.
func TestHarnessDeadlineBesideFirstPass(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	now := world.clock.Now()
	agent.startDeadline(&harnessInput{requested: now, text: "in one hour", origin: HarnessPersonOrigin()})
	work := &agent.run.work
	work.stateLock.Lock()
	work.current = &agentWorkGoal{goal: "login", steps: []agentWorkStepState{
		{step: AgentWorkStep{Id: "1", Title: "Fix", State: AgentWorkDoing, Makes: []string{"auth/login.go"}}},
		{step: AgentWorkStep{Id: "2", Title: "Tests", State: AgentWorkTodo, Makes: []string{"test"}}},
		{step: AgentWorkStep{Id: "3", Title: "Changelog", State: AgentWorkTodo, Makes: []string{"changes"}}},
		{step: AgentWorkStep{Id: "4", Title: "Refactor", Pass: AgentWorkLater, Estimate: 2, State: AgentWorkTodo, Makes: []string{"auth"}}},
		{step: AgentWorkStep{Id: "5", Title: "Docs", Pass: AgentWorkLater, Estimate: 2, State: AgentWorkTodo, Makes: []string{"docs"}}},
	}}
	work.stateLock.Unlock()
	reading := agent.deadlineSnapshot(now)
	if _, err := agent.childPass([]string{"AUTH"}, nil, reading, now); err == nil {
		t.Fatal("allowed later work beside a first-pass write to the same path")
	}
	if later, err := agent.childPass([]string{"docs"}, nil, reading, now); err != nil || !later {
		t.Fatalf("independent docs, later=%t err=%v", later, err)
	}
	if later, err := agent.childPass([]string{"test"}, nil, reading, now); err != nil || later {
		t.Fatalf("first-pass tests changed pass, later=%t err=%v", later, err)
	}
}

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

// DUE-13. The queued first pass takes a core at a response boundary.
func TestHarnessDeadlineAdmitsFirstPassAtBoundary(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.AgentConcurrentCount = 1
	world, value := newHarnessWorkEventWorld(t, &HarnessArgs{Settings: settings})
	first := value.(*harnessAgent)
	later := world.agent(t, &HarnessAgentSpec{Name: "docs", laterStep: true}).(*harnessAgent)
	for _, agent := range []*harnessAgent{first, later} {
		agent.startDeadline(&harnessInput{requested: world.clock.Now()})
		defer agent.releaseWorkSlot()
	}
	if err := later.takeWorkSlot(t.Context()); err != nil {
		t.Fatal(err)
	}
	firstLog, laterLog := harnessCollect(t, first), harnessCollect(t, later)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	firstResult, laterResult := make(chan error, 1), make(chan error, 1)
	go func() { firstResult <- first.takeWorkSlot(ctx) }()
	firstLog.until(t, HarnessEventWait)
	go func() { laterResult <- later.pauseLaterWork(ctx) }()
	laterLog.until(t, HarnessEventWait)
	select {
	case err := <-firstResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("queued first pass never got the core")
	}
	select {
	case err := <-laterResult:
		t.Fatalf("resumed before its core was free: %v", err)
	default:
	}
	first.releaseWorkSlot()
	select {
	case err := <-laterResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("did not resume on an idle core")
	}
}

// DUE-9. A change re-arms the run limit on a real K-33 wait.
func TestHarnessDeadlineQueuedWaitMovesWithClock(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.AgentConcurrentCount = 1
	world, value := newHarnessWorkEventWorld(t, &HarnessArgs{Settings: settings})
	hold := value.(*harnessAgent)
	if err := hold.takeWorkSlot(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer hold.releaseWorkSlot()
	queued := world.agent(t, &HarnessAgentSpec{Name: "queued"}).(*harnessAgent)
	queued.startDeadline(&harnessInput{requested: world.clock.Now(), text: "in 20 minutes", origin: HarnessPersonOrigin()})
	log := harnessCollect(t, queued)
	result := make(chan error, 1)
	go func() { result <- queued.takeWorkSlot(t.Context()) }()
	log.until(t, HarnessEventWait)
	if _, err := queued.changeDeadline(world.clock.Now(), HarnessDeadlineChange{Extend: 5 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(20 * time.Minute)
	select {
	case err := <-result:
		t.Fatalf("old clock ended wait: %v", err)
	default:
	}
	world.clock.Advance(5 * time.Minute)
	select {
	case err := <-result:
		if !errors.Is(err, ErrHarnessWaitDeadline) {
			t.Fatalf("queued end: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("wait did not finish at changed deadline")
	}
}
