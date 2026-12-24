//go:build !ios_extension && !sidecar_http && !js

// Capture all requested targets while transferring trust and marks from completed answers only.

package sidecar

import (
	"context"
	"encoding/json"
	"runtime"
	"testing"
	"time"
)

// Capture all requested targets while transferring trust and marks from completed answers only.
func TestHarnessAgentWaitSet(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessLaunchTestWorld(t, router, nil)
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead"})
	fast := world.agent(t, &HarnessAgentSpec{Name: "first"})
	slow := world.agent(t, &HarnessAgentSpec{Name: "second"})
	ctx := context.Background()
	if err := fast.Run().Taint(ctx, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if err := fast.Run().Mark(ctx, HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	router.script(harnessTextCall("one"))
	if err := fast.Prompt(ctx, "go", nil); err != nil {
		t.Fatal(err)
	}
	<-router.called
	if err := fast.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	router.script(&harnessScriptedCall{events: harnessTextCall("two").events, release: release})
	if err := slow.Prompt(ctx, "go", nil); err != nil {
		t.Fatal(err)
	}
	<-router.called
	for _, args := range []string{`{"agents":["first","second"],"mode":"any"}`, `{"agents":["first","second"],"mode":"all","timeout_ms":0}`} {
		result, err := harnessAgentToolCall(t, world, parent, HarnessToolAgentWait, args)
		if err != nil {
			t.Fatal(err)
		}
		var answer harnessAgentWaitResult
		if err := json.Unmarshal(result.Details, &answer); err != nil {
			t.Fatal(err)
		}
		if len(answer.Settled) != 1 || answer.Settled[0].Message != "one" || len(answer.Working) != 1 || answer.Working[0] != slow.Id().String() {
			t.Fatalf("unexpected partial %s", result.Text)
		}
		marks, err := parent.Run().Marks()
		if err != nil || marks&HarnessMarkPrivate == 0 || !parent.Run().Tainted() || result.Trust != HarnessToolUntrusted {
			t.Fatal("lost marks or trust")
		}
	}
	close(release)
	result, err := harnessAgentToolCall(t, world, parent, HarnessToolAgentWait, `{"agents":["second","first"],"mode":"all"}`)
	if err != nil {
		t.Fatal(err)
	}
	var answer harnessAgentWaitResult
	if err := json.Unmarshal(result.Details, &answer); err != nil || len(answer.Settled) != 2 || answer.Settled[0].Message != "two" || answer.Settled[1].Message != "one" || len(answer.Working) != 0 {
		t.Fatalf("wrong answer order %s", result.Text)
	}
	for _, bad := range []string{
		`{"agents":[],"mode":"all"}`, `{"agents":["lead"],"mode":"any"}`,
		`{"agents":["first"],"agent":"second","mode":"all"}`, `{"agents":["first"],"mode":"unknown"}`,
		`{"agents":["first","` + fast.Id().String() + `"],"mode":"any"}`,
		`{"agent":"first","timeout_ms":9223372036854775807}`,
	} {
		if _, err := harnessAgentToolCall(t, world, parent, HarnessToolAgentWait, bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// One busy root cannot exhaust the normal slots of another root.
func TestHarnessLaunchIndependentCapacity(t *testing.T) {
	settings := DefaultHarnessSettings()
	if settings.AgentWaitTimeout != 10*time.Minute || settings.AgentConcurrentCount != max(32, runtime.NumCPU()/2) {
		t.Fatal("wrong default backstop or timeout")
	}
	harness := &Harness{settings: settings, clock: newHarnessTestClock(), workSlots: make(chan struct{}, settings.AgentConcurrentCount)}
	parent := &harnessAgent{harness: harness}
	child := &harnessAgent{harness: harness, parent: parent}
	other := &harnessAgent{harness: harness}
	if parent.workCapacity() != child.workCapacity() || child.workCapacity() == other.workCapacity() {
		t.Fatal("wrong run scope")
	}
	// Q-MANY-8: one run may have 200 agents at work on a desktop
	if capacity := cap(parent.workCapacity()); capacity < 200 || settings.AgentDesktopConcurrentCount != 200 {
		t.Fatalf("a desktop run has %d agents at work at most", capacity)
	}
	for range cap(parent.workCapacity()) {
		parent.workCapacity() <- struct{}{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if child.takeWorkSlot(ctx) == nil {
		t.Fatal("admitted past the run's backstop")
	}
	if err := other.takeWorkSlot(context.Background()); err != nil {
		t.Fatal(err)
	}
	other.releaseWorkSlot()
}

// An enclave's run keeps the backstop it had, and a host given a smaller capacity keeps that across its runs.
func TestHarnessLaunchKeepsOtherBackstops(t *testing.T) {
	settings := DefaultHarnessSettings()
	enclave := &Harness{settings: settings, clock: newHarnessTestClock(), container: newTestHarnessBashContainer(),
		workSlots: make(chan struct{}, settings.AgentConcurrentCount)}
	if capacity := cap((&harnessAgent{harness: enclave}).workCapacity()); capacity != settings.AgentConcurrentCount {
		t.Fatalf("an enclave's run has %d agents at work, not %d", capacity, settings.AgentConcurrentCount)
	}
	small := &Harness{settings: settings, clock: newHarnessTestClock(), workSlots: make(chan struct{}, 3)}
	if (&harnessAgent{harness: small}).workCapacity() != small.workSlots {
		t.Fatal("a run passed its host's own capacity")
	}
}
