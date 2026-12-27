//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// The registry of open runs as a Sidecar keeps it, sealed on a memory backend.
func newHarnessTestStoreOpenRuns(t *testing.T) *harnessStoreOpenRuns {
	t.Helper()
	instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	return &harnessStoreOpenRuns{store: func() (SidecarStore, error) {
		return instance.Store(&testNetworkId).Directory("harness", "harness")
	}}
}

// The next start of the process: a new Harness on world's run files, record and registry, with its one agent back.
func harnessTestNextStart(t *testing.T, world *harnessTestWorld, openRuns HarnessOpenRuns) (*Harness, *harnessAgent) {
	t.Helper()
	next, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: world.journal},
		RunBudgets: world.runBudgets})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(next.Close)
	next.reviewSettings = harnessTestSingleWorkerSettings
	reopened, err := next.Reopen(context.Background())
	if err != nil || len(reopened) != 1 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	return next, reopened[0].(*harnessAgent)
}

// What the views are told of the only agent.
func harnessTestSaysCutOff(t *testing.T, harness *Harness) bool {
	t.Helper()
	states := harness.AgentStates(context.Background())
	if len(states) != 1 {
		t.Fatalf("%d agents", len(states))
	}
	return states[0].CutOff
}

// A session whose prompt the end of the process cut off says so at the next start, calls no model by itself, says it
// again at a start after that, and no longer once the person had it go on.
func TestHarnessCutOffSaysSoUntilItGoesOn(t *testing.T) {
	for _, end := range []string{"the app is quit", "the process is killed"} {
		t.Log(end)
		openRuns := newHarnessTestStoreOpenRuns(t)
		router := newHarnessScriptedRouter(t)
		world := newHarnessTestWorld(t, router, nil, &HarnessArgs{OpenRuns: openRuns})
		world.harness.runReader = &harnessTestRunReader{journal: world.journal}
		agent := world.agent(t, &HarnessAgentSpec{Name: "keeper"})
		held := harnessTextCall("never finished")
		held.release = make(chan struct{})
		router.script(held)
		if err := agent.Prompt(t.Context(), "work", nil); err != nil {
			t.Fatal(err)
		}
		harnessAwait(t, "the call of the model", router.called)
		if harnessTestSaysCutOff(t, world.harness) {
			t.Error("a session at work says that it was cut off")
		}
		if end == "the app is quit" {
			world.harness.Close()
		}
		// a killed process writes nothing more: the first Harness stays as it was, its call held until the test ends

		calls := len(router.made())
		next, again := harnessTestNextStart(t, world, openRuns)
		if !harnessTestSaysCutOff(t, next) {
			t.Fatal("the next start does not say that the session was cut off")
		}
		if again.Running() || len(router.made()) != calls {
			t.Fatalf("the start went on by itself: running %t, %d calls", again.Running(), len(router.made())-calls)
		}
		next.Close()
		next, again = harnessTestNextStart(t, world, openRuns)
		if !harnessTestSaysCutOff(t, next) {
			t.Fatal("a second start no longer says it")
		}

		router.script(harnessTextCall("done"))
		if err := again.Prompt(t.Context(), "go on", nil); err != nil {
			t.Fatal(err)
		}
		harnessAwaitIdle(t, again)
		if harnessTestSaysCutOff(t, next) {
			t.Error("a session that went on still says that it was cut off")
		}
		next.Close()
		next, _ = harnessTestNextStart(t, world, openRuns)
		if harnessTestSaysCutOff(t, next) {
			t.Error("the start after it went on says that it was cut off")
		}
	}
}

// A prompt that came to its end, that failed or that the person stopped was not cut off.
func TestHarnessEndedPromptWasNotCutOff(t *testing.T) {
	for _, end := range []string{"ended", "failed", "stopped"} {
		t.Log(end)
		openRuns := newHarnessTestStoreOpenRuns(t)
		router := newHarnessScriptedRouter(t)
		world := newHarnessTestWorld(t, router, nil, &HarnessArgs{OpenRuns: openRuns})
		world.harness.runReader = &harnessTestRunReader{journal: world.journal}
		agent := world.agent(t, &HarnessAgentSpec{Name: "keeper"})
		call := harnessTextCall("an answer")
		switch end {
		case "failed":
			// one that isn't tried again
			call = &harnessScriptedCall{refuse: newInferError(InferErrorModelRefused, "it failed")}
		case "stopped":
			call.release = make(chan struct{})
		}
		router.script(call)
		if err := agent.Prompt(t.Context(), "work", nil); err != nil {
			t.Fatal(err)
		}
		harnessAwait(t, "the call of the model", router.called)
		if end == "stopped" {
			agent.(*harnessAgent).stop(true)
		}
		harnessAwaitIdle(t, agent)
		world.harness.Close()
		next, _ := harnessTestNextStart(t, world, openRuns)
		if harnessTestSaysCutOff(t, next) {
			t.Errorf("a prompt that %s says that it was cut off", end)
		}
	}
}

// An agent that was stopped, at rest or at work, is so at the next start and at the one after it, until its next prompt,
// and one whose record says nothing of it is not. The end of the process under a stop cuts nothing off.
func TestHarnessStopHoldsUntilTheNextPrompt(t *testing.T) {
	for _, stop := range []string{"at rest", "at work", "as the process ends"} {
		t.Log(stop)
		openRuns := newHarnessTestStoreOpenRuns(t)
		router := newHarnessScriptedRouter(t)
		world := newHarnessTestWorld(t, router, nil, &HarnessArgs{OpenRuns: openRuns})
		world.harness.runReader = &harnessTestRunReader{journal: world.journal}
		agent := world.agent(t, &HarnessAgentSpec{Name: "keeper"}).(*harnessAgent)
		call := harnessTextCall("an answer")
		if stop != "at rest" {
			call.release = make(chan struct{})
		}
		router.script(call)
		if err := agent.Prompt(t.Context(), "work", nil); err != nil {
			t.Fatal(err)
		}
		harnessAwait(t, "the call of the model", router.called)
		if stop == "at rest" {
			harnessAwaitIdle(t, agent)
			recorded, err := openRuns.List()
			if err != nil || len(recorded) != 1 {
				t.Fatalf("%d open runs: %v", len(recorded), err)
			}
			if encoded, err := json.Marshal(recorded[0]); err != nil || strings.Contains(string(encoded), `"stopped"`) {
				t.Fatalf("the record of an agent that nobody stopped: %s, %v", encoded, err)
			}
			next, again := harnessTestNextStart(t, world, openRuns)
			if again.wasStopped() {
				t.Fatal("an agent that nobody stopped comes back stopped")
			}
			next.Close()
		}
		if stop == "as the process ends" {
			// a stop that is written, by a process that ends before its run does: it writes nothing more
			agent.stop(true)
			harnessAwaitIdle(t, agent)
			if err := openRuns.workingUpdate(agent.Run().Id(), func(run *harnessOpenRun) { run.Working, run.Stopped = true, true }); err != nil {
				t.Fatal(err)
			}
		} else {
			agent.AbortAs(HarnessPersonOrigin())
			harnessAwaitIdle(t, agent)
			world.harness.Close()
		}

		var again *harnessAgent
		var next *Harness
		for range 2 {
			next, again = harnessTestNextStart(t, world, openRuns)
			if !again.wasStopped() || again.Running() || harnessTestSaysCutOff(t, next) {
				t.Fatalf("the next start: stopped %t, running %t, cut off %t", again.wasStopped(), again.Running(), harnessTestSaysCutOff(t, next))
			}
			next.Close()
		}
		next, again = harnessTestNextStart(t, world, openRuns)
		router.script(harnessTextCall("done"))
		if err := again.Prompt(t.Context(), "go on", nil); err != nil {
			t.Fatal(err)
		}
		harnessAwaitIdle(t, again)
		next.Close()
		if _, again = harnessTestNextStart(t, world, openRuns); again.wasStopped() {
			t.Fatal("the prompt did not end the stop")
		}
	}
}

// A phone's prompt that waits for the app to come back was cut off when the system ends the app, and not when the app
// came back and it went on to its end.
func TestHarnessPausedPromptIsCutOffWithTheApp(t *testing.T) {
	for _, back := range []bool{false, true} {
		openRuns := newHarnessTestStoreOpenRuns(t)
		router := newHarnessScriptedRouter(t)
		world := newHarnessTestWorld(t, router, nil, &HarnessArgs{OpenRuns: openRuns})
		world.harness.runReader = &harnessTestRunReader{journal: world.journal}
		host := &harnessTestHost{directory: t.TempDir(), mobile: true}
		world.harness.SetHost(host)
		agent := world.agent(t, &HarnessAgentSpec{Name: "phone"})
		log := harnessCollect(t, agent)
		router.script(harnessTextCall("done"))
		if err := agent.Prompt(t.Context(), "work", nil); err != nil {
			t.Fatal(err)
		}
		waitHarnessTurnStop(t, agent, log, HarnessStopBackgrounded)
		if back {
			host.setForeground(true)
			world.harness.HostForegroundChanged(t.Context())
			waitHarnessTurnStop(t, agent, log, HarnessStopEnded)
			harnessAwaitIdle(t, agent)
		}
		world.harness.Close()
		next, _ := harnessTestNextStart(t, world, openRuns)
		if cutOff := harnessTestSaysCutOff(t, next); cutOff == back {
			t.Errorf("the app came back %t: cut off %t", back, cutOff)
		}
	}
}
