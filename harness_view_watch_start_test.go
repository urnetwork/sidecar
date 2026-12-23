//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"testing"
)

// A thread that opens between the event that says an agent settled and the agent being idle starts after that event, so
// nothing would tell it later: it is told that the agent doesn't run. Before any turn only the agent knows.
func TestHarnessThreadStartsAsTheAgentSettles(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	router.script(harnessTextCall("first answer"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "writer"})
	setRunning := func(isRunning bool) {
		native := agent.(*harnessAgent)
		native.stateLock.Lock()
		defer native.stateLock.Unlock()
		native.running = isRunning
	}
	check := func(what string, want bool) {
		t.Helper()
		start, closeThread, err := world.harness.OpenThread(agent.Id())
		if err != nil {
			t.Fatal(err)
		}
		defer closeThread()
		if start.Running != want {
			t.Errorf("%s: running %t, want %t", what, start.Running, want)
		}
	}
	check("a new agent", false)
	setRunning(true)
	check("one that begins its first run", true)
	setRunning(false)
	if err := agent.Prompt(t.Context(), "one", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	setRunning(true)
	check("one that said it settled and is not idle yet", false)
	setRunning(false)
	check("an idle one", false)
}
