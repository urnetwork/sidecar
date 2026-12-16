//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// harness-run-budget-accounting through the daemon's own entry (harness_daemon.go), as ur harness calls it: the
// person's harness.agent opens an agent with a run budget, harness.prompt drives its turns on the scripted router, and
// the turn that would pass the room left is refused at admission, before the router sees it. After a restart the
// reopened run, attached by its id, is refused with the same room left. An open agent named with another run budget,
// or a budget that is not whole cents, is refused. Synthetic values only.

import (
	"context"
	"errors"
	"testing"
)

func TestHarnessDaemonRunBudgetStopsAtAdmission(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	registry := newHarnessTestOpenRuns()
	world.harness.openRuns = registry
	methods := newTestHarnessDaemonMethods(world.harnessTestWorld, map[int64]bool{})
	person := &testHarnessCaller{pid: 7, confirmed: true}
	agent, reply := testHarnessDaemonAgent(t, world.harnessTestWorld, methods, person,
		&HarnessAgentParams{Name: "budgeted", Model: harnessTestModel, RunBudgetUsd: "0.03"})
	capNanoUsd := uint64(30_000_000)
	if !reply.Created || reply.RunBudgetNanoUsd != capNanoUsd {
		t.Fatalf("the new agent: %+v", reply)
	}
	runId := agent.Run().Id()
	prompt := func(methods map[string]*DaemonMethod, agent HarnessAgent, text string) (string, string) {
		t.Helper()
		if err := agent.WaitForIdle(context.Background()); err != nil {
			t.Fatal(err)
		}
		log := harnessCollect(t, agent)
		answer := &HarnessPromptReply{}
		if err := person.call(methods[HarnessDaemonMethodPrompt], &HarnessPromptParams{Agent: agent.Id().String(), Text: text}, answer); err != nil ||
			answer.Disposition != HarnessPromptStarted {
			t.Fatalf("the prompt %q: %v, %+v", text, err, answer)
		}
		events := log.until(t, HarnessEventAgentSettled)
		if err := agent.WaitForIdle(context.Background()); err != nil {
			t.Fatal(err)
		}
		errorMessage := ""
		events[len(events)-1].Decode("errorMessage", &errorMessage)
		return harnessStopReason(events[len(events)-1]), errorMessage
	}
	world.router.script(harnessRunBudgetTextCall("one", harnessRunBudgetTestCharge), harnessRunBudgetTextCall("two", harnessRunBudgetTestCharge))
	for _, text := range []string{"first", "second"} {
		if stop, message := prompt(methods, agent, text); stop != HarnessStopEnded {
			t.Fatalf("a turn within the run budget stopped %q: %s", stop, message)
		}
	}
	spent := 2 * harnessRunBudgetTestCharge
	world.router.script(harnessRunBudgetTextCall("three", harnessRunBudgetTestCharge))
	stop, message := prompt(methods, agent, "third")
	if stop != HarnessStopError || !harnessRunBudgetRefusal(message) || len(world.router.made()) != 2 {
		t.Fatalf("the turn past the room: %q %s, %d requests", stop, message, len(world.router.made()))
	}
	if room := world.runBudgets.room(runId, capNanoUsd); room != capNanoUsd-spent || world.runBudgets.holds() != 0 {
		t.Fatalf("the run has %d left and %d holds", room, world.runBudgets.holds())
	}

	for _, usd := range []string{"1.00", "0.001", "-1", "free"} {
		if err := person.call(methods[HarnessDaemonMethodAgent], &HarnessAgentParams{Name: "budgeted", RunBudgetUsd: usd}, nil); !errors.Is(err, ErrHarnessRunBudgetInvalid) {
			t.Fatalf("run budget %q on the open agent: %v", usd, err)
		}
	}
	if _, same := testHarnessDaemonAgent(t, world.harnessTestWorld, methods, person,
		&HarnessAgentParams{Name: "budgeted", RunBudgetUsd: "0.03"}); same.Created || same.Agent != reply.Agent {
		t.Fatalf("the same run budget did not attach: %+v", same)
	}

	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return world.sessions, nil })
	restartedBudgets := world.runBudgets.reopen(t)
	harness, err := NewHarness(&HarnessArgs{Router: world.router, Journal: journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: registry, RunReader: harnessMeterRecordedNodes(t, world),
		RunBudgets: restartedBudgets})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	if agents, err := harness.Reopen(t.Context()); err != nil || len(agents) != 1 {
		t.Fatalf("reopened %d agents: %v", len(agents), err)
	}
	restarted := *world.harnessTestWorld
	restarted.harness = harness
	restartedMethods := newTestHarnessDaemonMethods(&restarted, map[int64]bool{})
	reopened, attached := testHarnessDaemonAgent(t, &restarted, restartedMethods, person, &HarnessAgentParams{Agent: reply.Agent})
	if attached.Created || attached.Run != reply.Run || attached.RunBudgetNanoUsd != capNanoUsd {
		t.Fatalf("the reopened agent: %+v", attached)
	}
	world.router.script(harnessRunBudgetTextCall("four", harnessRunBudgetTestCharge))
	stop, message = prompt(restartedMethods, reopened, "fourth")
	if stop != HarnessStopError || !harnessRunBudgetRefusal(message) || len(world.router.made()) != 2 {
		t.Fatalf("the reopened run past the room: %q %s, %d requests", stop, message, len(world.router.made()))
	}
	if room := restartedBudgets.room(runId, capNanoUsd); room != capNanoUsd-spent || restartedBudgets.holds() != 0 {
		t.Fatalf("after the restart the run has %d left and %d holds", room, restartedBudgets.holds())
	}
}
