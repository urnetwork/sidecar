//go:build !ios_extension && !sidecar_http && !js

// A harness has sessions, and a session has one or more agents (DESIGN-UI.md, Bot): the agent that leads it and the
// helpers that one starts. What counts or lists sessions reads here who leads.

package sidecar

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A helper stands in the session of the agent that leads, also a helper's own helper, once the leading one closed, and
// after a restart. A connected harness's subagent stands in that harness's session, which is none of these.
func TestHarnessHelpersStandInTheirSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(time.Minute))
	defer cancel()
	openRuns := newHarnessTestOpenRuns()
	router := newHarnessScriptedRouter(t)
	world := newHarnessLaunchTestWorld(t, router, &HarnessArgs{OpenRuns: openRuns})
	// an answer wakes the agent that launched its writer, whose own call may come before the next child's: each is answered
	answerAll := func(scripted Id) {
		router.stateLock.Lock()
		defer router.stateLock.Unlock()
		router.scriptedId = scripted
	}
	answerAll(NewId())
	launch := func(name string, above ...HarnessAgent) HarnessAgent {
		t.Helper()
		child, err := world.harness.Launch(ctx, above[0].Id(), &HarnessLaunchSpec{Name: name, Model: harnessTestModel, Instructions: "help"})
		if err != nil {
			t.Fatal(err)
		}
		// from the child up, as each one's end wakes the next
		for _, agent := range append([]HarnessAgent{child}, above...) {
			if err := agent.WaitForIdle(ctx); err != nil {
				t.Fatal(err)
			}
		}
		return child
	}
	lead := world.agent(t, &HarnessAgentSpec{Name: "lead"})
	helper := launch("helper", lead)
	below := launch("below", helper, lead)
	other := world.agent(t, &HarnessAgentSpec{Name: "other"})
	askerRunId := NewId()
	// nobody else has a call to make now. A subagent closes with its answer, so it is still at it below
	answerAll(Id{})
	router.script(&harnessScriptedCall{events: harnessTextCall("the summary").events, release: make(chan struct{})})
	subagent, err := world.harness.StartSubagent(ctx, &HarnessSubagentStart{Asker: &RunAsker{Harness: "claude", RunId: &askerRunId, Depth: 1},
		Model: harnessTestModel, Task: "summarize"})
	if err != nil {
		t.Fatal(err)
	}
	for request := harnessLaunchRequest(t, router); request.AgentId == nil || *request.AgentId != subagent.agent.Id(); {
		request = harnessLaunchRequest(t, router)
	}

	check := func(when string, harness *Harness, agentCount int) {
		t.Helper()
		states := harness.AgentStates(ctx)
		if len(states) != agentCount || HarnessSessionCount(states) != 2 {
			t.Fatalf("%s: %d agents in %d sessions, want %d in 2", when, len(states), HarnessSessionCount(states), agentCount)
		}
		for _, state := range states {
			session, elsewhere := "", false
			switch state.Agent {
			case helper.Id().String(), below.Id().String():
				session = lead.Id().String()
			case subagent.agent.Id().String():
				elsewhere = true
			}
			if state.Session != session || state.SessionElsewhere != elsewhere {
				t.Errorf("%s: %s is of the session %q, elsewhere %t", when, state.Name, state.Session, state.SessionElsewhere)
			}
		}
	}
	check("all open", world.harness, 5)

	restarted, err := NewHarness(&HarnessArgs{Router: router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: harnessAgentTestSpecs(), TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: world.journal}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	if reopened, err := restarted.Reopen(ctx); err != nil || len(reopened) != 5 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	check("after a restart", restarted, 5)

	lead.Close()
	check("the leading one closed", world.harness, 4)
	if again, ok := restarted.agentOf(below.Id()); !ok || again.helperOf != helper.Run().Id() {
		t.Error("the helper's helper came back without the run that started it")
	}
	if other.Run().Id() == lead.Run().Id() {
		t.Error("two sessions share a run")
	}
}

// The record names in a helper's run the run that started it, and in a leading agent's run none.
func TestHarnessHelperRunNamesItsSession(t *testing.T) {
	ctx := context.Background()
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh))
	world := newHarnessRecordTestWorld(t, router, harnessAgentTestSpecs())
	lead := world.agent(t, &HarnessAgentSpec{Name: "lead"})
	router.script(harnessTextCall("asked"))
	if err := lead.Prompt(ctx, "Look into it", nil); err != nil {
		t.Fatal(err)
	}
	harnessLaunchRequest(t, router)
	if err := lead.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	router.script(harnessTextCall("helped"))
	helper, err := world.harness.Launch(ctx, lead.Id(), &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel, Instructions: "help"})
	if err != nil {
		t.Fatal(err)
	}
	harnessLaunchRequest(t, router)
	if err := helper.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	named := map[Id]string{}
	contexts, _ := world.record.ofKind(RecordKindContext)
	for _, draft := range contexts {
		named[*draft.RunId] = string(harnessRecordBody(t, draft, &protocol.ContextBody{}).GetHelperOfRunId())
	}
	if of, ok := named[helper.Run().Id()]; !ok || of != string(lead.Run().Id().Bytes()) {
		t.Errorf("the helper's run names %x, in the record %t", of, ok)
	}
	if of, ok := named[lead.Run().Id()]; !ok || of != "" {
		t.Errorf("the leading run names %x, in the record %t", of, ok)
	}
}
