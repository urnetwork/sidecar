//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Reads a run's nodes back as a daemon's restart does, each after alter.
type testPinsReader struct {
	harnessTestRunReader
	alter func(node *HarnessJournalNode) *HarnessJournalNode
}

func (self *testPinsReader) Nodes(ctx context.Context, runId Id) ([]*HarnessJournalNode, error) {
	nodes, err := self.harnessTestRunReader.Nodes(ctx, runId)
	if self.alter != nil {
		for i, node := range nodes {
			nodes[i] = self.alter(node)
		}
	}
	return nodes, err
}

// A node of the run's clock without the field, as a daemon that did not keep it wrote it.
func testDeadlineNodeWithout(t *testing.T, node *HarnessJournalNode, field string) *HarnessJournalNode {
	t.Helper()
	var kind string
	if node.Entry.Type() != HarnessPiEntryCustom || !node.Entry.object.decode("customType", &kind) || kind != harnessDeadlineEntry {
		return node
	}
	record := map[string]json.RawMessage{}
	if err := json.Unmarshal(node.Entry.Field("data"), &record); err != nil {
		t.Fatal(err)
	}
	delete(record, field)
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	parentId, _ := node.Entry.ParentId()
	altered := *node
	altered.Entry = NewHarnessPiCustomEntry(node.Entry.Id(), parentId, node.Entry.Timestamp(), kind, data)
	return &altered
}

// The daemon ends, and another opens the one run it held.
func testPinsRestart(t *testing.T, world *harnessTestWorld, tools map[string]*HarnessToolSpec, container HarnessContainer,
	alter func(node *HarnessJournalNode) *HarnessJournalNode) *harnessAgent {
	t.Helper()
	// what the plan and items reports hold back goes out first
	world.clock.Advance(time.Second)
	world.harness.Close()
	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), Container: container,
		OpenRuns: world.harness.openRuns, RunReader: &testPinsReader{harnessTestRunReader: harnessTestRunReader{journal: world.journal}, alter: alter}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	world.harness = restarted
	agents, err := restarted.Reopen(t.Context())
	if err != nil || len(agents) != 1 {
		t.Fatalf("reopened %d agents: %v", len(agents), err)
	}
	return agents[0].(*harnessAgent)
}

func testPinsPrompt(t *testing.T, agent *harnessAgent, text string) {
	t.Helper()
	harnessPromptIdle(t, agent, text)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// The run goes on without a new prompt of its person, as after an answer.
func testPinsWake(t *testing.T, world *harnessTestWorld, agent *harnessAgent) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(10*time.Second))
	defer cancel()
	world.router.script(harnessTextCall("Going on."))
	if err := agent.deliverLater(ctx, "The person answered: Text", true); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
}

func testPinsWrite(t *testing.T, agent *harnessAgent, name string, text string) {
	t.Helper()
	if _, err := agent.workspace.WriteFile(name, []byte(text)); err != nil {
		t.Fatal(err)
	}
	agent.amplifier.files[name] = true
}

// A daemon's restart leaves a run held to the tests it started with: one the agent changed is still a changed one. Where
// the run's record holds none, or could not hold them all, no check of the run counts as passed, and it says why.
func TestHarnessRestartKeepsTheOriginalTests(t *testing.T) {
	for _, each := range []struct {
		name   string
		limit  int
		alter  func(node *HarnessJournalNode) *HarnessJournalNode
		unread bool
	}{
		{name: "kept"},
		{name: "more than the record holds", limit: 8, unread: true},
		{name: "an older daemon's run", unread: true, alter: func(node *HarnessJournalNode) *HarnessJournalNode {
			return testDeadlineNodeWithout(t, node, "pins")
		}},
	} {
		settings := DefaultHarnessSettings()
		if each.limit != 0 {
			settings.Deadline.PinnedTestByteCount = each.limit
		}
		world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: newHarnessTestOpenRuns(), Settings: settings})
		agent := world.agent(t, nil).(*harnessAgent)
		if _, err := agent.workspace.WriteFile("base_test.go", []byte("package p")); err != nil {
			t.Fatal(err)
		}
		world.router.script(harnessTextCall("Started."))
		testPinsPrompt(t, agent, "Prepare the report.")

		agent = testPinsRestart(t, world, map[string]*HarnessToolSpec{}, nil, each.alter)
		testPinsWake(t, world, agent)
		testPinsWrite(t, agent, "out.json", "{}")
		if !agent.checkStepOutputs([]AgentWorkStep{{Id: "out", State: AgentWorkDone, Makes: []string{"out.json"}}}) || !agent.delivery.passed["out"] {
			t.Errorf("%s: a finished step does not count", each.name)
		}
		testPinsWrite(t, agent, "base_test.go", "package q")
		changed := agent.deliveryChecks(t.Context(), "Wrote out.json.")
		testPinsWrite(t, agent, "base_test.go", "package p")
		restored := agent.deliveryChecks(t.Context(), "Wrote out.json.")
		if each.unread {
			for _, checks := range []harnessOutcome{changed, restored} {
				if checks.status != "none" || checks.detail != harnessPinsUnread {
					t.Errorf("%s: the checks of a run without its originals came to %+v", each.name, checks)
				}
			}
		} else if changed.status != "failed" || !strings.Contains(changed.detail, "An original test changed") || restored.status != "passed" {
			t.Errorf("%s: the changed test came to %+v and the restored one to %+v", each.name, changed, restored)
		}

		// a new prompt of the person's pins what stands now
		world.router.script(harnessTextCall("Done."))
		testPinsPrompt(t, agent, "Now the summary.")
		testPinsWrite(t, agent, "out.json", "[]")
		if checks := agent.deliveryChecks(t.Context(), "Wrote out.json."); checks.status != "passed" {
			t.Errorf("%s: the next prompt's checks came to %+v", each.name, checks)
		}
	}
}

// The same in an enclave: the checkout's tree is the one the run started with, and so is the repository's own test
// command, whatever the agent made of the files that name it.
func TestHarnessRestartKeepsTheOriginalCheckout(t *testing.T) {
	container := &testDeadlineCheckout{tree: strings.Repeat("c", 40)}
	tools := map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
		harnessToolBash:   harnessToolSpecs[harnessToolBash],
	}
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: newHarnessTestOpenRuns(), Container: container})
	agent := world.agent(t, nil).(*harnessAgent)
	agent.enclaveDir, agent.repositoryTest = harnessAttemptSource, "make test"
	world.router.script(harnessTextCall("Started."))
	testPinsPrompt(t, agent, "Prepare the report.")
	pinned := *agent.delivery.checkout

	agent = testPinsRestart(t, world, tools, container, nil)
	if c := agent.delivery.checkout; c == nil || *c != pinned || agent.enclaveDir != harnessAttemptSource || agent.repositoryTest != "make test" {
		t.Fatalf("the reopened run is held to %+v in %q with %q, want %+v", c, agent.enclaveDir, agent.repositoryTest, pinned)
	}
	testPinsWake(t, world, agent)
	agent.amplifier.commands[[32]byte{1}] = true
	if checks := agent.deliveryChecks(t.Context(), ""); checks.status != "passed" {
		t.Fatalf("the reopened run's work came to %+v", checks)
	}
	container.changedTest, container.originalFails = true, true
	if checks := agent.deliveryChecks(t.Context(), ""); checks.status != "failed" || !strings.Contains(checks.detail, "The original tests fail") {
		t.Fatalf("the reopened run's changed test came to %+v", checks)
	}

	// without the pins no check passes, at the run's end as little as at a delivery
	agent = testPinsRestart(t, world, tools, container, func(node *HarnessJournalNode) *HarnessJournalNode { return testDeadlineNodeWithout(t, node, "pins") })
	agent.enclaveDir, agent.repositoryTest = harnessAttemptSource, "make test"
	testPinsWake(t, world, agent)
	agent.amplifier.commands[[32]byte{1}] = true
	message := NewHarnessPiUserMessage("Done.", nil, world.clock.Now().UnixMilli())
	if _, end := agent.verifyAnswer(t.Context(), nil, message, nil); end != nil || agent.amplifier.checks.status != "none" || agent.amplifier.checks.detail != harnessPinsUnread {
		t.Fatalf("the end of a run without its original checkout came to %+v, %+v", agent.amplifier.checks, end)
	}
}

// A run that a message starts, with no prompt of its person before it, is held to the tests that stood then.
func TestHarnessRunStartedByAMessagePinsItsTests(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	if _, err := agent.workspace.WriteFile("base_test.go", []byte("package p")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		testPinsWake(t, world, agent)
		testPinsWrite(t, agent, "base_test.go", "package q")
		if checks := agent.deliveryChecks(t.Context(), "Wrote base_test.go."); checks.status != "failed" || !strings.Contains(checks.detail, "An original test changed") {
			t.Fatalf("the changed test came to %+v", checks)
		}
	}
}

// A restart lifts no wait for the person's Go: the reopened run still writes nothing, and once Go was given it waits for
// none.
func TestHarnessRestartKeepsThePlansWaitForGo(t *testing.T) {
	const plan = `{"goal":"Go","done":"Report saved","deadline":"in an hour","first_pass":["files"],"steps":[{"id":"files","title":"Create the report","state":"doing"}]}`
	tools := map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], "write": harnessToolSpecs["write"]}
	for _, choice := range []string{"Stop", "Go"} {
		store := newTestAgentsStore()
		world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: &harnessStoreOpenRuns{store: func() (SidecarStore, error) { return store, nil }}})
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		agent := world.agent(t, &HarnessAgentSpec{Name: "planner"}).(*harnessAgent)
		t.Cleanup(world.harness.UiBroker().AttachPerson(agent.run.Id()))
		log := harnessCollect(t, agent)
		world.router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan}), harnessTextCall("Ready."), harnessTextCall("Ready."))
		if err := agent.Prompt(t.Context(), "/plan Make a report", nil); err != nil {
			t.Fatal(err)
		}
		events := log.until(t, HarnessEventUiRequest)
		if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: events[len(events)-1].UiRequest().Id, Value: &choice}); err != nil {
			t.Fatal(err)
		}
		log.until(t, HarnessEventAgentSettled)
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		held := agent.planning

		reopened := testPinsRestart(t, world, tools, nil, nil)
		if reopened.planning.required != (choice == "Stop") || reopened.planning.required != held.required || reopened.planning.revision != held.revision {
			t.Errorf("after %s the reopened run's plan waits as %+v, want %+v", choice, reopened.planning, held)
		}
	}
}

// The mentor's consults and their cost are the run's, over a restart too: its cap does not start again.
func TestHarnessRestartCountsTheMentorsConsults(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh))
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{OpenRuns: newHarnessTestOpenRuns()})
	agent := world.agent(t, &HarnessAgentSpec{Mentor: "engy-mentor-high"}).(*harnessAgent)
	router.script(harnessTextCall("Finished."), harnessTextCall("PASS"))
	testPinsPrompt(t, agent, "Plan the week.")
	consults, cost := agent.mentor.consults, agent.mentor.chargeNanoUsd
	reopened := testPinsRestart(t, world, map[string]*HarnessToolSpec{}, nil, nil)
	if consults != 1 || cost == 0 || reopened.mentor.consults != consults || reopened.mentor.chargeNanoUsd != cost {
		t.Fatalf("the reopened run has spent %d consults and %d, want %d and %d", reopened.mentor.consults, reopened.mentor.chargeNanoUsd, consults, cost)
	}
}
