//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What a restart leaves a run held to (harness_deadline_pins.go).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Reads a run's nodes back as a daemon's restart does, each after alter.
type testPinsReader struct {
	harnessTestRunReader
	alter func(node *HarnessJournalNode) *HarnessJournalNode
}

// The nodes, each as alter leaves it.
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

// Gives the agent a prompt and waits until the turn is over.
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

// Writes a file in the agent's workspace, as one of the files its amplifier counts as touched.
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
			graded := agent.withGrade(t.Context(), restored, &harnessGrade{verdict: harnessOutcome{status: "passed", detail: "Every criterion is met."}})
			if graded.status != "none" || graded.detail != harnessPinsUnread {
				t.Errorf("%s: a good grade made the checks %+v", each.name, graded)
			}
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

// A restart lifts no wait for the person's Go: the reopened run waits as it did, and a write it makes when something other
// than its person wakes it is refused. Once Go was given it waits for none, and writes.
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
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		log = harnessCollect(t, reopened)
		turns := []func() error{func() error { return reopened.Prompt(t.Context(), "Go on with it.", nil) }}
		if choice == "Stop" {
			turns = append(turns, func() error { return reopened.deliverLater(t.Context(), "The job is over.", true) })
		}
		for i, turn := range turns {
			world.router.leave()
			if choice == "Go" {
				// each prompt's first change waits for its plan, which waits for nobody now
				world.router.script(harnessToolsCall([3]string{"plan-again", AgentToolWorkPlan, plan}))
			}
			world.router.script(harnessToolsCall([3]string{fmt.Sprintf("write-%d", i), "write", `{"path":"report.txt","content":"written"}`}), harnessTextCall("Ready."), harnessTextCall("Ready."))
			if err := turn(); err != nil {
				t.Fatal(err)
			}
			result := harnessToolResultOf(t, log.until(t, HarnessEventAgentSettled), fmt.Sprintf("write-%d", i))
			if err := reopened.WaitForIdle(t.Context()); err != nil {
				t.Fatal(err)
			}
			data, _, err := reopened.workspace.ReadFile("report.txt", 128)
			if choice == "Go" && (err != nil || string(data) != "written") {
				t.Errorf("after Go the reopened run wrote %q, %v: %s", data, err, result.Text())
			}
			if choice == "Stop" && (!errors.Is(err, fs.ErrNotExist) || !result.IsError() || !strings.Contains(result.Text(), errHarnessPlanning.Error())) {
				t.Errorf("without Go turn %d of the reopened run wrote %q, %v: %s", i, data, err, result.Text())
			}
		}
	}
}

// A wait for Go that the open run's record can't take never begins, since a restart would lift it: the prompt ends before
// it is in the journal, and says why. Where it can, the wait is there before the prompt is, so a daemon that ends in
// between forgets neither. A plan the person sent back ends its prompt the same way, still waiting.
func TestHarnessPlansWaitIsRecordedBeforeItsPrompt(t *testing.T) {
	store, away := newTestAgentsStore(), false
	open := &harnessStoreOpenRuns{store: func() (SidecarStore, error) {
		if away {
			return nil, ErrSidecarStoreFailed
		}
		return store, nil
	}}
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: open})
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"}).(*harnessAgent)
	log := harnessCollect(t, agent)
	prompts, waiting := 0, false
	world.journal.gate = func(node *HarnessJournalNode) error {
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleUser && strings.Contains(message.Text(), "Make a report") {
			run, err := readHarnessOpenRun(store, harnessOpenRunName(node.RunId))
			if err != nil {
				return err
			}
			prompts, waiting = prompts+1, run.Planning != nil
		}
		return nil
	}

	away = true
	if err := agent.Prompt(t.Context(), "/plan Make a report", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventAgentSettled)
	message := ""
	events[len(events)-1].Decode("errorMessage", &message)
	if harnessStopReason(events[len(events)-1]) != HarnessStopError || !strings.Contains(message, errHarnessPlanUnrecorded.Error()) {
		t.Errorf("a plan whose wait was not recorded ended %q, %q", harnessStopReason(events[len(events)-1]), message)
	}
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if prompts != 0 || len(world.router.made()) != 0 {
		t.Errorf("a plan whose wait was not recorded was journaled %d times and made %d calls", prompts, len(world.router.made()))
	}

	away = false
	world.router.script(harnessTextCall("Ready."), harnessTextCall("Ready."))
	testPinsPrompt(t, agent, "/plan Make a report")
	if prompts != 1 || !waiting {
		t.Errorf("the prompt was journaled %d times, its wait recorded: %t", prompts, waiting)
	}

	away = true
	messages := []*HarnessPiMessage{}
	if err := agent.beginPlan(t.Context(), &messages); !errors.Is(err, errHarnessPlanUnrecorded) || !errors.Is(err, ErrSidecarStoreFailed) || !agent.planning.required || len(messages) != 0 {
		t.Errorf("a plan sent back came to %v with %d messages, waiting: %t", err, len(messages), agent.planning.required)
	}
}

// The run's nodes as a reader of its record restores them, the strings the journal set apart put back.
func testPinsRecordedNodes(t *testing.T, world *harnessRecordTestWorld) harnessMeterTestReader {
	t.Helper()
	blobs, _ := world.record.ofKind(RecordKindSessionBlob)
	content := map[string][]byte{}
	for _, draft := range blobs {
		body := harnessRecordBody(t, draft, &protocol.SessionBlobBody{})
		piece, err := io.ReadAll(io.NewSectionReader(draft.BodyContent, 0, draft.BodyContent.Size()))
		if err != nil {
			t.Fatal(err)
		}
		content[string(body.GetPartSha256())] = append(content[string(body.GetPartSha256())], piece...)
	}
	entries, refs := world.record.ofKind(RecordKindSessionEntry)
	nodes := harnessMeterTestReader{}
	for i, draft := range entries {
		body := harnessRecordBody(t, draft, &protocol.SessionEntryBody{})
		parts := map[string][]byte{}
		for _, part := range body.GetParts() {
			parts[part.GetPointer()] = content[string(part.GetSha256())]
		}
		item, err := SessionItemRestore(body.GetItem(), body.GetParts(), parts)
		if err != nil {
			t.Fatal(err)
		}
		entry := &HarnessPiEntry{}
		if err := json.Unmarshal(item, entry); err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, &HarnessJournalNode{RunId: *draft.RunId, AgentId: *draft.AgentId, Entry: entry,
			Marks: HarnessMark(body.GetMarks()), recordSequence: refs[i].Seq})
	}
	return nodes
}

// The device's own journal takes the tests of a project of any size, whatever they are named, and all of them read back at
// the restart. It keeps an item past 16 KiB only by setting its largest strings apart, and its secret rules mark a digest
// beside a name such as auth_test.go, in base64 too. A name that is itself a secret loses the run its pins.
func TestHarnessRestartReadsTheTestsOfARealProject(t *testing.T) {
	token, _, _ := expandRedactTestText(t, "ghp_{alnum:36}", 12)
	for _, count := range []int{0, 1, 40, 600, -1} {
		world := newHarnessRecordTestWorld(t, nil, nil)
		open := newHarnessTestOpenRuns()
		world.harness.openRuns = open
		agent := world.agent(t, nil).(*harnessAgent)
		for i := range count {
			if _, err := agent.workspace.WriteFile(fmt.Sprintf("api_key_password_%03d_test.go", i), fmt.Appendf(nil, "package p%d", i)); err != nil {
				t.Fatal(err)
			}
		}
		if count < 0 {
			if _, err := agent.workspace.WriteFile(token+"/base_test.go", []byte("package p")); err != nil {
				t.Fatal(err)
			}
		}
		log := harnessCollect(t, agent)
		for _, text := range []string{"Prepare the report.", "Now the summary."} {
			world.router.leave()
			world.router.script(harnessTextCall("Ready."))
			harnessPromptIdle(t, agent, text)
			events := log.until(t, HarnessEventAgentSettled)
			if end := events[len(events)-1]; harnessStopReason(end) != HarnessStopEnded {
				message := ""
				end.Decode("errorMessage", &message)
				t.Fatalf("%d tests: %q ended %q: %s", count, text, harnessStopReason(end), message)
			}
		}
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		// the second prompt pinned the same tests, which the journal holds already
		if blobs, _ := world.record.ofKind(RecordKindSessionBlob); 2 < len(blobs) || count == 600 && len(blobs) == 0 {
			t.Errorf("%d tests: the journal holds them apart %d times", count, len(blobs))
		}
		pinned := maps.Clone(agent.delivery.protected)
		world.clock.Advance(time.Second)
		world.harness.Close()
		restarted, err := NewHarness(&HarnessArgs{Router: world.router, Skill: world.skill, Runs: world.runs, Clock: world.clock,
			Journal: newHarnessSessionJournal(func() (harnessSessionStore, error) { return world.sessions, nil }),
			Tools:   map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
			OpenRuns: open, RunReader: testPinsRecordedNodes(t, world)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(restarted.Close)
		agents, err := restarted.Reopen(t.Context())
		if err != nil || len(agents) != 1 {
			t.Fatalf("%d tests: reopened %d agents: %v", count, len(agents), err)
		}
		d := agents[0].(*harnessAgent).delivery
		if count < 0 {
			if !d.unread || len(d.protected) != 0 || len(pinned) != 1 {
				t.Errorf("the reopened run is held to %d tests of %d whose name is a secret, unread: %t", len(d.protected), len(pinned), d.unread)
			}
			for _, node := range testPinsRecordedNodes(t, world) {
				if data, err := json.Marshal(node.Entry); err != nil || strings.Contains(string(data), token) {
					t.Errorf("the journal holds the secret, %v: %s", err, data)
				}
			}
			continue
		}
		if d.unread || len(pinned) != count || !maps.Equal(d.protected, pinned) {
			t.Fatalf("the reopened run is held to %d tests of %d, unread: %t", len(d.protected), len(pinned), d.unread)
		}
	}
}

// A device that can't seal now takes no string set apart, and the prompt goes on all the same: the run is held to its
// tests until the daemon restarts, and without them after that.
func TestHarnessPromptGoesOnWhereItsTestsAreNotRecorded(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: newHarnessTestOpenRuns()})
	world.journal.gate = func(node *HarnessJournalNode) error {
		var record harnessRecordedDeadline
		if json.Unmarshal(node.Entry.Field("data"), &record) == nil && record.Pins != nil && record.Pins.Tests != nil {
			return ErrSessionJournalSpooled
		}
		return nil
	}
	agent := world.agent(t, nil).(*harnessAgent)
	if _, err := agent.workspace.WriteFile("base_test.go", []byte("package p")); err != nil {
		t.Fatal(err)
	}
	world.router.script(harnessTextCall("Started."))
	testPinsPrompt(t, agent, "Prepare the report.")
	if len(world.router.made()) != 1 {
		t.Fatalf("the prompt made %d calls", len(world.router.made()))
	}
	testPinsWrite(t, agent, "base_test.go", "package q")
	if checks := agent.deliveryChecks(t.Context(), "Wrote base_test.go."); checks.status != "failed" || !strings.Contains(checks.detail, "An original test changed") {
		t.Errorf("the changed test came to %+v", checks)
	}
	if agent = testPinsRestart(t, world, map[string]*HarnessToolSpec{}, nil, nil); !agent.delivery.unread {
		t.Errorf("the reopened run is held to %v", slices.Collect(maps.Keys(agent.delivery.protected)))
	}
}

// The pins are of the prompt whose clock they are on. One that an older daemon started since says nothing of what it
// pinned, so the pins of the prompt before it don't stand for it. An answer's clock goes on with them.
func TestHarnessRestartTakesNoPinsOfAnEarlierPrompt(t *testing.T) {
	for _, older := range []bool{false, true} {
		world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: newHarnessTestOpenRuns()})
		agent := world.agent(t, nil).(*harnessAgent)
		if _, err := agent.workspace.WriteFile("base_test.go", []byte("package p")); err != nil {
			t.Fatal(err)
		}
		world.router.script(harnessTextCall("Started."))
		testPinsPrompt(t, agent, "Prepare the report.")
		started, pinned := agent.deadline.current, maps.Clone(agent.delivery.protected)
		var alter func(node *HarnessJournalNode) *HarnessJournalNode
		if older {
			world.clock.Advance(time.Second)
			world.router.script(harnessTextCall("Done."))
			testPinsPrompt(t, agent, "Now the summary.")
			alter = func(node *HarnessJournalNode) *HarnessJournalNode {
				var record harnessRecordedDeadline
				if json.Unmarshal(node.Entry.Field("data"), &record) != nil || record.Requested.Equal(started.Requested) {
					return node
				}
				return testDeadlineNodeWithout(t, node, "pins")
			}
		} else {
			// long after its time was up
			world.clock.Advance(48 * time.Hour)
			agent.startDeadline(&harnessInput{requested: world.clock.Now(), wake: true, person: true})
			if err := agent.journalDeadlines(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if agent.deadline.current.Requested.Equal(started.Requested) {
			t.Fatalf("older %t: the run has no new clock", older)
		}
		agent = testPinsRestart(t, world, map[string]*HarnessToolSpec{}, nil, alter)
		if d := agent.delivery; d.unread != older || !older && !maps.Equal(d.protected, pinned) {
			t.Errorf("older %t: the reopened run is held to %v, unread: %t", older, slices.Collect(maps.Keys(d.protected)), d.unread)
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
