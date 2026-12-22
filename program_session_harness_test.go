//go:build !ios_extension && !sidecar_http && !js

// PROG-M13-03 in the Harness (DESIGN-COMPUTE §29.4, §29.5; QD-1647): a new session's prompt program drawn at its
// first agent's start, named and recorded at its first prompt and never again; later prompts, steers and follow-ups
// staying in it; a launched child taking its parent's program and no other; the program on each run's first node
// alone; a reopened run keeping it; and a Harness that records no programs drawing none.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A HarnessPrograms that keeps each record it is asked for, answering the errors a test queues, then nil.
type testHarnessPrograms struct {
	stateLock sync.Mutex
	starts    []*ProgramPromptStart
	errs      []error
	names     []string
}

// The first line that is not blank, as ProgramSession names one with nothing to redact.
func (self *testHarnessPrograms) PromptProgramName(text string, fallback string) string {
	self.stateLock.Lock()
	self.names = append(self.names, text)
	self.stateLock.Unlock()
	for line := range strings.SplitSeq(text, "\n") {
		if name := programPromptLine(line, DefaultProgramSettings()); name != "" {
			return name
		}
	}
	return programPromptLine(fallback, DefaultProgramSettings())
}

// Keep the input text separate from the derived display name in this capture fixture.
func (self *testHarnessPrograms) CapturePromptProgram(text string, fallback string) (*ProgramPromptStart, error) {
	return &ProgramPromptStart{Name: self.PromptProgramName(text, fallback), startingPrompt: text}, nil
}

func (self *testHarnessPrograms) RecordPromptProgram(ctx context.Context, start *ProgramPromptStart) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := *start
	self.starts = append(self.starts, &copied)
	if 0 < len(self.errs) {
		err := self.errs[0]
		self.errs = self.errs[1:]
		return err
	}
	return nil
}

// The records asked so far.
func (self *testHarnessPrograms) asked() []*ProgramPromptStart {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*ProgramPromptStart{}, self.starts...)
}

// The nodes the test journal holds of run, in the order they were journaled.
func testProgramRunNodes(world *harnessTestWorld, runId Id) []*HarnessJournalNode {
	journal := world.journal
	journal.stateLock.Lock()
	defer journal.stateLock.Unlock()
	nodes := []*HarnessJournalNode{}
	for _, id := range journal.order {
		if node := journal.runNodes[runId][id]; node != nil {
			nodes = append(nodes, node)
		}
	}
	return nodes
}

// The last registration the test skill took for the name asked, nil for none.
func testProgramRegistrationOf(world *harnessTestWorld, name string) *HarnessAgentRegistration {
	world.skill.stateLock.Lock()
	defer world.skill.stateLock.Unlock()
	var found *HarnessAgentRegistration
	for _, registration := range world.skill.registrations {
		if registration.Name == name {
			found = registration
		}
	}
	return found
}

// Fails t unless the first node of run names program and no other node names any.
func testProgramRootOnly(t *testing.T, world *harnessTestWorld, runId Id, program *Id) {
	t.Helper()
	nodes := testProgramRunNodes(world, runId)
	if len(nodes) == 0 {
		t.Fatalf("run %s journaled nothing", runId)
	}
	for i, node := range nodes {
		switch {
		case i == 0 && program == nil && node.ProgramId != nil:
			t.Fatalf("run %s's root names program %s, which it has none of", runId, node.ProgramId)
		case i == 0 && program != nil && (node.ProgramId == nil || *node.ProgramId != *program):
			t.Fatalf("run %s's root names program %v, not %s", runId, node.ProgramId, program)
		case 0 < i && node.ProgramId != nil:
			t.Fatalf("run %s's node %d (%s) names a program", runId, i, node.Entry.Type())
		}
	}
}

// Prompts agent as the person and waits for its run to settle.
func testProgramPrompt(t *testing.T, agent HarnessAgent, text string) {
	t.Helper()
	if err := agent.Prompt(context.Background(), text, nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// Each later prompt, steer and follow-up of a session stays in its program: the first prompt names and records it,
// no later one records anything, and a new session starts another program.
func TestLaterPromptsStayInTheSession(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	programs := &testHarnessPrograms{}
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Programs: programs})
	agent := world.agent(t, &HarnessAgentSpec{Name: "lead", Instructions: "Keep the release notes short."})
	program := agent.(*harnessAgent).spec.Program
	if program == nil || *program == (Id{}) {
		t.Fatal("a new session's first agent took no program")
	}
	// the second prompt's run takes a call of its own for the queued steer and another for the follow-up; a call no
	// script answers is retried on the fake clock, which never moves, so each is scripted
	router.script(harnessTextCall("Drafted."), harnessTextCall("Shortened."), harnessTextCall("Steered."),
		harnessTextCall("Followed up."))
	testProgramPrompt(t, agent, "Draft the release notes\nfor version 3.2")
	asked := programs.asked()
	if len(asked) != 1 || asked[0].ProgramId != *program || asked[0].RunId != agent.Run().Id() ||
		asked[0].Name != "Draft the release notes" || !asked[0].Trusted {
		t.Fatalf("the first prompt asked %+v", asked)
	}
	entry := asked[0].Entry
	if entry.Name != "lead" || entry.Model != harnessTestModel || entry.Profile != HarnessProfileLocal ||
		entry.Instructions != "Keep the release notes short." || entry.Parent != nil || entry.Program != nil || entry.MaxTurnCount != 0 {
		t.Fatalf("the entry agent's spec: %+v", entry)
	}
	agent.Steer("Use bullet points.")
	agent.FollowUp("Then list the authors.")
	testProgramPrompt(t, agent, "Shorten it to five lines")
	if asked := programs.asked(); len(asked) != 1 {
		t.Fatalf("later prompts asked %d records in all", len(asked))
	}
	if made := router.made(); len(made) != 4 {
		t.Fatalf("the session made %d calls, not one per prompt, steer and follow-up", len(made))
	}
	testProgramRootOnly(t, world, agent.Run().Id(), program)

	other := world.agent(t, &HarnessAgentSpec{Name: "second"})
	otherProgram := other.(*harnessAgent).spec.Program
	if otherProgram == nil || *otherProgram == *program {
		t.Fatalf("a new session took program %v, its own or none", otherProgram)
	}
	router.script(harnessTextCall("Started."))
	testProgramPrompt(t, other, "Plan the migration")
	if asked := programs.asked(); len(asked) != 2 || asked[1].ProgramId != *otherProgram || asked[1].Name != "Plan the migration" {
		t.Fatalf("the new session asked %+v", asked)
	}
}

// A child launched by agent_launch or Harness.Launch takes its parent's program: its root, a link back to the parent,
// names it, and its own first prompt records nothing. A start naming another program for a child is refused, and a
// Harness that records no programs draws none.
func TestChildTakesParentsProgram(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	programs := &testHarnessPrograms{}
	world := newHarnessLaunchTestWorld(t, router, &HarnessArgs{Programs: programs})
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead"})
	program := parent.(*harnessAgent).spec.Program
	requestFor := func(agent HarnessAgent) *InferRequest {
		t.Helper()
		request := harnessLaunchRequest(t, router)
		if request.AgentId == nil || *request.AgentId != agent.Id() || request.RunId == nil || *request.RunId != agent.Run().Id() {
			t.Fatalf("expected a request from %s on its own run", agent.Name())
		}
		return request
	}
	router.script(harnessTextCall("Started."))
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	if err := parent.Prompt(ctx, "Plan the release", nil); err != nil {
		t.Fatal(err)
	}
	if err := parent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	requestFor(parent)

	// Keep both children in flight before either answer can wake the parent
	// and consume the other child's scripted reply.
	holdAnswer := func(answer string) func(HarnessAgent) {
		call := harnessTextCall(answer)
		call.release = make(chan struct{})
		release := sync.OnceFunc(func() { close(call.release) })
		t.Cleanup(release)
		router.script(call)
		return func(child HarnessAgent) {
			t.Helper()
			router.script(harnessTextCall("Received."))
			release()
			harnessAwaitFamily(t, child, parent)
			wake := requestFor(parent)
			payload, err := harnessJsonOf(&harnessAgentOut{Agent: child.Id().String(), Name: child.Name(), Status: "settled",
				StopReason: HarnessStopEnded, Message: answer})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(wake.Messages, func(message *InferMessage) bool {
				return message.Role == InferRoleUser && message.Text() == "Child answer\n"+payload
			}) {
				t.Fatalf("the parent did not receive %s's answer", child.Name())
			}
		}
	}
	finishHelper := holdAnswer("Helper done.")
	result, err := harnessAgentToolCall(t, world, parent, HarnessToolAgentLaunch,
		`{"name":"helper","model":"`+harnessTestModel+`","instructions":"Find the failing test."}`)
	if err != nil {
		t.Fatal(err)
	}
	helper, ok := world.harness.Agent(mustParseId(t, harnessAgentTestOut(t, result).Agent))
	if !ok {
		t.Fatal("agent_launch's child is not open")
	}
	requestFor(helper)
	finishChecker := holdAnswer("Checker done.")
	checker, err := world.harness.Launch(t.Context(), parent.Id(), &HarnessLaunchSpec{
		Name: "checker", Model: harnessTestModel, Instructions: "Check the notes.",
	})
	if err != nil {
		t.Fatal(err)
	}
	requestFor(checker)
	if !helper.Running() || !checker.Running() {
		t.Fatal("both children must be running before either replies")
	}
	finishHelper(helper)
	finishChecker(checker)
	router.stateLock.Lock()
	requests, unused := len(router.requests), len(router.calls)
	router.stateLock.Unlock()
	if requests != 5 || unused != 0 {
		t.Fatalf("expected one prompt, two child calls and two parent wakes, got %d requests and %d unused replies", requests, unused)
	}
	for _, child := range []HarnessAgent{helper, checker} {
		childProgram := child.(*harnessAgent).spec.Program
		if childProgram == nil || *childProgram != *program {
			t.Fatalf("%s took program %v, not its parent's %s", child.Name(), childProgram, program)
		}
		nodes := testProgramRunNodes(world, child.Run().Id())
		if link := nodes[0].Entry.Link(); link == nil || link.To != HarnessPiLinkParent || link.RunId != parent.Run().Id() {
			t.Fatalf("%s's root is no link back to its parent", child.Name())
		}
		testProgramRootOnly(t, world, child.Run().Id(), program)
		if registration := testProgramRegistrationOf(world, child.Name()); registration == nil || registration.Program == nil ||
			*registration.Program != *program {
			t.Fatalf("%s registered with program %v", child.Name(), registration)
		}
	}
	if asked := programs.asked(); len(asked) != 1 {
		t.Fatalf("the launches asked %d records in all", len(asked))
	}
	testProgramRootOnly(t, world, parent.Run().Id(), program)

	// a child is never started in a program other than its parent's, nor in none
	inner := parent.(*harnessAgent)
	other := NewId()
	for _, asked := range []*Id{&other, nil} {
		_, err := world.harness.startAgent(context.Background(), &HarnessAgentSpec{Name: "stray", Model: harnessTestModel,
			Parent: &inner.id, Program: asked}, &harnessAgentStart{parent: inner, depth: 2})
		if !errors.Is(err, ErrHarnessSpecInvalid) {
			t.Fatalf("a child naming program %v: %v", asked, err)
		}
	}

	// a Harness that records no programs draws none, for a session or its children
	plain := newHarnessLaunchTestWorld(t, router, nil)
	root := plain.agent(t, &HarnessAgentSpec{Name: "plain"})
	child, err := plain.harness.Launch(context.Background(), root.Id(), &HarnessLaunchSpec{Name: "plain-child", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	if root.(*harnessAgent).spec.Program != nil || child.(*harnessAgent).spec.Program != nil {
		t.Fatal("a Harness that records no programs drew one")
	}
	testProgramRootOnly(t, plain, root.Run().Id(), nil)
	testProgramRootOnly(t, plain, child.Run().Id(), nil)
}

// The program rides each run's first node alone (§24.4): a root agent's system message, a child's link back to its
// parent, and a continuation's first node where its caller copied the continued run's program; a continuation given
// none draws none, and a run of an existing program records no prompt program.
func TestRootEntryNamesProgram(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	programs := &testHarnessPrograms{}
	world := newHarnessLaunchTestWorld(t, router, &HarnessArgs{Programs: programs})
	lead := world.agent(t, &HarnessAgentSpec{Name: "lead"})
	program := lead.(*harnessAgent).spec.Program
	nodes := testProgramRunNodes(world, lead.Run().Id())
	if message := nodes[0].Entry.Message(); message == nil || message.Role() != HarnessPiRoleSystem {
		t.Fatal("the root agent's first node is not its system message")
	}
	testProgramRootOnly(t, world, lead.Run().Id(), program)

	// a run of an existing program names it, and its first prompt records no new prompt program
	existing := NewId()
	run := world.agent(t, &HarnessAgentSpec{Name: "scheduled", Program: &existing})
	router.script(harnessTextCall("Ran."))
	testProgramPrompt(t, run, "Run the nightly report")
	testProgramRootOnly(t, world, run.Run().Id(), &existing)
	// the run's own file names both, by which a program's history export finds its runs (QD-2057)
	if file, err := world.runs.Get(run.Run().Id()); err != nil || file.Program == nil || *file.Program != existing || file.AgentName != "scheduled" {
		t.Fatalf("the run's file: %+v %v", file, err)
	}
	if asked := programs.asked(); len(asked) != 0 {
		t.Fatalf("a run of an existing program recorded %+v", asked)
	}
	zero := Id{}
	if _, err := world.harness.NewAgent(context.Background(), &HarnessAgentSpec{Model: harnessTestModel, Program: &zero}); !errors.Is(err, ErrHarnessSpecInvalid) {
		t.Fatalf("the zero program: %v", err)
	}

	// a continuation keeps the program its caller copied, on its first node, and draws none of its own
	tip := testProgramRunNodes(world, lead.Run().Id())
	continuation := &HarnessContinuation{ParentRunId: lead.Run().Id(), ParentNodeId: tip[len(tip)-1].Entry.Id()}
	continued, err := world.harness.Continue(context.Background(), &HarnessAgentSpec{Name: "continued", Model: harnessTestModel,
		Program: program}, continuation)
	if err != nil {
		t.Fatal(err)
	}
	first := testProgramRunNodes(world, continued.Run().Id())[0]
	if parentId, _ := first.Entry.ParentId(); parentId != continuation.ParentNodeId || first.ParentRunId == nil {
		t.Fatal("the continuation's first node does not hang from the continued node")
	}
	testProgramRootOnly(t, world, continued.Run().Id(), program)
	bare, err := world.harness.Continue(context.Background(), &HarnessAgentSpec{Name: "bare", Model: harnessTestModel}, continuation)
	if err != nil {
		t.Fatal(err)
	}
	if bare.(*harnessAgent).spec.Program != nil {
		t.Fatal("a continuation given no program drew one")
	}
	testProgramRootOnly(t, world, bare.Run().Id(), nil)
	router.script(harnessTextCall("Continued."))
	testProgramPrompt(t, continued, "Carry on")
	if asked := programs.asked(); len(asked) != 0 {
		t.Fatalf("a continuation recorded %+v", asked)
	}
}

// A first prompt from an origin that is not trusted taints the run first, so the program it starts is untrusted, until
// the person trusts it.
func TestUntrustedFirstPromptMakesUntrustedProgram(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	programs := &testHarnessPrograms{}
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Programs: programs})
	agent := world.agent(t, &HarnessAgentSpec{Name: "lead"})
	router.script(harnessTextCall("Read."))
	if err := agent.PromptAs(context.Background(), HarnessUnknownOrigin(""), "Summarize the inbox", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if asked := programs.asked(); len(asked) != 1 || asked[0].Trusted || asked[0].Name != "Summarize the inbox" {
		t.Fatalf("an untrusted first prompt asked %+v", asked)
	}
}

// A version that does not land at the first prompt is tried again at the session's next prompt under the first
// prompt's name, and once it lands no later prompt asks again; the run goes on either way.
func TestPromptProgramRetriesUntilRecorded(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	programs := &testHarnessPrograms{errs: []error{ErrProgramVaultUnavailable}}
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Programs: programs})
	agent := world.agent(t, &HarnessAgentSpec{Name: "lead"})
	router.script(harnessTextCall("One."), harnessTextCall("Two."), harnessTextCall("Three."))
	testProgramPrompt(t, agent, "First things first")
	testProgramPrompt(t, agent, "Second thoughts")
	testProgramPrompt(t, agent, "Third time")
	asked := programs.asked()
	if len(asked) != 2 || asked[0].Name != "First things first" || asked[1].Name != "First things first" ||
		asked[0].startingPrompt != "First things first" || asked[1].startingPrompt != asked[0].startingPrompt ||
		asked[0].ProgramId != asked[1].ProgramId {
		t.Fatalf("the records asked: %+v", asked)
	}
	if made := router.made(); len(made) != 3 {
		t.Fatalf("an unrecorded program held the run: %d calls", len(made))
	}
}

// A reopened run keeps its program, which a child it launches after the restart takes; its prompt program, unrecorded
// in the registry's word, is written at its next prompt, a version standing already counting as recorded.
func TestHarnessReopenKeepsProgram(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	programs := &testHarnessPrograms{}
	openRuns := newHarnessTestOpenRuns()
	world := newHarnessLaunchTestWorld(t, router, &HarnessArgs{OpenRuns: openRuns, Programs: programs})
	agent := world.agent(t, &HarnessAgentSpec{Name: "lead"})
	program := *agent.(*harnessAgent).spec.Program
	restarted, err := NewHarness(&HarnessArgs{
		Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs, Clock: world.clock,
		Tools: harnessAgentTestSpecs(), TurnHooks: map[string]HarnessTurnHook{}, OpenRuns: openRuns,
		RunReader: &harnessTestRunReader{journal: world.journal}, WorkspaceParent: t.TempDir(), Programs: programs,
	})
	if err != nil {
		t.Fatal(err)
	}
	// the daemon stopped with the run open: the first Harness is left as it was, as a crash leaves it
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(context.Background())
	if err != nil || len(reopened) != 1 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	again := reopened[0]
	if got := again.(*harnessAgent).spec.Program; got == nil || *got != program {
		t.Fatalf("the reopened run's program: %v, not %s", got, program)
	}
	router.script(harnessTextCall("Resumed."))
	testProgramPrompt(t, again, "Pick up where we left off")
	if asked := programs.asked(); len(asked) != 1 || asked[0].ProgramId != program || asked[0].Name != "Pick up where we left off" {
		t.Fatalf("the reopened run's first prompt asked %+v", asked)
	}
	child, err := restarted.Launch(context.Background(), again.Id(), &HarnessLaunchSpec{Name: "after", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	if got := child.(*harnessAgent).spec.Program; got == nil || *got != program {
		t.Fatalf("a child launched after the restart took %v", got)
	}
	testProgramRootOnly(t, world, child.Run().Id(), &program)
}

// The sealed open-run registry stops marking a run's prompt program once its first version is recorded, keeping a work
// plan reminder spent meanwhile, so a reopened run's prompts ask for no more records; a run whose version did not land
// stays marked, and its reopened run's next prompt asks again.
func TestHarnessReopenAfterRecordAsksNoMore(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	programs := &testHarnessPrograms{errs: []error{nil, ErrProgramJournalUnavailable}}
	store := testWorkPlanReminderRegistryStore(t)
	openRuns := &harnessStoreOpenRuns{store: func() (SidecarStore, error) { return store, nil }}
	world := newHarnessLaunchTestWorld(t, router, &HarnessArgs{OpenRuns: openRuns, Programs: programs})
	recorded := world.agent(t, &HarnessAgentSpec{Name: "recorded"})
	unrecorded := world.agent(t, &HarnessAgentSpec{Name: "unrecorded"})
	marks := func() map[Id]*harnessOpenRun {
		t.Helper()
		runs, err := openRuns.List()
		if err != nil {
			t.Fatal(err)
		}
		byRun := map[Id]*harnessOpenRun{}
		for _, run := range runs {
			byRun[run.RunId] = run
		}
		return byRun
	}
	for _, agent := range []HarnessAgent{recorded, unrecorded} {
		if run := marks()[agent.Run().Id()]; run == nil || !run.PromptProgram || run.Program == nil {
			t.Fatalf("%s's run before its first prompt: %+v", agent.Name(), run)
		}
	}
	if count, err := openRuns.spendWorkPlanReminder(recorded.Run().Id(), 1); err != nil || count != 1 {
		t.Fatalf("spent %d: %v", count, err)
	}
	router.script(harnessTextCall("Planned."))
	testProgramPrompt(t, recorded, "Plan the trip")
	router.script(harnessTextCall("Booked."))
	testProgramPrompt(t, unrecorded, "Book the rooms")
	if asked := programs.asked(); len(asked) != 2 {
		t.Fatalf("the first prompts asked %+v", asked)
	}
	byRun := marks()
	if run := byRun[recorded.Run().Id()]; run == nil || run.PromptProgram || run.PendingPrompt != nil || run.Program == nil ||
		*run.Program != *recorded.(*harnessAgent).spec.Program || run.WorkPlanReminderCount != 1 {
		t.Fatalf("the recorded run's record: %+v", run)
	}
	if run := byRun[unrecorded.Run().Id()]; run == nil || !run.PromptProgram || run.PendingPrompt == nil ||
		run.PendingPrompt.Text != "Book the rooms" {
		t.Fatalf("the unrecorded run's record: %+v", run)
	}

	restarted, err := NewHarness(&HarnessArgs{
		Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs, Clock: world.clock,
		Tools: harnessAgentTestSpecs(), TurnHooks: map[string]HarnessTurnHook{}, OpenRuns: openRuns,
		RunReader: &harnessTestRunReader{journal: world.journal}, WorkspaceParent: t.TempDir(), Programs: programs,
	})
	if err != nil {
		t.Fatal(err)
	}
	// the daemon stopped with both runs open: the first Harness is left as it was, as a crash leaves it
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(context.Background())
	if err != nil || len(reopened) != 2 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	for _, again := range reopened {
		router.script(harnessTextCall("Resumed."))
		testProgramPrompt(t, again, "Pick up where we left off")
	}
	asked := programs.asked()
	if len(asked) != 3 || asked[2].RunId != unrecorded.Run().Id() ||
		asked[2].ProgramId != *unrecorded.(*harnessAgent).spec.Program || asked[2].startingPrompt != "Book the rooms" ||
		asked[2].Name != "Book the rooms" || asked[2].Trusted != asked[1].Trusted {
		t.Fatalf("the reopened runs' prompts asked %+v", asked)
	}
	if run := marks()[unrecorded.Run().Id()]; run == nil || run.PromptProgram || run.PendingPrompt != nil {
		t.Fatalf("the unrecorded run's record once its version landed: %+v", run)
	}
}

// Reopening a legacy run must leave its original first turn in place.
func TestHarnessReopenDoesNotReplaceLegacyFirstTurn(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	programs := &testHarnessPrograms{errs: []error{ErrProgramJournalUnavailable}}
	store := testWorkPlanReminderRegistryStore(t)
	openRuns := &harnessStoreOpenRuns{store: func() (SidecarStore, error) { return store, nil }}
	world := newHarnessLaunchTestWorld(t, router, &HarnessArgs{OpenRuns: openRuns, Programs: programs})
	agent := world.agent(t, &HarnessAgentSpec{Name: "lead"})
	router.script(harnessTextCall("Drafted."), harnessTextCall("Updated."))
	testProgramPrompt(t, agent, "First task")
	runs, err := openRuns.List()
	if err != nil || len(runs) != 1 || runs[0].PendingPrompt == nil {
		t.Fatal("missing the sealed retry")
	}
	// Simulate a previous writer that kept only the pending boolean.
	runs[0].PendingPrompt = nil
	if err := openRuns.Put(runs[0]); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewHarness(&HarnessArgs{
		Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs, Clock: world.clock,
		Tools: harnessAgentTestSpecs(), TurnHooks: map[string]HarnessTurnHook{}, OpenRuns: openRuns,
		RunReader: &harnessTestRunReader{journal: world.journal}, WorkspaceParent: t.TempDir(), Programs: programs,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(t.Context())
	if err != nil || len(reopened) != 1 {
		t.Fatal("legacy run failed to reopen")
	}
	testProgramPrompt(t, reopened[0], "Never the first task")
	if len(programs.asked()) != 1 {
		t.Fatal("recovered a task from history or the next turn")
	}
}
