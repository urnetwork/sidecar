//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func testWorkPlanReminderTools() map[string]*HarnessToolSpec {
	return map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
		"lookup": harnessLoopTool("lookup", "", HarnessToolTierRead, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "looked up " + string(args), Trust: HarnessToolTrusted}, nil
		}),
	}
}

func testWorkPlanReminderPrompt(t *testing.T, world *harnessTestWorld, agent HarnessAgent, calls ...*harnessScriptedCall) []*InferRequest {
	t.Helper()
	// only ends a run that hangs: thirty turns take 4 to 11 seconds on a busy machine
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(60*time.Second))
	defer cancel()
	start := len(world.router.made())
	world.router.script(calls...)
	if err := agent.Prompt(ctx, "Continue the example task", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	requests := world.router.made()[start:]
	if len(requests) != len(calls) {
		t.Fatalf("got %d requests for %d scripted calls", len(requests), len(calls))
	}
	return requests
}

func testWorkPlanReminderRequests(t *testing.T, requests []*InferRequest, want ...int) {
	t.Helper()
	var reminderIndexes []int
	for i, request := range requests {
		if messages := request.Messages; len(messages) > 0 && messages[len(messages)-1].Text() == agentWorkPlanReminderText {
			reminderIndexes = append(reminderIndexes, i+1)
		}
	}
	if !slices.Equal(reminderIndexes, want) {
		t.Fatalf("reminders on requests %v, want %v", reminderIndexes, want)
	}
}

type testWorkPlanReminderReader struct {
	harnessTestRunReader
	beforeReminders bool
}

func (self *testWorkPlanReminderReader) Nodes(ctx context.Context, runId Id) ([]*HarnessJournalNode, error) {
	nodes, err := self.harnessTestRunReader.Nodes(ctx, runId)
	if err != nil {
		return nil, err
	}
	for i, node := range nodes {
		if self.beforeReminders && node.Entry.object.str("customType") == agentWorkPlanReminderType {
			return nodes[:i], nil
		}
		if node.Tainted && node.Entry.Message() != nil {
			// Exercise untrusted message text while preserving the separate
			// provenance of native entries, as harnessReopenReadNode does.
			copy := *node
			copy.Untrusted = true
			nodes[i] = &copy
		}
	}
	return nodes, nil
}

func testWorkPlanReminderReopen(t *testing.T, world *harnessTestWorld, tools map[string]*HarnessToolSpec) (*Harness, HarnessAgent) {
	t.Helper()
	return testWorkPlanReminderReopenFrom(t, world, tools, world.harness.openRuns, &testWorkPlanReminderReader{
		harnessTestRunReader: harnessTestRunReader{journal: world.journal},
	})
}

func testWorkPlanReminderReopenFrom(t *testing.T, world *harnessTestWorld, tools map[string]*HarnessToolSpec,
	openRuns HarnessOpenRuns, reader HarnessRunReader) (*Harness, HarnessAgent) {
	t.Helper()
	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
		OpenRuns: openRuns, RunReader: reader})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	agents, err := restarted.Reopen(t.Context())
	if err != nil || len(agents) != 1 {
		t.Fatalf("reopened %d agents: %v", len(agents), err)
	}
	return restarted, agents[0]
}

// The reminder is one line in requests six and seven. It does not report a plan or generate a new turn by itself.
func TestHarnessWorkPlanReminderCadence(t *testing.T) {
	world := newHarnessTestWorld(t, nil, testWorkPlanReminderTools(), nil)
	agent := world.agent(t, nil)
	calls := []*harnessScriptedCall{}
	for i := range 8 {
		switch i {
		case 3:
			calls = append(calls, harnessToolsCall([3]string{"absent_clear", AgentToolWorkPlan, `{"goal":null}`}))
		case 4:
			calls = append(calls, harnessToolsCall([3]string{"invalid_report", AgentToolWorkPlan, `{"goal":["plum","pear"]}`}))
		default:
			calls = append(calls, harnessToolsCall([3]string{fmt.Sprintf("lookup_%d", i), "lookup", fmt.Sprintf(`{"example":%d}`, i)}))
		}
	}
	calls = append(calls, harnessTextCall("finished"))
	testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, calls...), 6, 7)
	if plan := agent.Run().work.snapshot(world.clock.Now(), DefaultAgentWorkSettings()); plan != nil {
		t.Fatalf("a reminder wrote a plan: %+v", plan)
	}
}

func TestHarnessWorkPlanReminderReopensThroughAbsentClears(t *testing.T) {
	tools := testWorkPlanReminderTools()
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: newHarnessTestOpenRuns()})
	agent := world.agent(t, nil)
	for i := range 2 {
		testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent,
			harnessToolsCall([3]string{fmt.Sprintf("clear_%d", i), AgentToolWorkPlan, `{"goal":null}`}), harnessTextCall("worked")))
	}
	_, reopened := testWorkPlanReminderReopen(t, world, tools)
	testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, reopened,
		harnessToolsCall([3]string{"clear_again", AgentToolWorkPlan, `{"goal":null}`}), harnessTextCall("worked")), 2)
}

func TestHarnessWorkPlanReminderRetryUsesTheSameEntry(t *testing.T) {
	world := newHarnessTestWorld(t, nil, testWorkPlanReminderTools(), nil)
	agent := world.agent(t, nil)
	for range 5 {
		testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, harnessTextCall("worked")))
	}
	start := len(world.router.made())
	capacity := &InferError{Code: InferErrorCapacity, Model: harnessTestModel, Message: "at capacity"}
	world.router.script(&harnessScriptedCall{refuse: capacity}, harnessTextCall("worked on retry"))
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(10*time.Second))
	defer cancel()
	if err := agent.Prompt(ctx, "Continue the example task", nil); err != nil {
		t.Fatal(err)
	}
	if err := world.clock.AwaitTimers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(world.harness.settings.RetryBase)
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	testWorkPlanReminderRequests(t, world.router.made()[start:], 1, 2)
	nodes, err := (&harnessTestRunReader{journal: world.journal}).Nodes(ctx, agent.Run().Id())
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, node := range nodes {
		if node.Entry.object.str("customType") == agentWorkPlanReminderType {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("a single turn with a retry journaled %d reminders", count)
	}
	testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, harnessTextCall("second reminder")), 1)
	testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, harnessTextCall("worked")))
}

// An open-ended plan suppresses reminders. Clearing requires five more turns, and goals never restore the cap.
func TestHarnessWorkPlanReminderReportAndClear(t *testing.T) {
	world := newHarnessTestWorld(t, nil, testWorkPlanReminderTools(), nil)
	agent := world.agent(t, nil)
	var calls []*harnessScriptedCall
	add := func(name string, args string) {
		calls = append(calls, harnessToolsCall([3]string{fmt.Sprintf("call_%d", len(calls)), name, args}))
	}
	work := func(count int) {
		for range count {
			add("lookup", fmt.Sprintf(`{"example":%d}`, len(calls)))
		}
	}
	work(4)
	add(AgentToolWorkPlan, `{"goal":"Review examples","open_ended":true}`)
	work(7)
	add(AgentToolWorkPlan, `{"goal":null}`)
	work(5)
	firstReminder := len(calls) + 1
	add(AgentToolWorkPlan, `{"goal":"Review remaining examples","open_ended":true}`)
	add(AgentToolWorkPlan, `{"goal":null}`)
	work(5)
	secondReminder := len(calls) + 1
	work(7)
	calls = append(calls, harnessTextCall("finished"))
	testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, calls...), firstReminder, secondReminder)
}

// A daemon restart keeps the same worked turns and spent reminders. A new run gets its own cadence.
func TestHarnessWorkPlanReminderReopenAndRunIsolation(t *testing.T) {
	tools := testWorkPlanReminderTools()
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: newHarnessTestOpenRuns()})
	agent := world.agent(t, nil)
	if err := agent.Run().Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, harnessTextCall("worked")))
	}
	_, reopened := testWorkPlanReminderReopen(t, world, tools)
	testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, reopened, harnessTextCall("fifth completed turn")))
	testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, reopened, harnessTextCall("first reminded turn")), 1)
	restarted, again := testWorkPlanReminderReopen(t, world, tools)
	testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, again, harnessTextCall("second reminded turn")), 1)
	_, capped := testWorkPlanReminderReopen(t, world, tools)
	for range 7 {
		testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, capped, harnessTextCall("worked")))
	}
	fresh, err := restarted.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessTestModel})
	if err != nil || fresh.Run().Id() == agent.Run().Id() {
		t.Fatalf("a separate run did not start: %v", err)
	}
	for range 5 {
		testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, fresh, harnessTextCall("worked")))
	}
	testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, fresh, harnessTextCall("first reminded turn")), 1)
}

func testWorkPlanReminderRegistryStore(t *testing.T) SidecarStore {
	t.Helper()
	instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	store, err := instance.Store(&testNetworkId).Directory(harnessComponentName, harnessComponentName)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// An abrupt stop can leave the vault behind the local session journal. Reopen with neither reminder yet visible.
func TestHarnessWorkPlanReminderKeepsCapBeforeVaultSync(t *testing.T) {
	store := testWorkPlanReminderRegistryStore(t)
	newRegistry := func() *harnessStoreOpenRuns {
		return &harnessStoreOpenRuns{store: func() (SidecarStore, error) {
			return store, nil
		}}
	}
	tools := testWorkPlanReminderTools()
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: newRegistry()})
	agent := world.agent(t, nil)
	for range 5 {
		testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, harnessTextCall("worked")))
	}
	for range 2 {
		testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, harnessTextCall("reminded")), 1)
	}
	registry := newRegistry()
	if reserved, err := registry.spendWorkPlanReminder(agent.Run().Id(), 2); reserved != 2 || !errors.Is(err, ErrHarnessRunInvalid) {
		t.Fatalf("re-reserving a reminder returned count %d and error %v", reserved, err)
	}
	_, reopened := testWorkPlanReminderReopenFrom(t, world, tools, registry, &testWorkPlanReminderReader{
		harnessTestRunReader: harnessTestRunReader{journal: world.journal}, beforeReminders: true,
	})
	for range 7 {
		testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, reopened, harnessTextCall("worked")))
	}
}

// A registry whose store fails only while a reminder is reserved: a run writes in the same file that it is at work.
type testWorkPlanReminderFaultRuns struct {
	*harnessStoreOpenRuns
	store *testWorkPlanReminderFaultStore
}

func newTestWorkPlanReminderFaultRuns(store *testWorkPlanReminderFaultStore) *testWorkPlanReminderFaultRuns {
	return &testWorkPlanReminderFaultRuns{store: store,
		harnessStoreOpenRuns: &harnessStoreOpenRuns{store: func() (SidecarStore, error) { return store, nil }}}
}

func (self *testWorkPlanReminderFaultRuns) spendWorkPlanReminder(runId Id, count int) (int, error) {
	self.store.isReserving.Store(true)
	defer self.store.isReserving.Store(false)
	return self.harnessStoreOpenRuns.spendWorkPlanReminder(runId, count)
}

type testWorkPlanReminderFaultStore struct {
	SidecarStore
	isReserving        atomic.Bool
	readFailures       int
	failCommit         bool
	replaceOnCommit    bool
	failCommitReadback bool
}

func (self *testWorkPlanReminderFaultStore) Open(name string) (io.ReadCloser, error) {
	if self.isReserving.Load() && self.readFailures != 0 {
		self.readFailures--
		return nil, errors.New("the registry read did not complete")
	}
	return self.SidecarStore.Open(name)
}

func (self *testWorkPlanReminderFaultStore) Create(name string) (SidecarStoreWriter, error) {
	writer, err := self.SidecarStore.Create(name)
	if err != nil || !self.failCommit || !self.isReserving.Load() {
		return writer, err
	}
	self.failCommit = false
	return &testWorkPlanReminderCommitWriter{SidecarStoreWriter: writer, store: self}, nil
}

type testWorkPlanReminderCommitWriter struct {
	SidecarStoreWriter
	store *testWorkPlanReminderFaultStore
}

func (self *testWorkPlanReminderCommitWriter) Commit() error {
	if self.store.replaceOnCommit {
		if err := self.SidecarStoreWriter.Commit(); err != nil {
			return err
		}
	}
	if self.store.failCommitReadback {
		self.store.readFailures++
	}
	return errors.New("the commit result was uncertain")
}

// Read failures before the write leave both slots available for later turns.
func TestHarnessWorkPlanReminderRetriesRegistryRead(t *testing.T) {
	store := &testWorkPlanReminderFaultStore{SidecarStore: testWorkPlanReminderRegistryStore(t)}
	registry := newTestWorkPlanReminderFaultRuns(store)
	world := newHarnessTestWorld(t, nil, testWorkPlanReminderTools(), &HarnessArgs{OpenRuns: registry})
	agent := world.agent(t, nil)
	for range 5 {
		testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, harnessTextCall("worked")))
	}
	store.readFailures = 2
	for range 2 {
		testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, harnessTextCall("worked")))
	}
	for range 2 {
		testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, harnessTextCall("worked")), 1)
	}
	testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, harnessTextCall("worked")))
}

func TestHarnessWorkPlanReminderReconcilesCommitErrors(t *testing.T) {
	cases := []struct {
		name               string
		replaceOnCommit    bool
		failCommitReadback bool
		remainingReminders int
	}{
		{name: "the previous count reads back", remainingReminders: 2},
		{name: "the advanced count reads back", replaceOnCommit: true, remainingReminders: 1},
		{name: "the count cannot be read back", failCommitReadback: true, remainingReminders: 1},
	}
	for _, c := range cases {
		t.Log(c.name)
		store := &testWorkPlanReminderFaultStore{SidecarStore: testWorkPlanReminderRegistryStore(t),
			replaceOnCommit: c.replaceOnCommit, failCommitReadback: c.failCommitReadback}
		registry := newTestWorkPlanReminderFaultRuns(store)
		world := newHarnessTestWorld(t, nil, testWorkPlanReminderTools(), &HarnessArgs{OpenRuns: registry})
		agent := world.agent(t, nil)
		for range 5 {
			testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, harnessTextCall("worked")))
		}
		store.failCommit = true
		testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, harnessTextCall("worked")))
		for range c.remainingReminders {
			testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, harnessTextCall("worked")), 1)
		}
		testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, harnessTextCall("worked")))
	}
}

func TestHarnessWorkPlanReminderRestoresAcceptedReport(t *testing.T) {
	tools := testWorkPlanReminderTools()
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: newHarnessTestOpenRuns()})
	agent := world.agent(t, nil)
	if err := agent.Run().Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent,
		harnessToolsCall([3]string{"report", AgentToolWorkPlan, `{"goal":"Review examples","open_ended":true}`}),
		harnessTextCall("reported")))
	_, reopened := testWorkPlanReminderReopen(t, world, tools)
	for range 7 {
		testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, reopened, harnessTextCall("worked")))
	}
	testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, reopened,
		harnessToolsCall([3]string{"clear", AgentToolWorkPlan, `{"goal":null}`}), harnessTextCall("cleared")))
	for range 4 {
		testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, reopened, harnessTextCall("worked")))
	}
	testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, reopened, harnessTextCall("reminded")), 1)
}

// Older runs still use their recorded tool declaration, including after the tool is installed.
func TestHarnessWorkPlanReminderRequiresDeclaredTool(t *testing.T) {
	tools := testWorkPlanReminderTools()
	delete(tools, AgentToolWorkPlan)
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: newHarnessTestOpenRuns()})
	agent := world.agent(t, nil)
	for range 7 {
		testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, harnessTextCall("worked")))
	}
	_, reopened := testWorkPlanReminderReopen(t, world, testWorkPlanReminderTools())
	for range 7 {
		requests := testWorkPlanReminderPrompt(t, world, reopened, harnessTextCall("worked"))
		testWorkPlanReminderRequests(t, requests)
		for _, tool := range requests[0].Tools {
			if tool.Name == AgentToolWorkPlan {
				t.Fatal("reopen changed the recorded system tools")
			}
		}
	}
}

// A saved assistant reply with missing tool results is not a completed turn, either live or after restart.
func TestHarnessWorkPlanReminderSkipsIncompleteTurn(t *testing.T) {
	tools := testWorkPlanReminderTools()
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: newHarnessTestOpenRuns()})
	agent := world.agent(t, nil)
	for range 4 {
		testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent, harnessTextCall("worked")))
	}
	world.journal.gate = func(node *HarnessJournalNode) error {
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleToolResult {
			return errors.New("tool result could not be journaled")
		}
		return nil
	}
	testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, agent,
		harnessToolsCall([3]string{"incomplete", "lookup", "{}"})))
	_, reopened := testWorkPlanReminderReopen(t, world, tools)
	testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, reopened, harnessTextCall("fifth completed turn")))
	testWorkPlanReminderRequests(t, testWorkPlanReminderPrompt(t, world, reopened, harnessTextCall("first reminded turn")), 1)
}
