//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The Harness modes through the Sidecar's router and the signed-policy fixture (harness_mode_dispatch.go): the lean
// and guided prompt, tools and record from a run's start, a repin between a call's render and its admission, and a
// person's model change into the other mode.

package sidecar

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// lean in the measured policy, its pin moved and unmeasured in the replacement
	harnessModeTestLeanModel = "directtest-test-model-35b-high"
	// unmeasured, so guided
	harnessModeTestGuidedModel = "teetest-test-model-27b-high"
	harnessModeTestSkillText   = "Answer briefly."
)

var errHarnessModeTestJournal = errors.New("planted Harness journal interruption")

// The Sidecar's router with a change made as one call reaches admission, after its context was built and rendered.
type harnessModeTestRouter struct {
	*harnessSidecarRouter

	stateLock       sync.Mutex
	beforeAdmission func()
	admissions      int
}

// Makes the armed change, then admits as the Sidecar's router does.
func (self *harnessModeTestRouter) inferObserved(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, observed *inferDispatchedCall) (<-chan *InferEvent, error) {
	change := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.admissions += 1
		change := self.beforeAdmission
		self.beforeAdmission = nil
		return change
	}()
	if change != nil {
		change()
	}
	return self.harnessSidecarRouter.inferObserved(ctx, request, expected, observed)
}

// The session journal, keeping each node the loop journals in order.
type harnessModeTestJournal struct {
	HarnessContextJournal

	stateLock sync.Mutex
	nodes     []*HarnessJournalNode
	refuseAt  int
}

// Keeps node, then journals it.
func (self *harnessModeTestJournal) Journal(ctx context.Context, node *HarnessJournalNode) error {
	self.stateLock.Lock()
	if 0 < self.refuseAt && len(self.nodes) == self.refuseAt {
		self.refuseAt = 0
		self.stateLock.Unlock()
		return errHarnessModeTestJournal
	}
	self.nodes = append(self.nodes, node)
	self.stateLock.Unlock()
	return self.HarnessContextJournal.Journal(ctx, node)
}

// Checks a system item as the session journal under it does, so the Harness's check before it writes a system message
// reaches the session record's real item format here too.
func (self *harnessModeTestJournal) checkSystemItem(entry *HarnessPiEntry, continued bool) error {
	checker, ok := self.HarnessContextJournal.(interface {
		checkSystemItem(entry *HarnessPiEntry, continued bool) error
	})
	if !ok {
		return nil
	}
	return checker.checkSystemItem(entry, continued)
}

// The entries of runId's nodes of entryType, in journal order.
func (self *harnessModeTestJournal) entries(runId Id, entryType HarnessPiEntryType) []*HarnessPiEntry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entries := []*HarnessPiEntry{}
	for _, node := range self.nodes {
		if node.RunId == runId && node.Entry.Type() == entryType {
			entries = append(entries, node.Entry)
		}
	}
	return entries
}

// The run's nodes in journal order, as a restart reads them back.
func (self *harnessModeTestJournal) Nodes(ctx context.Context, runId Id) ([]*HarnessJournalNode, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	nodes := []*HarnessJournalNode{}
	for _, node := range self.nodes {
		if node.RunId == runId {
			nodes = append(nodes, node)
		}
	}
	return nodes, nil
}

// Gives a restart's nodes back to the session journal.
func (self *harnessModeTestJournal) Reopened(ctx context.Context, runId Id, nodes []*HarnessJournalNode) error {
	reopener, ok := self.HarnessContextJournal.(harnessJournalReopener)
	if !ok {
		return nil
	}
	return reopener.Reopened(ctx, runId, nodes)
}

// A Harness on the signed-policy fixture's router through a Sidecar, the session journal and a few file and plan
// tools, with an open-run registry a restart reads.
type harnessModeTestWorld struct {
	check    *testInferCheckWorld
	measured *ComputePolicy
	router   *harnessModeTestRouter
	journal  *harnessModeTestJournal
	record   *harnessTestRecordLog
	runs     HarnessRunStore
	tools    map[string]*HarnessToolSpec
	openRuns *harnessTestOpenRuns
	harness  *Harness
}

// The world, as its type says.
func newHarnessModeTestWorld(t *testing.T) *harnessModeTestWorld {
	t.Helper()
	return newHarnessModeTestWorldWith(t, nil, nil)
}

// The world under settings, nil for the defaults, with extra tools beside the file and plan tools.
func newHarnessModeTestWorldWith(t *testing.T, settings *HarnessSettings, extra map[string]*HarnessToolSpec) *harnessModeTestWorld {
	t.Helper()
	check, measured, _ := testInferHarnessModeCheck(t)
	host := &Sidecar{log: NewNoopLogger()}
	registration := newSidecarComputeRegistration(computeInferComponentName, func(_ *Sidecar) (*sidecarInfer, error) {
		return &sidecarInfer{router: check.router}, nil
	}, nil)
	host.compute.Store(newSidecarComputeComponents(host, []*sidecarComputeRegistration{registration}))
	t.Cleanup(host.closeComputeComponents)
	router := &harnessModeTestRouter{harnessSidecarRouter: &harnessSidecarRouter{sidecar: host}}
	instance, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	store, err := instance.Store(&testNetworkId).Directory(sessionComponentName, sessionComponentName)
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	record := newHarnessTestRecordLog()
	sessions, err := NewSessionJournal(&SessionJournalArgs{Record: record, Store: store, Redactor: redactor,
		Settings: DefaultSessionSettings(), Ingest: DefaultSidecarSettings().Ingest})
	if err != nil {
		t.Fatal(err)
	}
	journal := &harnessModeTestJournal{
		HarnessContextJournal: newHarnessSessionJournal(func() (harnessSessionStore, error) { return sessions, nil }),
	}
	tools := map[string]*HarnessToolSpec{}
	// Find is part of the small set. Keep one guided-only tool so a
	// model transition still has to add or retain a declaration.
	for _, name := range []string{"read", "ls", "grep", "find", AgentToolWorkPlan, HarnessToolAgentWait} {
		spec, ok := harnessToolSpecs[name]
		if !ok {
			t.Fatalf("no %s tool is registered", name)
		}
		tools[name] = spec
	}
	maps.Copy(tools, extra)
	openRuns := newHarnessTestOpenRuns()
	harness, err := NewHarness(&HarnessArgs{
		Settings: settings, Router: router, Journal: journal, Runs: runs, Skill: &harnessTestSkill{text: harnessModeTestSkillText},
		Clock: newHarnessTestClock(), Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
		OpenRuns: openRuns, RunReader: journal,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	return &harnessModeTestWorld{check: check, measured: measured, router: router, journal: journal, record: record, runs: runs, tools: tools,
		openRuns: openRuns, harness: harness}
}

// An agent on model with a budget.
func (self *harnessModeTestWorld) agent(t *testing.T, model string) *harnessAgent {
	t.Helper()
	started, err := self.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: model, Budget: &HarnessBudget{Id: NewId()}})
	if err != nil {
		t.Fatal(err)
	}
	return started.(*harnessAgent)
}

// Runs one prompt to its end.
func (self *harnessModeTestWorld) prompt(t *testing.T, agent *harnessAgent, text string) {
	t.Helper()
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), text, nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// The system text and the tool names of request.
func harnessModeTestRequest(t *testing.T, request *InferRequest) (string, []string) {
	t.Helper()
	if len(request.Messages) == 0 || request.Messages[0].Role != InferRoleSystem {
		t.Fatal("the request has no system message")
	}
	names := []string{}
	for _, tool := range request.Tools {
		names = append(names, tool.Name)
	}
	return request.Messages[0].Text(), names
}

// The request agent's next call renders, after a journaled user message.
func harnessModeTestRender(t *testing.T, agent *harnessAgent, prompt string) *harnessTurnCall {
	t.Helper()
	if _, err := agent.journalMessage(t.Context(), NewHarnessPiUserMessage(prompt, nil, agent.harness.clock.Now().UnixMilli()), false, ""); err != nil {
		t.Fatal(err)
	}
	prepared, refused, fatal := agent.prepareTurnCall(t.Context())
	if prepared == nil || refused != nil || fatal != nil {
		t.Fatalf("the turn did not prepare: %v %v", refused, fatal)
	}
	return prepared
}

// A tool of about properties times 25 bytes of schema, none of whose strings is long enough for the session journal to
// cut into a part, so its whole declaration stays in a session item.
func harnessModeTestWideTool(name string, properties int) *HarnessToolSpec {
	schema := []byte(`{"type":"object","properties":{`)
	for i := range properties {
		if 0 < i {
			schema = append(schema, ',')
		}
		schema = fmt.Appendf(schema, `"p%03d":{"type":"string"}`, i)
	}
	schema = append(schema, "}}"...)
	return harnessTestSpec(&harnessTestTool{name: name, description: "Takes many short fields.", schema: schema}, true,
		HarnessProfileLocal)
}

// The system messages of agent's run, in journal order.
func (self *harnessModeTestWorld) systems(agent *harnessAgent) []*HarnessPiEntry {
	systems := []*HarnessPiEntry{}
	for _, entry := range self.journal.entries(agent.run.Id(), HarnessPiEntryMessage) {
		if sessionHarnessIsSystem(entry) {
			systems = append(systems, entry)
		}
	}
	return systems
}

// The tool names a chain of system messages declares, in order, checking that each after the first hangs from the one
// before, sets no section, and that each holds declarations within settings' SystemToolByteCount, a lone one aside.
func harnessModeTestDeclared(t *testing.T, settings *HarnessSettings, chain []*HarnessPiEntry) []string {
	t.Helper()
	names := []string{}
	for i, entry := range chain {
		message := entry.Message()
		if 0 < i {
			sections := harnessPiObject{}
			message.object.decode("sections", &sections)
			if parentId, _ := entry.ParentId(); parentId != chain[i-1].Id() || len(sections) != 0 {
				t.Fatalf("system message %d of the chain hangs from %q with %d sections", i, parentId, len(sections))
			}
		}
		tools := []*HarnessPiTool{}
		message.object.decode("toolsAdded", &tools)
		byteCount := 0
		for _, tool := range tools {
			encoded, err := json.Marshal(tool)
			if err != nil {
				t.Fatal(err)
			}
			byteCount += len(encoded)
			names = append(names, tool.Name)
		}
		if settings.SystemToolByteCount < byteCount && len(tools) != 1 {
			t.Fatalf("system message %d of the chain declares %d tools in %d bytes", i, len(tools), byteCount)
		}
	}
	return names
}

// The modes from the signed record at an agent's start, through the normal NewAgent entry: the lean model gets the
// verbatim lean prompt then the skill, the small set's tools, the guided cap and no reminders; the unmeasured model
// keeps the guided prompt, the profile's set, the cap and the plan reminder; each run's first model_change records the
// mode, and the lean call reaches the provider with exactly that prompt and those tools.
func TestHarnessModeStartsFromTheSignedRecord(t *testing.T) {
	world := newHarnessModeTestWorld(t)
	lean := world.agent(t, harnessModeTestLeanModel)
	guided := world.agent(t, harnessModeTestGuidedModel)

	if lean.contextMode() != HarnessModeLean || guided.contextMode() != HarnessModeGuided {
		t.Fatalf("modes: %s and %s", lean.contextMode(), guided.contextMode())
	}
	for agent, want := range map[*harnessAgent]HarnessMode{lean: HarnessModeLean, guided: HarnessModeGuided} {
		changes := world.journal.entries(agent.run.Id(), HarnessPiEntryModelChange)
		if len(changes) != 1 || harnessModelChangeMode(changes[0]) != want ||
			changes[0].object.str(harnessModelChangeModeMember) != string(want) {
			t.Fatalf("the run's first model_change does not record %s", want)
		}
		if agent.maxTurns != DefaultHarnessSettings().MaxTurnCount {
			t.Fatalf("a %s agent's cap is %d", want, agent.maxTurns)
		}
	}

	leanSystem, leanTools := harnessModeTestRequest(t, harnessModeTestRender(t, lean, "Name a color.").request)
	if want := lean.saltLine + "\n" + harnessLeanPrompt + "\n\n" + harnessModeTestSkillText; leanSystem != want {
		t.Fatalf("the lean prompt:\n%s", leanSystem)
	}
	if want := []string{"read", "ls", "find", "grep", AgentToolWorkPlan}; !slices.Equal(leanTools, want) {
		t.Fatalf("the lean tools: %v", leanTools)
	}
	guidedSystem, guidedTools := harnessModeTestRequest(t, harnessModeTestRender(t, guided, "Name a color.").request)
	if want := guided.saltLine + "\n" + harnessModeTestSkillText; guidedSystem != want || strings.Contains(guidedSystem, "tools_load") {
		t.Fatalf("the guided prompt:\n%s", guidedSystem)
	}
	if !slices.Contains(guidedTools, "find") || !slices.Contains(guidedTools, AgentToolWorkPlan) ||
		!slices.Contains(guidedTools, HarnessToolAgentWait) || len(guidedTools) != 6 {
		t.Fatalf("the guided tools: %v", guidedTools)
	}
	if lean.canRemindWorkPlan() || !guided.canRemindWorkPlan() {
		t.Fatal("only the guided agent takes plan reminders")
	}

	world.prompt(t, lean, "Name a shape.")
	calls := world.check.direct.called()
	if len(calls) != 1 || calls[0].Name != harnessModeTestLeanModel || calls[0].Entry.HarnessMode != HarnessModeLean {
		t.Fatalf("the lean turn reached %d calls", len(calls))
	}
	sentSystem, sentTools := harnessModeTestRequest(t, calls[0].Request)
	if sentSystem != leanSystem || !slices.Equal(sentTools, leanTools) {
		t.Fatalf("the provider received another prompt or tools:\n%s\n%v", sentSystem, sentTools)
	}
}

// Starting or reopening a lean run requires a budget that holds its tools, lean prompt and skill.
func TestHarnessModeCountsTheLeanPromptInTheToolBudget(t *testing.T) {
	world := newHarnessModeTestWorld(t)
	started, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessModeTestLeanModel, Tools: []string{"read"},
		Budget: &HarnessBudget{Id: NewId()}})
	if err != nil {
		t.Fatal(err)
	}
	toolSet := started.(*harnessAgent).toolSet
	settings := world.harness.settings
	toolsAndSkillTokens := toolSet.tokens(settings, harnessModeTestSkillText)
	leanTokens := toolSet.tokens(settings, harnessLeanPrompt+"\n\n"+harnessModeTestSkillText)
	selection := testInferHarnessModeResolution(t, world.check, harnessModeTestLeanModel)
	targetBudget := (toolsAndSkillTokens + leanTokens) / 2
	world.check.settings.ToolBudgetWindowDivisor = selection.Entry.ContextWindow / targetBudget
	selection = testInferHarnessModeResolution(t, world.check, harnessModeTestLeanModel)
	if budget := selection.Entry.ToolBudget; budget < toolsAndSkillTokens || leanTokens <= budget {
		t.Fatalf("fixture budget %d must hold %d tool and skill tokens but fewer than %d with the lean prompt", budget, toolsAndSkillTokens, leanTokens)
	}

	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Runs: world.runs,
		Skill: &harnessTestSkill{text: harnessModeTestSkillText}, Clock: newHarnessTestClock(), Tools: world.tools,
		TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), OpenRuns: world.openRuns, RunReader: world.journal})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	if reopened, err := restarted.Reopen(t.Context()); len(reopened) != 0 || !errors.Is(err, ErrHarnessToolBudget) {
		t.Errorf("reopened %d runs with a budget below the lean prompt's cost: %v", len(reopened), err)
	}
	if _, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessModeTestLeanModel, Tools: []string{"read"},
		Budget: &HarnessBudget{Id: NewId()}}); !errors.Is(err, ErrHarnessToolBudget) {
		t.Errorf("started a run with a budget below the lean prompt's cost: %v", err)
	}
}

// A smaller catalog budget applies to the frozen declarations on both the running and the reopened turn.
func TestHarnessModeRefusesRetainedToolsPastTheRefreshedBudget(t *testing.T) {
	const wideTool = "wide"
	world := newHarnessModeTestWorldWith(t, nil, map[string]*HarnessToolSpec{wideTool: harnessModeTestWideTool(wideTool, 120)})
	agent := world.agent(t, harnessModeTestGuidedModel)
	if err := agent.SetModel(harnessModeTestLeanModel); err != nil {
		t.Fatal(err)
	}
	world.prompt(t, agent, "Name a shape.")
	calls := world.check.direct.called()
	if len(calls) != 1 || !slices.ContainsFunc(calls[0].Request.Tools, func(tool *InferTool) bool { return tool.Name == wideTool }) {
		t.Fatal("the lean call did not retain the guided tool declaration")
	}
	settings := world.harness.settings
	selection := testInferHarnessModeResolution(t, world.check, harnessModeTestLeanModel)
	leanSet, err := newHarnessModeToolSet(settings, world.harness.tools, HarnessModeLean, HarnessProfileLocal, nil,
		harnessModeTestSkillText, selection.Entry.ToolBudget)
	if err != nil {
		t.Fatal(err)
	}
	skill := harnessLeanPrompt + "\n\n" + harnessModeTestSkillText
	leanTokens, retainedTokens := leanSet.tokens(settings, skill), agent.toolSet.tokens(settings, skill)
	targetBudget := (leanTokens + retainedTokens) / 2
	world.check.settings.ToolBudgetWindowDivisor = selection.Entry.ContextWindow / targetBudget
	selection = testInferHarnessModeResolution(t, world.check, harnessModeTestLeanModel)
	if budget := selection.Entry.ToolBudget; budget < leanTokens || retainedTokens <= budget {
		t.Fatalf("fixture budget %d must hold %d lean tokens but fewer than %d with retained declarations", budget, leanTokens, retainedTokens)
	}

	tools := maps.Clone(world.tools)
	delete(tools, wideTool)
	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Runs: world.runs,
		Skill: &harnessTestSkill{text: harnessModeTestSkillText}, Clock: newHarnessTestClock(), Tools: tools,
		TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), OpenRuns: world.openRuns, RunReader: world.journal})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(t.Context())
	if err != nil || len(reopened) != 1 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	for _, running := range []HarnessAgent{agent, reopened[0]} {
		log := harnessCollect(t, running)
		if err := running.Prompt(t.Context(), "Name a color.", nil); err != nil {
			t.Fatal(err)
		}
		events := log.until(t, HarnessEventAgentSettled)
		if err := running.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopError {
			t.Errorf("the over-budget call ended with %q", reason)
		}
	}
	if calls := world.check.direct.called(); len(calls) != 1 {
		t.Fatalf("the over-budget calls reached the provider %d times", len(calls)-1)
	}
}

// A signed same-name repin that lands after the lean context was built and before admission reaches no provider: the
// turn builds its context once more from the current record, which measures no mode, records the policy's change to
// guided, and sends the guided prompt on the new pin.
func TestHarnessModeRepinBeforeAdmissionSendsNothing(t *testing.T) {
	world := newHarnessModeTestWorld(t)
	agent := world.agent(t, harnessModeTestLeanModel)
	leanSystemNodeId := agent.systemNodeId
	replacement := testInferHarnessModeReplacement(t)
	world.router.beforeAdmission = func() {
		world.check.policy.setPolicy(replacement, nil)
	}

	world.prompt(t, agent, "Name a color.")
	if world.router.admissions != 2 {
		t.Fatalf("%d admissions", world.router.admissions)
	}
	calls := world.check.direct.called()
	if len(calls) != 1 || world.check.dispatched() != 1 {
		t.Fatalf("%d provider calls for one turn", world.check.dispatched())
	}
	call := calls[0]
	if call.Name != harnessModeTestLeanModel || call.Policy != replacement || call.Entry.HarnessMode != HarnessModeGuided ||
		call.Entry.Remote.ProviderModelId != "test/repinned-model" {
		t.Fatalf("the retry was not sent on the replacement pin: %+v", call.Entry)
	}
	system, tools := harnessModeTestRequest(t, call.Request)
	if want := agent.saltLine + "\n" + harnessModeTestSkillText; system != want {
		t.Fatalf("the retry's prompt:\n%s", system)
	}
	// the lean tools stay declared, the guided set's added
	if !slices.Contains(tools, "find") || !slices.Contains(tools, "read") || !slices.Contains(tools, HarnessToolAgentWait) {
		t.Fatalf("the retry's tools: %v", tools)
	}
	changes := world.journal.entries(agent.run.Id(), HarnessPiEntryModelChange)
	if len(changes) != 2 {
		t.Fatalf("%d model changes", len(changes))
	}
	if change := changes[1]; change.object.str("modelId") != harnessModeTestLeanModel ||
		change.object.str("previousModelId") != harnessModeTestLeanModel ||
		change.object.str("changedBy") != HarnessModelChangedByPolicy || harnessModelChangeMode(change) != HarnessModeGuided {
		t.Fatal("the policy's change of mode is not recorded")
	}
	if agent.contextMode() != HarnessModeGuided || agent.systemNodeId == leanSystemNodeId || !agent.canRemindWorkPlan() {
		t.Fatal("the agent did not take the guided mode")
	}
}

// A person's model change into the other mode journals the model_change naming it and the mode's prompt and tools
// before the call, and a later call on the same record changes nothing more.
func TestHarnessModeSetModelTakesTheModeTransition(t *testing.T) {
	world := newHarnessModeTestWorld(t)
	agent := world.agent(t, harnessModeTestGuidedModel)
	if err := agent.SetModel(harnessModeTestLeanModel); err != nil {
		t.Fatal(err)
	}
	world.prompt(t, agent, "Name a color.")
	calls := world.check.direct.called()
	if len(calls) != 1 || calls[0].Name != harnessModeTestLeanModel {
		t.Fatalf("%d calls", len(calls))
	}
	system, tools := harnessModeTestRequest(t, calls[0].Request)
	if want := agent.saltLine + "\n" + harnessLeanPrompt + "\n\n" + harnessModeTestSkillText; system != want {
		t.Fatalf("the lean prompt after the change:\n%s", system)
	}
	if !slices.Contains(tools, "find") || !slices.Contains(tools, AgentToolWorkPlan) || !slices.Contains(tools, HarnessToolAgentWait) {
		t.Fatalf("the declared tools after the change: %v", tools)
	}
	changes := world.journal.entries(agent.run.Id(), HarnessPiEntryModelChange)
	if len(changes) != 2 || changes[1].object.str("changedBy") != HarnessModelChangedByPerson ||
		changes[1].object.str("previousModelId") != harnessModeTestGuidedModel || harnessModelChangeMode(changes[1]) != HarnessModeLean {
		t.Fatalf("%d model changes", len(changes))
	}
	if !agent.leanMode() || agent.canRemindWorkPlan() {
		t.Fatal("the lean agent still takes plan reminders")
	}
	world.prompt(t, agent, "Name a shape.")
	if changes := world.journal.entries(agent.run.Id(), HarnessPiEntryModelChange); len(changes) != 2 {
		t.Fatalf("an unchanged record changed the mode again: %d changes", len(changes))
	}
}

// The mode a reopened run takes is its record's: the newest model_change's, guided where none names one, and the
// sections its mode changes gave.
func TestHarnessModeReopenReadsTheRecordedMode(t *testing.T) {
	now := testHarnessTime
	node := func(entry *HarnessPiEntry) *HarnessJournalNode {
		return &HarnessJournalNode{Entry: entry}
	}
	system := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", now,
		NewHarnessPiSystemMessage([]*HarnessPiSection{{Name: sessionHarnessSectionFirst, Text: "guided"}}, nil, now.UnixMilli()))
	older := NewHarnessPiModelChangeEntry(NewHarnessPiEntryId(), system.Id(), now, &HarnessPiModelChange{Provider: "a", ModelId: "a-m"})
	path := []*HarnessJournalNode{node(system), node(older)}
	if harnessRecordedMode(path) != HarnessModeGuided || harnessRecordedModel(path, "registered") != "a-m" {
		t.Fatal("a record naming no mode runs guided on its model")
	}
	change := NewHarnessPiModelChangeEntry(NewHarnessPiEntryId(), older.Id(), now, &HarnessPiModelChange{Provider: "a", ModelId: "a-m"})
	change.object.set(harnessModelChangeModeMember, string(HarnessModeLean))
	// written out of name order, as a patch's added skills follow its skill section
	written := []*HarnessPiSection{{Name: sessionHarnessSectionFirst, Text: "lean"}, {Name: "web", Text: "web skill"},
		{Name: "mail", Text: "mail skill"}}
	patch := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), change.Id(), now, NewHarnessPiSystemMessage(written, nil, now.UnixMilli()))
	user := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), patch.Id(), now, NewHarnessPiUserMessage("go", nil, now.UnixMilli()))
	path = append(path, node(change), node(patch), node(user))
	keyNodes := map[string]*HarnessJournalNode{}
	for _, held := range path {
		keyNodes[held.Entry.Id()] = held
	}
	at, sections := harnessModePatches(path, keyNodes)
	if harnessRecordedMode(path) != HarnessModeLean || at != 3 || len(sections) != len(written) {
		t.Fatalf("the recorded lean mode: patch at %d, %d sections", at, len(sections))
	}
	for i, section := range sections {
		if section.Name != written[i].Name || section.Text != written[i].Text {
			t.Fatalf("section %d read back as %q, written as %q", i, section.Name, written[i].Name)
		}
	}
	// a branch's patch rebuilt from them is the record's patch, byte for byte
	rebuilt, err := NewHarnessPiSystemMessage(sections, nil, now.UnixMilli()).object.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	recorded, err := patch.Message().object.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if string(rebuilt) != string(recorded) {
		t.Fatalf("the rebuilt patch %s differs from the recorded %s", rebuilt, recorded)
	}
	// a later mode change replaces the skill section where it stands and adds its own sections after the earlier ones
	back := NewHarnessPiModelChangeEntry(NewHarnessPiEntryId(), user.Id(), now, &HarnessPiModelChange{Provider: "a", ModelId: "a-m"})
	back.object.set(harnessModelChangeModeMember, string(HarnessModeGuided))
	again := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), back.Id(), now, NewHarnessPiSystemMessage(
		[]*HarnessPiSection{{Name: sessionHarnessSectionFirst, Text: "guided again"}, {Name: "calendar", Text: "calendar skill"}},
		nil, now.UnixMilli()))
	path = append(path, node(back), node(again))
	keyNodes[back.Id()] = path[len(path)-2]
	keyNodes[again.Id()] = path[len(path)-1]
	at, sections = harnessModePatches(path, keyNodes)
	names := []string{}
	for _, section := range sections {
		names = append(names, section.Name)
	}
	if want := []string{sessionHarnessSectionFirst, "web", "mail", "calendar"}; at != 6 || !slices.Equal(names, want) ||
		sections[0].Text != "guided again" || harnessRecordedMode(path) != HarnessModeGuided {
		t.Fatalf("the merged patches: at %d, sections %v", at, names)
	}
}

// A lean agent's summary is the Harness's once it is due, with no reminder first; a guided agent's is reminded first
// (DESIGN-COMPUTE §20.6, Q-HARN-33).
func TestHarnessModeLeanSummaryIsMechanicalWhenDue(t *testing.T) {
	settings := DefaultSkillSettings()
	if settings.SummaryReminderCount < 1 {
		t.Fatal("the default settings remind no summary")
	}
	guided := NewAgentSummaryClock(settings, 0)
	lean := NewAgentSummaryClock(settings, 0)
	due := testHarnessTime.Add(guided.Interval())
	for _, clock := range []*AgentSummaryClock{guided, lean} {
		clock.TurnStart(testHarnessTime)
	}
	if outcome := guided.TurnEnd(due); !outcome.Remind || outcome.Mechanical {
		t.Fatalf("the guided agent's first due turn: %+v", outcome)
	}
	if outcome := lean.TurnEndUnreminded(due); outcome.Remind || !outcome.Mechanical {
		t.Fatalf("the lean agent's first due turn: %+v", outcome)
	}
	if active, reminders := lean.State(); active != 0 || reminders != 0 {
		t.Fatalf("the lean cadence did not start again: %s and %d reminders", active, reminders)
	}
	lean.TurnStart(due)
	if outcome := lean.TurnEndUnreminded(due.Add(time.Second)); outcome.Remind || outcome.Mechanical {
		t.Fatalf("a lean turn with no summary due: %+v", outcome)
	}
}

// The entry ur harness takes, a confirmed person's harness.agent and harness.prompt through the daemon's methods: an
// agent named on the measured model journals the lean prompt and tools and its prompt reaches the provider with them;
// one on the unmeasured model journals the guided prompt and the profile's tools; both keep the guided cap, and only
// the guided one takes plan reminders. A signed repin between a prompt's render and its admission sends nothing on
// the stale selection, and the turn ends on the replacement's pin in its mode.
func TestHarnessModeThroughTheDaemonMethods(t *testing.T) {
	world := newHarnessModeTestWorld(t)
	methods := map[string]*DaemonMethod{}
	for _, method := range harnessDaemonMethods(&harnessDaemonSource{
		harness: func(call *DaemonCall) (*Harness, error) {
			return world.harness, nil
		},
		underHarness: func(ctx context.Context, call *DaemonCall) bool {
			return false
		},
	}) {
		methods[method.Name] = method
	}
	person := &testHarnessCaller{pid: 4242, confirmed: true}
	open := func(name string, model string) *harnessAgent {
		t.Helper()
		reply := &HarnessAgentReply{}
		if err := person.call(methods[HarnessDaemonMethodAgent], &HarnessAgentParams{Name: name, Model: model}, reply); err != nil {
			t.Fatal(err)
		}
		agentId, err := ParseId(reply.Agent)
		if err != nil {
			t.Fatal(err)
		}
		agent, ok := world.harness.Agent(agentId)
		if !ok || reply.Model != model {
			t.Fatalf("harness.agent answered %+v", reply)
		}
		return agent.(*harnessAgent)
	}
	prompt := func(agent *harnessAgent, text string) {
		t.Helper()
		log := harnessCollect(t, agent)
		reply := &HarnessPromptReply{}
		if err := person.call(methods[HarnessDaemonMethodPrompt], &HarnessPromptParams{Agent: agent.Id().String(), Text: text}, reply); err != nil {
			t.Fatal(err)
		}
		if reply.Untrusted {
			t.Fatal("the person's prompt was taken as untrusted")
		}
		log.until(t, HarnessEventAgentSettled)
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	journaledSystem := func(agent *harnessAgent) (string, []string) {
		t.Helper()
		for _, entry := range world.journal.entries(agent.run.Id(), HarnessPiEntryMessage) {
			if message := entry.Message(); message.Role() == HarnessPiRoleSystem {
				skill, _ := harnessSystemSkillText(message)
				tools := []*HarnessPiTool{}
				message.object.decode("toolsAdded", &tools)
				names := []string{}
				for _, tool := range tools {
					names = append(names, tool.Name)
				}
				return skill, names
			}
		}
		t.Fatal("no system message journaled")
		return "", nil
	}

	lean := open("lean-agent", harnessModeTestLeanModel)
	guided := open("guided-agent", harnessModeTestGuidedModel)
	leanPrompt := lean.saltLine + "\n" + harnessLeanPrompt + "\n\n" + harnessModeTestSkillText
	leanTools := []string{"read", "ls", "find", "grep", AgentToolWorkPlan}
	if skill, tools := journaledSystem(lean); skill != leanPrompt || !slices.Equal(tools, leanTools) {
		t.Fatalf("the lean agent's system message:\n%s\n%v", skill, tools)
	}
	if skill, tools := journaledSystem(guided); skill != guided.saltLine+"\n"+harnessModeTestSkillText ||
		len(tools) != 6 || !slices.Contains(tools, "find") || !slices.Contains(tools, HarnessToolAgentWait) {
		t.Fatalf("the guided agent's system message:\n%s\n%v", skill, tools)
	}
	settings := DefaultHarnessSettings()
	if lean.maxTurns != settings.MaxTurnCount || guided.maxTurns != settings.MaxTurnCount {
		t.Fatalf("caps %d and %d", lean.maxTurns, guided.maxTurns)
	}
	if lean.canRemindWorkPlan() || !guided.canRemindWorkPlan() {
		t.Fatal("only the guided agent takes plan reminders")
	}

	prompt(lean, "Name a color.")
	calls := world.check.direct.called()
	if len(calls) != 1 {
		t.Fatalf("%d provider calls", len(calls))
	}
	if system, tools := harnessModeTestRequest(t, calls[0].Request); system != leanPrompt || !slices.Equal(tools, leanTools) {
		t.Fatalf("the provider received:\n%s\n%v", system, tools)
	}

	replacement := testInferHarnessModeReplacement(t)
	world.router.beforeAdmission = func() {
		world.check.policy.setPolicy(replacement, nil)
	}
	prompt(lean, "Name a shape.")
	calls = world.check.direct.called()
	if len(calls) != 2 || world.check.dispatched() != 2 || world.router.admissions != 3 {
		t.Fatalf("%d provider calls after %d admissions", world.check.dispatched(), world.router.admissions)
	}
	if call := calls[1]; call.Policy != replacement || call.Entry.HarnessMode != HarnessModeGuided ||
		call.Entry.Remote.ProviderModelId != "test/repinned-model" || testHarnessLastUserText(call.Request) != "Name a shape." {
		t.Fatalf("the retry: %+v", call.Entry)
	}
	if system, _ := harnessModeTestRequest(t, calls[1].Request); system != lean.saltLine+"\n"+harnessModeTestSkillText {
		t.Fatalf("the retry's prompt:\n%s", system)
	}
}

// A restarted Harness takes a lean run up in the mode its record names, though the signed policy measures no mode
// for the model since: the reopened agent is lean with the lean tools, and its next call records the policy's change
// to guided before it sends the guided prompt on the replacement's pin.
func TestHarnessModeReopenTakesTheRecordedMode(t *testing.T) {
	world := newHarnessModeTestWorld(t)
	agent := world.agent(t, harnessModeTestLeanModel)
	world.prompt(t, agent, "Name a color.")
	if runs, _ := world.openRuns.List(); len(runs) != 1 {
		t.Fatalf("the registry holds %d runs", len(runs))
	}
	replacement := testInferHarnessModeReplacement(t)
	world.check.policy.setPolicy(replacement, nil)

	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Runs: world.runs,
		Skill: &harnessTestSkill{text: harnessModeTestSkillText}, Clock: newHarnessTestClock(), Tools: world.tools,
		TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), OpenRuns: world.openRuns, RunReader: world.journal})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(t.Context())
	if err != nil || len(reopened) != 1 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	again := reopened[0].(*harnessAgent)
	if again.Run().Id() != agent.Run().Id() || !again.leanMode() || again.canRemindWorkPlan() {
		t.Fatal("the reopened run did not take its recorded lean mode")
	}
	if want := []string{"read", "ls", "find", "grep", AgentToolWorkPlan}; !slices.Equal(again.toolSet.names, want) {
		t.Fatalf("the reopened lean tools: %v", again.toolSet.names)
	}
	world.prompt(t, again, "Name a shape.")
	calls := world.check.direct.called()
	if len(calls) != 2 || calls[1].Policy != replacement || calls[1].Entry.HarnessMode != HarnessModeGuided {
		t.Fatalf("%d provider calls", len(calls))
	}
	if system, _ := harnessModeTestRequest(t, calls[1].Request); system != again.saltLine+"\n"+harnessModeTestSkillText {
		t.Fatalf("the reopened run's guided prompt:\n%s", system)
	}
	changes := world.journal.entries(agent.Run().Id(), HarnessPiEntryModelChange)
	if len(changes) != 2 || changes[1].object.str("changedBy") != HarnessModelChangedByPolicy ||
		harnessModelChangeMode(changes[1]) != HarnessModeGuided || again.leanMode() {
		t.Fatalf("%d model changes after the reopened call", len(changes))
	}
}

// A run that changed models keeps its recorded selection across a restart and waits if that model disappears.
func TestHarnessModeReopenWaitsForTheRecordedModel(t *testing.T) {
	world := newHarnessModeTestWorld(t)
	agent := world.agent(t, harnessModeTestLeanModel)
	if err := agent.SetModel(harnessModeTestGuidedModel); err != nil {
		t.Fatal(err)
	}
	world.prompt(t, agent, "Name a shape.")
	if agent.currentModel() != harnessModeTestGuidedModel {
		t.Fatalf("the run changed to %q", agent.currentModel())
	}
	catalog := world.check.router.remoteCatalog
	initial := testInferHarnessModeResolution(t, world.check, harnessModeTestLeanModel)
	world.check.router.remoteCatalog = &testInferRemoteCatalog{entries: []*InferCatalogEntry{initial.Entry}}

	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Runs: world.runs,
		Skill: &harnessTestSkill{text: harnessModeTestSkillText}, Clock: newHarnessTestClock(), Tools: world.tools,
		TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), OpenRuns: world.openRuns, RunReader: world.journal})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	if reopened, err := restarted.Reopen(t.Context()); len(reopened) != 0 || !errors.Is(err, ErrInferModelUnknown) {
		t.Fatalf("reopened %d runs with the recorded model missing: %v", len(reopened), err)
	}
	world.check.router.remoteCatalog = catalog
	reopened, err := restarted.Reopen(t.Context())
	if len(reopened) != 1 || err != nil || reopened[0].Run().Id() != agent.Run().Id() ||
		reopened[0].(*harnessAgent).currentModel() != harnessModeTestGuidedModel {
		t.Fatalf("did not reopen the run on its recorded model: %d runs, %v", len(reopened), err)
	}
}

// The open and restarted agent keep the previous path after the intent, model_change or first system batch journals.
func TestHarnessModeReopenRecoversAnInterruptedTransition(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.SystemToolByteCount = 1
	extra := map[string]*HarnessToolSpec{"extra": harnessModeTestWideTool("extra", 1)}
	for _, appended := range []int{1, 2, 3} {
		world := newHarnessModeTestWorldWith(t, settings, extra)
		agent := world.agent(t, harnessModeTestLeanModel)
		leafId, systemId := agent.leafNodeId, agent.systemNodeId
		if err := agent.SetModel(harnessModeTestGuidedModel); err != nil {
			t.Fatal(err)
		}
		world.journal.stateLock.Lock()
		world.journal.refuseAt = len(world.journal.nodes) + appended
		world.journal.stateLock.Unlock()
		if err := agent.applyPendingModel(t.Context()); !errors.Is(err, errHarnessModeTestJournal) {
			t.Fatalf("after %d transition entries the journal answered %v", appended, err)
		}
		if agent.leafNodeId != leafId || agent.systemNodeId != systemId || !agent.leanMode() {
			t.Errorf("the active path changed after %d transition entries", appended)
		}

		restarted, err := NewHarness(&HarnessArgs{Settings: settings, Router: world.router, Journal: world.journal, Runs: world.runs,
			Skill: &harnessTestSkill{text: harnessModeTestSkillText}, Clock: newHarnessTestClock(), Tools: world.tools,
			TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), OpenRuns: world.openRuns, RunReader: world.journal})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(restarted.Close)
		reopened, err := restarted.Reopen(t.Context())
		if err != nil || len(reopened) != 1 {
			t.Fatalf("reopened %d runs after %d transition entries: %v", len(reopened), appended, err)
		}
		again := reopened[0].(*harnessAgent)
		if again.leafNodeId != leafId || again.systemNodeId != systemId || !again.leanMode() || again.currentModel() != harnessModeTestLeanModel {
			t.Fatalf("reopened the interrupted branch after %d transition entries", appended)
		}
		world.prompt(t, again, "Name a shape.")
		calls := world.check.direct.called()
		if len(calls) != 1 {
			t.Fatalf("got %d direct calls after recovering %d transition entries", len(calls), appended)
		}
		system, tools := harnessModeTestRequest(t, calls[0].Request)
		if system != again.saltLine+"\n"+harnessLeanPrompt+"\n\n"+harnessModeTestSkillText || !slices.Equal(tools, agent.toolSet.names) {
			t.Errorf("the recovered call included an interrupted transition after %d entries", appended)
		}
	}
}

// The native recorder writes stage two for a new model once its complete mode patch is durable.
func TestHarnessModeRecordsStageTwoAfterTheCompleteTransition(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.SystemToolByteCount = 1
	extra := map[string]*HarnessToolSpec{"extra": harnessModeTestWideTool("extra", 1)}
	world := newHarnessModeTestWorldWith(t, settings, extra)
	journal := world.journal.HarnessContextJournal.(*harnessSessionJournal)
	recorder := newHarnessRecorder(&harnessRecorderArgs{Writer: func() (RecordWriter, error) { return world.record, nil },
		Clock: world.harness.clock, Runs: world.runs}, journal)
	recorder.bind(world.harness)
	agent := world.agent(t, harnessModeTestLeanModel)
	world.prompt(t, agent, "Name a color.")
	if err := agent.SetModel(harnessModeTestGuidedModel); err != nil {
		t.Fatal(err)
	}
	world.journal.stateLock.Lock()
	world.journal.refuseAt = len(world.journal.nodes) + 3
	world.journal.stateLock.Unlock()
	if err := agent.applyPendingModel(t.Context()); !errors.Is(err, errHarnessModeTestJournal) {
		t.Fatalf("after the first system batch the journal answered %v", err)
	}
	if contexts, _ := world.record.ofKind(RecordKindContext); len(contexts) != 1 {
		t.Errorf("the interrupted selection wrote %d context records, including stage one", len(contexts))
	}

	if err := agent.SetModel(harnessModeTestGuidedModel); err != nil {
		t.Fatal(err)
	}
	if err := agent.applyPendingModel(t.Context()); err != nil {
		t.Fatal(err)
	}
	contexts, contextRefs := world.record.ofKind(RecordKindContext)
	_, sessionRefs := world.record.ofKind(RecordKindSessionEntry)
	if len(contexts) != 2 || len(sessionRefs) == 0 || contextRefs[1].Seq <= sessionRefs[len(sessionRefs)-1].Seq {
		t.Fatalf("got %d context entries, expected one at start and one after the last system batch", len(contexts))
	}
	stageTwo := harnessRecordBody(t, contexts[1], &protocol.ContextBody{})
	if stageTwo.GetStage() != 2 || stageTwo.GetModel() != harnessModeTestGuidedModel ||
		!slices.Equal(stageTwo.GetPrompts(), []string{"Name a color."}) {
		t.Fatalf("the completed selection's context is %v", stageTwo)
	}
}

// A continuation may attach to a complete native mode change and refuses a partially written parent path.
func TestHarnessModeContinueRefusesAnInterruptedParent(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.SystemToolByteCount = 1
	extra := map[string]*HarnessToolSpec{"extra": harnessModeTestWideTool("extra", 1)}
	world := newHarnessModeTestWorldWith(t, settings, extra)
	agent := world.agent(t, harnessModeTestLeanModel)
	if err := agent.SetModel(harnessModeTestGuidedModel); err != nil {
		t.Fatal(err)
	}
	world.journal.stateLock.Lock()
	world.journal.refuseAt = len(world.journal.nodes) + 3
	world.journal.stateLock.Unlock()
	if err := agent.applyPendingModel(t.Context()); !errors.Is(err, errHarnessModeTestJournal) {
		t.Fatalf("after the first system batch the journal answered %v", err)
	}
	partial := world.systems(agent)
	parent := &HarnessContinuation{ParentRunId: agent.Run().Id(), ParentNodeId: partial[len(partial)-1].Id()}
	world.harness.journal = world.journal.HarnessContextJournal
	spec := &HarnessAgentSpec{Model: harnessModeTestGuidedModel, Budget: &HarnessBudget{Id: NewId()}}
	if continued, err := world.harness.Continue(t.Context(), spec, parent); continued != nil || !errors.Is(err, ErrSessionContinueRefused) {
		t.Fatalf("continued an interrupted mode change: %v", err)
	}
	if runs, err := world.openRuns.List(); len(runs) != 1 || err != nil {
		t.Fatalf("the registry holds %d runs after the refusal: %v", len(runs), err)
	}

	if err := agent.SetModel(harnessModeTestGuidedModel); err != nil {
		t.Fatal(err)
	}
	if err := agent.applyPendingModel(t.Context()); err != nil {
		t.Fatal(err)
	}
	parent.ParentNodeId = agent.leafNodeId
	continued, err := world.harness.Continue(t.Context(), spec, parent)
	if err != nil || continued == nil {
		t.Fatalf("the completed mode change could not be continued: %v", err)
	}
	world.prompt(t, continued.(*harnessAgent), "Name a color.")
	if calls := world.check.tee.called(); len(calls) != 1 || calls[0].Name != harnessModeTestGuidedModel {
		t.Fatalf("the continued run reached %d calls on the guided provider", len(calls))
	}
}

// Declarations past what one system message carries go in the system messages right after it, each within
// HarnessSettings.SystemToolByteCount, at a run's start and at a change of mode: the session journal refuses them all in
// one message and takes the chain, each call renders every declared tool in order, and a restart reads them back.
func TestHarnessModeSplitsDeclarationsPastOneSystemMessage(t *testing.T) {
	// six tools of about 3 KiB each, past the session item's 16 KiB together
	wide := map[string]*HarnessToolSpec{}
	for _, name := range []string{"wide_a", "wide_b", "wide_c", "wide_d", "wide_e", "wide_f"} {
		wide[name] = harnessModeTestWideTool(name, 120)
	}
	whole := DefaultHarnessSettings()
	whole.SystemToolByteCount = 0
	refusing := newHarnessModeTestWorldWith(t, whole, wide)
	_, err := refusing.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessModeTestGuidedModel,
		Budget: &HarnessBudget{Id: NewId()}})
	if !errors.Is(err, ErrSessionNodeRefused) {
		t.Fatalf("a guided start declaring every tool in one system message: %v", err)
	}

	world := newHarnessModeTestWorldWith(t, nil, wide)
	settings := world.harness.settings
	guided := world.agent(t, harnessModeTestGuidedModel)
	started := world.systems(guided)
	guidedTools := slices.Sorted(maps.Keys(world.tools))
	if declared := harnessModeTestDeclared(t, settings, started); len(started) < 2 || !slices.Equal(declared, guidedTools) {
		t.Fatalf("the guided start declares %v in %d system messages", declared, len(started))
	}
	if skill, ok := harnessSystemSkillText(started[0].Message()); !ok || skill != guided.saltLine+"\n"+harnessModeTestSkillText {
		t.Fatalf("the guided start's first system message sets %q", skill)
	}
	changes := world.journal.entries(guided.run.Id(), HarnessPiEntryModelChange)
	if len(changes) != 1 {
		t.Fatalf("%d model changes at the start", len(changes))
	}
	last := started[len(started)-1].Id()
	if parentId, _ := changes[0].ParentId(); parentId != last || guided.systemNodeId != last {
		t.Fatal("the run's first model_change does not follow the last of its system messages")
	}
	system, tools := harnessModeTestRequest(t, harnessModeTestRender(t, guided, "Name a color.").request)
	if system != guided.saltLine+"\n"+harnessModeTestSkillText || !slices.Equal(tools, guidedTools) {
		t.Fatalf("the guided call renders %v:\n%s", tools, system)
	}

	// a lean run moved to the guided model adds the guided set's other tools in the mode's patch and the messages after it
	lean := world.agent(t, harnessModeTestLeanModel)
	leanTools := []string{"read", "ls", "find", "grep", AgentToolWorkPlan}
	if started := world.systems(lean); len(started) != 1 || !slices.Equal(harnessModeTestDeclared(t, settings, started), leanTools) {
		t.Fatalf("the lean start's %d system messages", len(started))
	}
	if err := lean.SetModel(harnessModeTestGuidedModel); err != nil {
		t.Fatal(err)
	}
	if err := lean.applyPendingModel(t.Context()); err != nil {
		t.Fatal(err)
	}
	patched := world.systems(lean)[1:]
	added := []string{}
	for _, name := range guidedTools {
		if !slices.Contains(leanTools, name) {
			added = append(added, name)
		}
	}
	if declared := harnessModeTestDeclared(t, settings, patched); len(patched) < 2 || !slices.Equal(declared, added) {
		t.Fatalf("the mode change declares %v in %d system messages", declared, len(patched))
	}
	changes = world.journal.entries(lean.run.Id(), HarnessPiEntryModelChange)
	if parentId, _ := patched[0].ParentId(); len(changes) != 2 || parentId != changes[1].Id() ||
		harnessModelChangeMode(changes[1]) != HarnessModeGuided || lean.systemNodeId != patched[len(patched)-1].Id() {
		t.Fatal("the guided patch does not hang from the person's model change")
	}
	moved := append(slices.Clone(leanTools), added...)
	system, tools = harnessModeTestRequest(t, harnessModeTestRender(t, lean, "Name a shape.").request)
	if system != lean.saltLine+"\n"+harnessModeTestSkillText || !slices.Equal(tools, moved) {
		t.Fatalf("the moved call renders %v:\n%s", tools, system)
	}

	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Runs: world.runs,
		Skill: &harnessTestSkill{text: harnessModeTestSkillText}, Clock: newHarnessTestClock(), Tools: world.tools,
		TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), OpenRuns: world.openRuns, RunReader: world.journal})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(t.Context())
	if err != nil || len(reopened) != 2 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	for _, agent := range reopened {
		again := agent.(*harnessAgent)
		before, want := guided, guidedTools
		if again.run.Id() == lean.run.Id() {
			before, want = lean, moved
		}
		if again.systemNodeId != before.systemNodeId || again.contextMode() != HarnessModeGuided {
			t.Fatalf("the reopened run's system message %q, %s", again.systemNodeId, again.contextMode())
		}
		system, tools := harnessModeTestRequest(t, harnessModeTestRender(t, again, "Name a size.").request)
		if system != before.saltLine+"\n"+harnessModeTestSkillText || !slices.Equal(tools, want) {
			t.Fatalf("the reopened call renders %v:\n%s", tools, system)
		}
	}
}

// A mode change whose added declaration does not fit the session record's item even on its own is refused before any
// of it is written, as a start refuses one (TestHarnessUnrecordableToolDoesNotWritePartialSystem): the person's change
// answers model_refused, the run journals no transition, model_change or system message, keeps its model and mode, and
// its next call runs as before.
func TestHarnessModeChangeRefusesAnUnrecordableDeclarationWhole(t *testing.T) {
	const hugeTool = "huge"
	// about 25 KiB of short schema members in one declaration, past the session item's cap with nothing to cut apart
	world := newHarnessModeTestWorldWith(t, nil, map[string]*HarnessToolSpec{hugeTool: harnessModeTestWideTool(hugeTool, 1000)})
	settings := world.harness.settings
	// a guided budget of the whole window, so only the session record can refuse the guided set
	world.check.settings.ToolBudgetWindowDivisor = 1
	selection := testInferHarnessModeResolution(t, world.check, harnessModeTestGuidedModel)
	guidedSet, err := newHarnessModeToolSet(settings, world.harness.tools, HarnessModeGuided, HarnessProfileLocal, nil,
		harnessModeTestSkillText, selection.Entry.ToolBudget)
	if err != nil || !slices.Contains(guidedSet.names, hugeTool) {
		t.Fatalf("the fixture's guided set must fit the model's budget with the wide tool: %v", err)
	}
	tool, err := world.tools[hugeTool].New(world.harness)
	if err != nil {
		t.Fatal(err)
	}
	huge := &HarnessPiTool{Name: hugeTool, Description: tool.Description(), Parameters: tool.Schema()}
	if encoded, err := json.Marshal(huge); err != nil || len(encoded) <= DefaultSessionSettings().Body.SessionItemByteCount {
		t.Fatalf("the fixture's declaration must pass the session item's cap on its own: %d bytes, %v", len(encoded), err)
	}

	lean := world.agent(t, harnessModeTestLeanModel)
	leanTools := []string{"read", "ls", "find", "grep", AgentToolWorkPlan}
	started := world.systems(lean)
	if len(started) != 1 || !slices.Equal(harnessModeTestDeclared(t, settings, started), leanTools) {
		t.Fatalf("the lean start's %d system messages", len(started))
	}
	journaled := func() int {
		world.journal.stateLock.Lock()
		defer world.journal.stateLock.Unlock()
		return len(world.journal.nodes)
	}
	before := journaled()
	systemNodeId, leafNodeId := lean.systemNodeId, lean.leafNodeId

	if err := lean.SetModel(harnessModeTestGuidedModel); err != nil {
		t.Fatal(err)
	}
	err = lean.applyPendingModel(t.Context())
	if InferErrorCodeOf(err) != InferErrorModelRefused {
		t.Fatalf("a mode change with an unrecordable declaration: %v", err)
	}
	if after := journaled(); after != before {
		t.Fatalf("the refused mode change journaled %d nodes", after-before)
	}
	for _, entry := range world.journal.entries(lean.run.Id(), HarnessPiEntryCustom) {
		if _, transition := harnessModeTransitionTail(entry); transition {
			t.Fatal("the refused mode change left a transition behind")
		}
	}
	if changes := world.journal.entries(lean.run.Id(), HarnessPiEntryModelChange); len(changes) != 1 {
		t.Fatalf("%d model changes after the refused one", len(changes))
	}
	if lean.contextMode() != HarnessModeLean || lean.currentModel() != harnessModeTestLeanModel ||
		lean.systemNodeId != systemNodeId || lean.leafNodeId != leafNodeId || slices.Contains(lean.toolSet.names, hugeTool) {
		t.Fatalf("the refused mode change moved the run: %s on %s", lean.contextMode(), lean.currentModel())
	}

	world.prompt(t, lean, "Name a color.")
	calls := world.check.direct.called()
	if len(calls) != 1 {
		t.Fatalf("the lean run reached %d calls after the refused change", len(calls))
	}
	if _, tools := harnessModeTestRequest(t, calls[0].Request); !slices.Equal(tools, leanTools) {
		t.Fatalf("the lean call after the refused change declares %v", tools)
	}
}
