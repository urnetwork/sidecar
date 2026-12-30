//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The Harness strengths through the Sidecar's router and the signed-policy fixture (harness_strength_dispatch.go): the weak
// and strong prompt, tools and record from a run's start, a repin between a call's render and its admission, and a
// person's model change to one with a different default.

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
	// weak in the measured policy, its pin moved and unmeasured in the replacement
	harnessStrengthTestWeakModel = "directtest-test-model-35b-high"
	// unmeasured, so strong
	harnessStrengthTestStrongModel = "teetest-test-model-27b-high"
	harnessStrengthTestSkillText   = "Answer briefly."
)

var errHarnessStrengthTestJournal = errors.New("planted Harness journal interruption")

// The Sidecar's router with a change made as one call reaches admission, after its context was built and rendered.
type harnessStrengthTestRouter struct {
	*harnessSidecarRouter
	// The API every model speaks; empty leaves each route's own.
	form InferApiForm

	stateLock       sync.Mutex
	beforeAdmission func()
	admissions      int
}

// The API model speaks.
func (self *harnessStrengthTestRouter) apiForm(model string, entry *InferCatalogEntry) InferApiForm {
	if self.form != "" {
		return self.form
	}
	return self.harnessSidecarRouter.apiForm(model, entry)
}

// Makes the armed change, then admits as the Sidecar's router does.
func (self *harnessStrengthTestRouter) inferObserved(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, observed *inferDispatchedCall) (<-chan *InferEvent, error) {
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
type harnessStrengthTestJournal struct {
	HarnessContextJournal

	stateLock sync.Mutex
	nodes     []*HarnessJournalNode
	refuseAt  int
}

// Keeps node, then journals it.
func (self *harnessStrengthTestJournal) Journal(ctx context.Context, node *HarnessJournalNode) error {
	self.stateLock.Lock()
	if 0 < self.refuseAt && len(self.nodes) == self.refuseAt {
		self.refuseAt = 0
		self.stateLock.Unlock()
		return errHarnessStrengthTestJournal
	}
	self.nodes = append(self.nodes, node)
	self.stateLock.Unlock()
	return self.HarnessContextJournal.Journal(ctx, node)
}

// Checks a system item as the session journal under it does, so the Harness's check before it writes a system message
// reaches the session record's real item format here too.
func (self *harnessStrengthTestJournal) checkSystemItem(runId Id, entry *HarnessPiEntry, continued bool) error {
	checker, ok := self.HarnessContextJournal.(interface {
		checkSystemItem(runId Id, entry *HarnessPiEntry, continued bool) error
	})
	if !ok {
		return nil
	}
	return checker.checkSystemItem(runId, entry, continued)
}

// The entries of runId's nodes of entryType, in journal order.
func (self *harnessStrengthTestJournal) entries(runId Id, entryType HarnessPiEntryType) []*HarnessPiEntry {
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
func (self *harnessStrengthTestJournal) Nodes(ctx context.Context, runId Id) ([]*HarnessJournalNode, error) {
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
func (self *harnessStrengthTestJournal) Reopened(ctx context.Context, runId Id, nodes []*HarnessJournalNode) error {
	reopener, ok := self.HarnessContextJournal.(harnessJournalReopener)
	if !ok {
		return nil
	}
	return reopener.Reopened(ctx, runId, nodes)
}

// A Harness on the signed-policy fixture's router through a Sidecar, the session journal and a few file and plan
// tools, with an open-run registry a restart reads.
type harnessStrengthTestWorld struct {
	check    *testInferCheckWorld
	measured *ComputePolicy
	router   *harnessStrengthTestRouter
	journal  *harnessStrengthTestJournal
	record   *harnessTestRecordLog
	runs     HarnessRunStore
	tools    map[string]*HarnessToolSpec
	openRuns *harnessTestOpenRuns
	harness  *Harness
}

// The world, as its type says.
func newHarnessStrengthTestWorld(t *testing.T) *harnessStrengthTestWorld {
	t.Helper()
	return newHarnessStrengthTestWorldWith(t, nil, nil)
}

// The world under settings, nil for the defaults, with extra tools beside the file and plan tools.
func newHarnessStrengthTestWorldWith(t *testing.T, settings *HarnessSettings, extra map[string]*HarnessToolSpec) *harnessStrengthTestWorld {
	t.Helper()
	check, measured, _ := testInferHarnessStrengthCheck(t)
	host := &Sidecar{log: NewNoopLogger()}
	registration := newSidecarComputeRegistration(computeInferComponentName, func(_ *Sidecar) (*sidecarInfer, error) {
		return &sidecarInfer{router: check.router}, nil
	}, nil)
	host.compute.Store(newSidecarComputeComponents(host, []*sidecarComputeRegistration{registration}))
	t.Cleanup(host.closeComputeComponents)
	router := &harnessStrengthTestRouter{harnessSidecarRouter: &harnessSidecarRouter{sidecar: host}}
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
	journal := &harnessStrengthTestJournal{
		HarnessContextJournal: newHarnessSessionJournal(func() (harnessSessionStore, error) { return sessions, nil }),
	}
	tools := map[string]*HarnessToolSpec{}
	// Find is part of the small set. Keep one strong-only tool to check
	// which declarations the recorded strength permits after a repin.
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
		Settings: settings, Router: router, Journal: journal, Runs: runs, Skill: &harnessTestSkill{text: harnessStrengthTestSkillText},
		Clock: newHarnessTestClock(), Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
		OpenRuns: openRuns, RunReader: journal,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	harness.reviewSettings = harnessTestSingleWorkerSettings
	return &harnessStrengthTestWorld{check: check, measured: measured, router: router, journal: journal, record: record, runs: runs, tools: tools,
		openRuns: openRuns, harness: harness}
}

// An agent on model with a budget.
func (self *harnessStrengthTestWorld) agent(t *testing.T, model string) *harnessAgent {
	t.Helper()
	started, err := self.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: model, Budget: &HarnessBudget{Id: NewId()}})
	if err != nil {
		t.Fatal(err)
	}
	return started.(*harnessAgent)
}

// Runs one prompt to its end.
func (self *harnessStrengthTestWorld) prompt(t *testing.T, agent *harnessAgent, text string) {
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
func harnessStrengthTestRequest(t *testing.T, request *InferRequest) (string, []string) {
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
func harnessStrengthTestRender(t *testing.T, agent *harnessAgent, prompt string) *harnessTurnCall {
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
func harnessStrengthTestWideTool(name string, properties int) *HarnessToolSpec {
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
func (self *harnessStrengthTestWorld) systems(agent *harnessAgent) []*HarnessPiEntry {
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
func harnessStrengthTestDeclared(t *testing.T, settings *HarnessSettings, chain []*HarnessPiEntry) []string {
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

// The strengths from the signed record at an agent's start, through the normal NewAgent entry: the weak model gets the
// verbatim weak prompt then the skill, the small set's tools, the strong cap and no reminders; the unmeasured model
// keeps the strong prompt, the profile's set, the cap and the plan reminder; each run's first model_change records the
// strength, and the weak call reaches the provider with exactly that prompt and those tools.
func TestHarnessStrengthStartsFromTheSignedRecord(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
	weak := world.agent(t, harnessStrengthTestWeakModel)
	strong := world.agent(t, harnessStrengthTestStrongModel)

	if weak.contextStrength() != HarnessStrengthWeak || strong.contextStrength() != HarnessStrengthStrong {
		t.Fatalf("strengths: %s and %s", weak.contextStrength(), strong.contextStrength())
	}
	for agent, want := range map[*harnessAgent]HarnessStrength{weak: HarnessStrengthWeak, strong: HarnessStrengthStrong} {
		changes := world.journal.entries(agent.run.Id(), HarnessPiEntryModelChange)
		if len(changes) != 1 || harnessModelChangeStrength(changes[0]) != want ||
			changes[0].object.str(harnessModelChangeStrengthMember) != string(want) {
			t.Fatalf("the run's first model_change does not record %s", want)
		}
		source := "default"
		if want == HarnessStrengthWeak {
			source = "measurement"
		}
		if changes[0].object.str("harnessSource") != source || harnessAgentReplyOf(agent, false).Strength != want {
			t.Fatalf("the run lost its %s strength or its source %s", want, source)
		}
		if agent.maxTurns != DefaultHarnessSettings().MaxTurnCount {
			t.Fatalf("a %s agent's cap is %d", want, agent.maxTurns)
		}
	}

	weakSystem, weakTools := harnessStrengthTestRequest(t, harnessStrengthTestRender(t, weak, "Name a color.").request)
	if want := testHarnessSystem(weak, harnessWeakPrompt+"\n\n"+harnessStrengthTestSkillText); weakSystem != want {
		t.Fatalf("the weak prompt:\n%s", weakSystem)
	}
	if want := []string{"read", AgentToolWorkPlan}; !slices.Equal(weakTools, want) {
		t.Fatalf("the weak tools: %v", weakTools)
	}
	strongSystem, strongTools := harnessStrengthTestRequest(t, harnessStrengthTestRender(t, strong, "Name a color.").request)
	if want := testHarnessSystem(strong, harnessStrengthTestSkillText+"\n\n"+harnessStrongLimits); strongSystem != want || strings.Contains(strongSystem, "tools_load") {
		t.Fatalf("the strong prompt:\n%s", strongSystem)
	}
	if !slices.Contains(strongTools, "find") || !slices.Contains(strongTools, AgentToolWorkPlan) ||
		!slices.Contains(strongTools, HarnessToolAgentWait) || len(strongTools) != 6 {
		t.Fatalf("the strong tools: %v", strongTools)
	}
	if weak.canRemindWorkPlan() || !strong.canRemindWorkPlan() {
		t.Fatal("only the strong agent takes plan reminders")
	}

	world.prompt(t, weak, "Name a shape.")
	calls := world.check.direct.called()
	if len(calls) != 1 || calls[0].Name != harnessStrengthTestWeakModel || calls[0].Entry.HarnessStrength != HarnessStrengthWeak {
		t.Fatalf("the weak turn reached %d calls", len(calls))
	}
	sentSystem, sentTools := harnessStrengthTestRequest(t, calls[0].Request)
	if sentSystem != weakSystem || !slices.Equal(sentTools, weakTools) {
		t.Fatalf("the provider received another prompt or tools:\n%s\n%v", sentSystem, sentTools)
	}
}

// Starting or reopening a weak run requires a budget that holds its tools, weak prompt and skill.
func TestHarnessStrengthCountsTheWeakPromptInTheToolBudget(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
	started, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessStrengthTestWeakModel, Tools: []string{"read"},
		Budget: &HarnessBudget{Id: NewId()}})
	if err != nil {
		t.Fatal(err)
	}
	toolSet := started.(*harnessAgent).toolSet
	settings := world.harness.settings
	toolsAndSkillTokens := toolSet.tokens(settings, harnessStrengthTestSkillText)
	weakTokens := toolSet.tokens(settings, harnessWeakPrompt+"\n\n"+harnessStrengthTestSkillText)
	selection := testInferHarnessStrengthResolution(t, world.check, harnessStrengthTestWeakModel)
	targetBudget := (toolsAndSkillTokens + weakTokens) / 2
	world.check.settings.ToolBudgetWindowDivisor = selection.Entry.ContextWindow / targetBudget
	selection = testInferHarnessStrengthResolution(t, world.check, harnessStrengthTestWeakModel)
	if budget := selection.Entry.ToolBudget; budget < toolsAndSkillTokens || weakTokens <= budget {
		t.Fatalf("fixture budget %d must hold %d tool and skill tokens but fewer than %d with the weak prompt", budget, toolsAndSkillTokens, weakTokens)
	}

	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Runs: world.runs,
		Skill: &harnessTestSkill{text: harnessStrengthTestSkillText}, Clock: newHarnessTestClock(), Tools: world.tools,
		TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), OpenRuns: world.openRuns, RunReader: world.journal})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	if reopened, err := restarted.Reopen(t.Context()); len(reopened) != 0 || !errors.Is(err, ErrHarnessToolBudget) {
		t.Errorf("reopened %d runs with a budget below the weak prompt's cost: %v", len(reopened), err)
	}
	if _, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessStrengthTestWeakModel, Tools: []string{"read"},
		Budget: &HarnessBudget{Id: NewId()}}); !errors.Is(err, ErrHarnessToolBudget) {
		t.Errorf("started a run with a budget below the weak prompt's cost: %v", err)
	}
}

// A smaller catalog budget applies to the frozen declarations on both the running and the reopened turn.
func TestHarnessStrengthRefusesRetainedToolsPastTheRefreshedBudget(t *testing.T) {
	const wideTool = "wide"
	world := newHarnessStrengthTestWorldWith(t, nil, map[string]*HarnessToolSpec{wideTool: harnessStrengthTestWideTool(wideTool, 120)})
	agent := world.agent(t, harnessStrengthTestStrongModel)
	if err := agent.SetModel(harnessStrengthTestWeakModel); err != nil {
		t.Fatal(err)
	}
	world.prompt(t, agent, "Name a shape.")
	calls := world.check.direct.called()
	if len(calls) != 1 || !slices.ContainsFunc(calls[0].Request.Tools, func(tool *InferTool) bool { return tool.Name == wideTool }) {
		t.Fatal("the new model did not receive the strong run’s original declaration")
	}
	settings := world.harness.settings
	selection := testInferHarnessStrengthResolution(t, world.check, harnessStrengthTestWeakModel)
	weakSet, err := newHarnessStrengthToolSet(settings, world.harness.tools, HarnessStrengthWeak, false, HarnessProfileLocal, nil,
		harnessStrengthTestSkillText, selection.Entry.ToolBudget)
	if err != nil {
		t.Fatal(err)
	}
	skill := harnessWeakPrompt + "\n\n" + harnessStrengthTestSkillText
	weakTokens, retainedTokens := weakSet.tokens(settings, skill), agent.toolSet.tokens(settings, harnessStrengthTestSkillText)
	targetBudget := (weakTokens + retainedTokens) / 2
	world.check.settings.ToolBudgetWindowDivisor = selection.Entry.ContextWindow / targetBudget
	selection = testInferHarnessStrengthResolution(t, world.check, harnessStrengthTestWeakModel)
	if budget := selection.Entry.ToolBudget; budget < weakTokens || retainedTokens <= budget {
		t.Fatalf("fixture budget %d must hold %d weak tokens but fewer than %d with retained declarations", budget, weakTokens, retainedTokens)
	}

	tools := maps.Clone(world.tools)
	delete(tools, wideTool)
	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Runs: world.runs,
		Skill: &harnessTestSkill{text: harnessStrengthTestSkillText}, Clock: newHarnessTestClock(), Tools: tools,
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

// A signed same-name repin that lands after the weak context was built and before admission reaches no provider: the
// turn retries on the new pin with the run's weak prompt and declarations.
func TestHarnessStrengthRepinBeforeAdmissionSendsNothing(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	weakSystemNodeId := agent.systemNodeId
	replacement := testInferHarnessStrengthReplacement(t)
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
	if call.Name != harnessStrengthTestWeakModel || call.Policy != replacement || call.Entry.HarnessStrength != HarnessStrengthStrong ||
		call.Entry.Remote.ProviderModelId != "test/repinned-model" {
		t.Fatalf("the retry was not sent on the replacement pin: %+v", call.Entry)
	}
	system, tools := harnessStrengthTestRequest(t, call.Request)
	if want := testHarnessSystem(agent, harnessWeakPrompt+"\n\n"+harnessStrengthTestSkillText); system != want {
		t.Fatalf("the retry's prompt:\n%s", system)
	}
	if !slices.Equal(tools, []string{"read", AgentToolWorkPlan}) {
		t.Fatalf("the retry's tools: %v", tools)
	}
	changes := world.journal.entries(agent.run.Id(), HarnessPiEntryModelChange)
	if len(changes) != 1 || !agent.weakHarness() || agent.systemNodeId != weakSystemNodeId || agent.canRemindWorkPlan() {
		t.Fatal("the replacement changed the running harness")
	}
	if next := world.agent(t, harnessStrengthTestWeakModel); next.weakHarness() || !next.canRemindWorkPlan() {
		t.Fatal("a new run ignored the replacement")
	}
}

// A person can switch models but cannot change the run's strength.
func TestHarnessStrengthSetModelKeepsTheRunStrength(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
	agent := world.agent(t, harnessStrengthTestStrongModel)
	if err := agent.SetModel(harnessStrengthTestWeakModel); err != nil {
		t.Fatal(err)
	}
	world.prompt(t, agent, "Name a color.")
	calls := world.check.direct.called()
	if len(calls) != 1 || calls[0].Name != harnessStrengthTestWeakModel {
		t.Fatalf("%d calls", len(calls))
	}
	system, tools := harnessStrengthTestRequest(t, calls[0].Request)
	if want := testHarnessSystem(agent, harnessStrengthTestSkillText+"\n\n"+harnessStrongLimits); system != want {
		t.Fatalf("the strong prompt after the change:\n%s", system)
	}
	if !slices.Contains(tools, "find") || !slices.Contains(tools, AgentToolWorkPlan) || !slices.Contains(tools, HarnessToolAgentWait) {
		t.Fatalf("the declared tools after the change: %v", tools)
	}
	changes := world.journal.entries(agent.run.Id(), HarnessPiEntryModelChange)
	if len(changes) != 2 || changes[1].object.str("changedBy") != HarnessModelChangedByPerson ||
		changes[1].object.str("previousModelId") != harnessStrengthTestStrongModel || harnessModelChangeStrength(changes[1]) != HarnessStrengthStrong {
		t.Fatalf("%d model changes", len(changes))
	}
	if agent.weakHarness() || !agent.canRemindWorkPlan() {
		t.Fatal("the strong agent lost plan reminders")
	}
	world.prompt(t, agent, "Name a shape.")
	if changes := world.journal.entries(agent.run.Id(), HarnessPiEntryModelChange); len(changes) != 2 {
		t.Fatalf("an unchanged record changed the strength again: %d changes", len(changes))
	}
}

// The strength a reopened run takes is its record's: the newest model_change's, strong where none names one, and the
// sections its strength changes gave.
func TestHarnessStrengthReopenReadsTheRecordedStrength(t *testing.T) {
	now := testHarnessTime
	node := func(entry *HarnessPiEntry) *HarnessJournalNode {
		return &HarnessJournalNode{Entry: entry}
	}
	system := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", now,
		NewHarnessPiSystemMessage([]*HarnessPiSection{{Name: sessionHarnessSectionFirst, Text: "strong"}}, nil, now.UnixMilli()))
	older := NewHarnessPiModelChangeEntry(NewHarnessPiEntryId(), system.Id(), now, &HarnessPiModelChange{Provider: "a", ModelId: "a-m"})
	path := []*HarnessJournalNode{node(system), node(older)}
	if harnessRecordedStrength(path) != HarnessStrengthStrong || harnessRecordedModel(path, "registered") != "a-m" {
		t.Fatal("a record naming no strength runs strong on its model")
	}
	change := NewHarnessPiModelChangeEntry(NewHarnessPiEntryId(), older.Id(), now, &HarnessPiModelChange{Provider: "a", ModelId: "a-m"})
	change.object.set("harnessMode", "lean")
	// written out of name order, as a patch's added skills follow its skill section
	written := []*HarnessPiSection{{Name: sessionHarnessSectionFirst, Text: "weak"}, {Name: "web", Text: "web skill"},
		{Name: "mail", Text: "mail skill"}}
	patch := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), change.Id(), now, NewHarnessPiSystemMessage(written, nil, now.UnixMilli()))
	user := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), patch.Id(), now, NewHarnessPiUserMessage("go", nil, now.UnixMilli()))
	path = append(path, node(change), node(patch), node(user))
	keyNodes := map[string]*HarnessJournalNode{}
	for _, held := range path {
		keyNodes[held.Entry.Id()] = held
	}
	at, sections := harnessStrengthPatches(path, keyNodes)
	if harnessRecordedStrength(path) != HarnessStrengthWeak || at != 3 || len(sections) != len(written) {
		t.Fatalf("the recorded weak harness: patch at %d, %d sections", at, len(sections))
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
	// a later strength change replaces the skill section where it stands and adds its own sections after the earlier ones
	back := NewHarnessPiModelChangeEntry(NewHarnessPiEntryId(), user.Id(), now, &HarnessPiModelChange{Provider: "a", ModelId: "a-m"})
	back.object.set("harnessMode", "guided")
	again := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), back.Id(), now, NewHarnessPiSystemMessage(
		[]*HarnessPiSection{{Name: sessionHarnessSectionFirst, Text: "strong again"}, {Name: "calendar", Text: "calendar skill"}},
		nil, now.UnixMilli()))
	path = append(path, node(back), node(again))
	keyNodes[back.Id()] = path[len(path)-2]
	keyNodes[again.Id()] = path[len(path)-1]
	at, sections = harnessStrengthPatches(path, keyNodes)
	names := []string{}
	for _, section := range sections {
		names = append(names, section.Name)
	}
	if want := []string{sessionHarnessSectionFirst, "web", "mail", "calendar"}; at != 6 || !slices.Equal(names, want) ||
		sections[0].Text != "strong again" || harnessRecordedStrength(path) != HarnessStrengthStrong {
		t.Fatalf("the merged patches: at %d, sections %v", at, names)
	}
}

// A weak agent's summary is the Harness's once it is due, with no reminder first; a strong agent's is reminded first
// (DESIGN-COMPUTE §20.6, Q-HARN-33).
func TestHarnessStrengthWeakSummaryIsMechanicalWhenDue(t *testing.T) {
	settings := DefaultSkillSettings()
	if settings.SummaryReminderCount < 1 {
		t.Fatal("the default settings remind no summary")
	}
	strong := NewAgentSummaryClock(settings, 0)
	weak := NewAgentSummaryClock(settings, 0)
	due := testHarnessTime.Add(strong.Interval())
	for _, clock := range []*AgentSummaryClock{strong, weak} {
		clock.TurnStart(testHarnessTime)
	}
	if outcome := strong.TurnEnd(due); !outcome.Remind || outcome.Mechanical {
		t.Fatalf("the strong agent's first due turn: %+v", outcome)
	}
	if outcome := weak.TurnEndUnreminded(due); outcome.Remind || !outcome.Mechanical {
		t.Fatalf("the weak agent's first due turn: %+v", outcome)
	}
	if active, reminders := weak.State(); active != 0 || reminders != 0 {
		t.Fatalf("the weak cadence did not start again: %s and %d reminders", active, reminders)
	}
	weak.TurnStart(due)
	if outcome := weak.TurnEndUnreminded(due.Add(time.Second)); outcome.Remind || outcome.Mechanical {
		t.Fatalf("a weak turn with no summary due: %+v", outcome)
	}
}

// The entry ur harness takes, a confirmed person's harness.agent and harness.prompt through the daemon's methods: an
// agent named on the measured model journals the weak prompt and tools and its prompt reaches the provider with them;
// one on the unmeasured model journals the strong prompt and the profile's tools; both keep the strong cap, and only
// the strong one takes plan reminders. A signed repin between a prompt's render and its admission sends nothing on
// the stale selection, and the turn ends on the replacement's pin with the original strength.
func TestHarnessStrengthThroughTheDaemonMethods(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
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

	weak := open("weak-agent", harnessStrengthTestWeakModel)
	strong := open("strong-agent", harnessStrengthTestStrongModel)
	weakPrompt := testHarnessSystem(weak, harnessWeakPrompt+"\n\n"+harnessStrengthTestSkillText)
	weakTools := []string{"read", AgentToolWorkPlan}
	if skill, tools := journaledSystem(weak); skill != weakPrompt || !slices.Equal(tools, weakTools) {
		t.Fatalf("the weak agent's system message:\n%s\n%v", skill, tools)
	}
	if skill, tools := journaledSystem(strong); skill != testHarnessSystem(strong, harnessStrengthTestSkillText+"\n\n"+harnessStrongLimits) ||
		len(tools) != 6 || !slices.Contains(tools, "find") || !slices.Contains(tools, HarnessToolAgentWait) {
		t.Fatalf("the strong agent's system message:\n%s\n%v", skill, tools)
	}
	settings := DefaultHarnessSettings()
	if weak.maxTurns != settings.MaxTurnCount || strong.maxTurns != settings.MaxTurnCount {
		t.Fatalf("caps %d and %d", weak.maxTurns, strong.maxTurns)
	}
	if weak.canRemindWorkPlan() || !strong.canRemindWorkPlan() {
		t.Fatal("only the strong agent takes plan reminders")
	}

	prompt(weak, "Name a color.")
	calls := world.check.direct.called()
	if len(calls) != 1 {
		t.Fatalf("%d provider calls", len(calls))
	}
	if system, tools := harnessStrengthTestRequest(t, calls[0].Request); system != weakPrompt || !slices.Equal(tools, weakTools) {
		t.Fatalf("the provider received:\n%s\n%v", system, tools)
	}

	replacement := testInferHarnessStrengthReplacement(t)
	world.router.beforeAdmission = func() {
		world.check.policy.setPolicy(replacement, nil)
	}
	prompt(weak, "Name a shape.")
	calls = world.check.direct.called()
	if len(calls) != 2 || world.check.dispatched() != 2 || world.router.admissions != 3 {
		t.Fatalf("%d provider calls after %d admissions", world.check.dispatched(), world.router.admissions)
	}
	if call := calls[1]; call.Policy != replacement || call.Entry.HarnessStrength != HarnessStrengthStrong ||
		call.Entry.Remote.ProviderModelId != "test/repinned-model" || testHarnessLastUserText(call.Request) != "Name a shape." {
		t.Fatalf("the retry: %+v", call.Entry)
	}
	if system, _ := harnessStrengthTestRequest(t, calls[1].Request); system != weakPrompt {
		t.Fatalf("the retry's prompt:\n%s", system)
	}
}

// A restarted Harness keeps the recorded strength while taking the current provider pin.
func TestHarnessStrengthReopenTakesTheRecordedStrength(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	world.prompt(t, agent, "Name a color.")
	if runs, _ := world.openRuns.List(); len(runs) != 1 {
		t.Fatalf("the registry holds %d runs", len(runs))
	}
	replacement := testInferHarnessStrengthReplacement(t)
	world.check.policy.setPolicy(replacement, nil)

	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Runs: world.runs,
		Skill: &harnessTestSkill{text: harnessStrengthTestSkillText}, Clock: newHarnessTestClock(), Tools: world.tools,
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
	if again.Run().Id() != agent.Run().Id() || !again.weakHarness() || again.canRemindWorkPlan() {
		t.Fatal("the reopened run did not take its recorded weak harness")
	}
	if want := []string{"read", AgentToolWorkPlan}; !slices.Equal(again.toolSet.names, want) {
		t.Fatalf("the reopened weak tools: %v", again.toolSet.names)
	}
	world.prompt(t, again, "Name a shape.")
	calls := world.check.direct.called()
	if len(calls) != 2 || calls[1].Policy != replacement || calls[1].Entry.HarnessStrength != HarnessStrengthStrong {
		t.Fatalf("%d provider calls", len(calls))
	}
	if system, _ := harnessStrengthTestRequest(t, calls[1].Request); system != testHarnessSystem(again, harnessWeakPrompt+"\n\n"+harnessStrengthTestSkillText) {
		t.Fatalf("the reopened run's weak prompt:\n%s", system)
	}
	changes := world.journal.entries(agent.Run().Id(), HarnessPiEntryModelChange)
	if len(changes) != 1 || harnessModelChangeStrength(changes[0]) != HarnessStrengthWeak || !again.weakHarness() {
		t.Fatalf("%d model changes after the reopened call", len(changes))
	}
}

// A run that changed models keeps its recorded selection across a restart and waits if that model disappears.
func TestHarnessStrengthReopenWaitsForTheRecordedModel(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	if err := agent.SetModel(harnessStrengthTestStrongModel); err != nil {
		t.Fatal(err)
	}
	world.prompt(t, agent, "Name a shape.")
	if agent.currentModel() != harnessStrengthTestStrongModel {
		t.Fatalf("the run changed to %q", agent.currentModel())
	}
	catalog := world.check.router.remoteCatalog
	initial := testInferHarnessStrengthResolution(t, world.check, harnessStrengthTestWeakModel)
	world.check.router.remoteCatalog = &testInferRemoteCatalog{entries: []*InferCatalogEntry{initial.Entry}}

	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Runs: world.runs,
		Skill: &harnessTestSkill{text: harnessStrengthTestSkillText}, Clock: newHarnessTestClock(), Tools: world.tools,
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
		reopened[0].(*harnessAgent).currentModel() != harnessStrengthTestStrongModel {
		t.Fatalf("did not reopen the run on its recorded model: %d runs, %v", len(reopened), err)
	}
}

// The open and restarted agent keep the previous path after the intent, model_change or first system batch journals.
func TestHarnessStrengthReopenRecoversAnInterruptedTransition(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.SystemToolByteCount = 1
	extra := map[string]*HarnessToolSpec{"extra": harnessStrengthTestWideTool("extra", 1)}
	for _, appended := range []int{1, 2, 3} {
		world := newHarnessStrengthTestWorldWith(t, settings, extra)
		agent := world.agent(t, harnessStrengthTestWeakModel)
		leafId, systemId := agent.leafNodeId, agent.systemNodeId
		if err := agent.SetModel(harnessStrengthTestStrongModel); err != nil {
			t.Fatal(err)
		}
		world.journal.stateLock.Lock()
		world.journal.refuseAt = len(world.journal.nodes) + appended
		world.journal.stateLock.Unlock()
		if err := agent.testLegacyTransition(t.Context()); !errors.Is(err, errHarnessStrengthTestJournal) {
			t.Fatalf("after %d transition entries the journal answered %v", appended, err)
		}
		if agent.leafNodeId != leafId || agent.systemNodeId != systemId || !agent.weakHarness() {
			t.Errorf("the active path changed after %d transition entries", appended)
		}

		restarted, err := NewHarness(&HarnessArgs{Settings: settings, Router: world.router, Journal: world.journal, Runs: world.runs,
			Skill: &harnessTestSkill{text: harnessStrengthTestSkillText}, Clock: newHarnessTestClock(), Tools: world.tools,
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
		if again.leafNodeId != leafId || again.systemNodeId != systemId || !again.weakHarness() || again.currentModel() != harnessStrengthTestWeakModel {
			t.Fatalf("reopened the interrupted branch after %d transition entries", appended)
		}
		world.prompt(t, again, "Name a shape.")
		calls := world.check.direct.called()
		if len(calls) != 1 {
			t.Fatalf("got %d direct calls after recovering %d transition entries", len(calls), appended)
		}
		system, tools := harnessStrengthTestRequest(t, calls[0].Request)
		if system != testHarnessSystem(again, harnessWeakPrompt+"\n\n"+harnessStrengthTestSkillText) || !slices.Equal(tools, agent.toolSet.names) {
			t.Errorf("the recovered call included an interrupted transition after %d entries", appended)
		}
	}
}

// The native recorder writes stage two for a new model once its complete strength patch is durable.
func TestHarnessStrengthRecordsStageTwoAfterTheCompleteTransition(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.SystemToolByteCount = 1
	extra := map[string]*HarnessToolSpec{"extra": harnessStrengthTestWideTool("extra", 1)}
	world := newHarnessStrengthTestWorldWith(t, settings, extra)
	journal := world.journal.HarnessContextJournal.(*harnessSessionJournal)
	recorder := newHarnessRecorder(&harnessRecorderArgs{Writer: func() (RecordWriter, error) { return world.record, nil },
		Clock: world.harness.clock, Runs: world.runs}, journal)
	recorder.bind(world.harness)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	world.prompt(t, agent, "Name a color.")
	if err := agent.SetModel(harnessStrengthTestStrongModel); err != nil {
		t.Fatal(err)
	}
	world.journal.stateLock.Lock()
	world.journal.refuseAt = len(world.journal.nodes) + 3
	world.journal.stateLock.Unlock()
	if err := agent.testLegacyTransition(t.Context()); !errors.Is(err, errHarnessStrengthTestJournal) {
		t.Fatalf("after the first system batch the journal answered %v", err)
	}
	if err := recorder.wait(t.Context(), agent.Run().Id()); err != nil {
		t.Fatal(err)
	}
	if contexts, _ := world.record.ofKind(RecordKindContext); len(contexts) != 1 {
		t.Errorf("the interrupted selection wrote %d context records, including stage one", len(contexts))
	}

	if err := agent.SetModel(harnessStrengthTestStrongModel); err != nil {
		t.Fatal(err)
	}
	if err := agent.testLegacyTransition(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := recorder.wait(t.Context(), agent.Run().Id()); err != nil {
		t.Fatal(err)
	}
	contexts, contextRefs := world.record.ofKind(RecordKindContext)
	_, sessionRefs := world.record.ofKind(RecordKindSessionEntry)
	if len(contexts) != 2 || len(sessionRefs) == 0 || contextRefs[1].Seq <= sessionRefs[len(sessionRefs)-1].Seq {
		t.Fatalf("got %d context entries, expected one at start and one after the last system batch", len(contexts))
	}
	stageTwo := harnessRecordBody(t, contexts[1], &protocol.ContextBody{})
	if stageTwo.GetStage() != 2 || stageTwo.GetModel() != harnessStrengthTestStrongModel ||
		!slices.Equal(stageTwo.GetPrompts(), []string{"Name a color."}) {
		t.Fatalf("the completed selection's context is %v", stageTwo)
	}
}

// A continuation may attach to a complete native strength change and refuses a partially written parent path.
func TestHarnessStrengthContinueRefusesAnInterruptedParent(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.SystemToolByteCount = 1
	extra := map[string]*HarnessToolSpec{"extra": harnessStrengthTestWideTool("extra", 1)}
	world := newHarnessStrengthTestWorldWith(t, settings, extra)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	if err := agent.SetModel(harnessStrengthTestStrongModel); err != nil {
		t.Fatal(err)
	}
	world.journal.stateLock.Lock()
	world.journal.refuseAt = len(world.journal.nodes) + 3
	world.journal.stateLock.Unlock()
	if err := agent.testLegacyTransition(t.Context()); !errors.Is(err, errHarnessStrengthTestJournal) {
		t.Fatalf("after the first system batch the journal answered %v", err)
	}
	partial := world.systems(agent)
	parent := &HarnessContinuation{ParentRunId: agent.Run().Id(), ParentNodeId: partial[len(partial)-1].Id()}
	world.harness.journal = world.journal.HarnessContextJournal
	spec := &HarnessAgentSpec{Model: harnessStrengthTestStrongModel, Budget: &HarnessBudget{Id: NewId()}}
	if continued, err := world.harness.Continue(t.Context(), spec, parent); continued != nil || !errors.Is(err, ErrSessionContinueRefused) {
		t.Fatalf("continued an interrupted strength change: %v", err)
	}
	if runs, err := world.openRuns.List(); len(runs) != 1 || err != nil {
		t.Fatalf("the registry holds %d runs after the refusal: %v", len(runs), err)
	}

	if err := agent.SetModel(harnessStrengthTestStrongModel); err != nil {
		t.Fatal(err)
	}
	if err := agent.testLegacyTransition(t.Context()); err != nil {
		t.Fatal(err)
	}
	parent.ParentNodeId = agent.leafNodeId
	continued, err := world.harness.Continue(t.Context(), spec, parent)
	if err != nil || continued == nil {
		t.Fatalf("the completed strength change could not be continued: %v", err)
	}
	world.prompt(t, continued.(*harnessAgent), "Name a color.")
	if calls := world.check.tee.called(); len(calls) != 1 || calls[0].Name != harnessStrengthTestStrongModel {
		t.Fatalf("the continued run reached %d calls on the strong provider", len(calls))
	}
}

// Declarations past what one system message carries go in the system messages right after it, each within
// HarnessSettings.SystemToolByteCount, at a run's start and at a change of strength: the session journal refuses them all in
// one message and takes the chain, each call renders every declared tool in order, and a restart reads them back.
func TestHarnessStrengthSplitsDeclarationsPastOneSystemMessage(t *testing.T) {
	// six tools of about 3 KiB each, past the session item's 16 KiB together
	wide := map[string]*HarnessToolSpec{}
	for _, name := range []string{"wide_a", "wide_b", "wide_c", "wide_d", "wide_e", "wide_f"} {
		wide[name] = harnessStrengthTestWideTool(name, 120)
	}
	whole := DefaultHarnessSettings()
	whole.SystemToolByteCount = 0
	refusing := newHarnessStrengthTestWorldWith(t, whole, wide)
	_, err := refusing.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessStrengthTestStrongModel,
		Budget: &HarnessBudget{Id: NewId()}})
	if !errors.Is(err, ErrSessionNodeRefused) {
		t.Fatalf("a strong start declaring every tool in one system message: %v", err)
	}

	world := newHarnessStrengthTestWorldWith(t, nil, wide)
	settings := world.harness.settings
	strong := world.agent(t, harnessStrengthTestStrongModel)
	started := world.systems(strong)
	strongTools := slices.Sorted(maps.Keys(world.tools))
	if declared := harnessStrengthTestDeclared(t, settings, started); len(started) < 2 || !slices.Equal(declared, strongTools) {
		t.Fatalf("the strong start declares %v in %d system messages", declared, len(started))
	}
	if skill, ok := harnessSystemSkillText(started[0].Message()); !ok || skill != testHarnessSystem(strong, harnessStrengthTestSkillText+"\n\n"+harnessStrongLimits) {
		t.Fatalf("the strong start's first system message sets %q", skill)
	}
	changes := world.journal.entries(strong.run.Id(), HarnessPiEntryModelChange)
	if len(changes) != 1 {
		t.Fatalf("%d model changes at the start", len(changes))
	}
	last := started[len(started)-1].Id()
	if parentId, _ := changes[0].ParentId(); parentId != last || strong.systemNodeId != last {
		t.Fatal("the run's first model_change does not follow the last of its system messages")
	}
	system, tools := harnessStrengthTestRequest(t, harnessStrengthTestRender(t, strong, "Name a color.").request)
	if system != testHarnessSystem(strong, harnessStrengthTestSkillText+"\n\n"+harnessStrongLimits) || !slices.Equal(tools, strongTools) {
		t.Fatalf("the strong call renders %v:\n%s", tools, system)
	}

	// a weak run moved to the strong model adds the strong set's other tools in the strength's patch and the messages after it
	weak := world.agent(t, harnessStrengthTestWeakModel)
	weakTools := []string{"read", AgentToolWorkPlan}
	if started := world.systems(weak); len(started) != 1 || !slices.Equal(harnessStrengthTestDeclared(t, settings, started), weakTools) {
		t.Fatalf("the weak start's %d system messages", len(started))
	}
	if err := weak.SetModel(harnessStrengthTestStrongModel); err != nil {
		t.Fatal(err)
	}
	if err := weak.testLegacyTransition(t.Context()); err != nil {
		t.Fatal(err)
	}
	patched := world.systems(weak)[1:]
	added := []string{}
	for _, name := range strongTools {
		if !slices.Contains(weakTools, name) {
			added = append(added, name)
		}
	}
	if declared := harnessStrengthTestDeclared(t, settings, patched); len(patched) < 2 || !slices.Equal(declared, added) {
		t.Fatalf("the strength change declares %v in %d system messages", declared, len(patched))
	}
	changes = world.journal.entries(weak.run.Id(), HarnessPiEntryModelChange)
	if parentId, _ := patched[0].ParentId(); len(changes) != 2 || parentId != changes[1].Id() ||
		harnessModelChangeStrength(changes[1]) != HarnessStrengthStrong || weak.systemNodeId != patched[len(patched)-1].Id() {
		t.Fatal("the strong patch does not hang from the person's model change")
	}
	moved := append(slices.Clone(weakTools), added...)
	system, tools = harnessStrengthTestRequest(t, harnessStrengthTestRender(t, weak, "Name a shape.").request)
	if system != testHarnessSystem(weak, harnessStrengthTestSkillText+"\n\n"+harnessStrongLimits) || !slices.Equal(tools, moved) {
		t.Fatalf("the moved call renders %v:\n%s", tools, system)
	}

	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Runs: world.runs,
		Skill: &harnessTestSkill{text: harnessStrengthTestSkillText}, Clock: newHarnessTestClock(), Tools: world.tools,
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
		before, want := strong, strongTools
		if again.run.Id() == weak.run.Id() {
			before, want = weak, moved
		}
		if again.systemNodeId != before.systemNodeId || again.contextStrength() != HarnessStrengthStrong {
			t.Fatalf("the reopened run's system message %q, %s", again.systemNodeId, again.contextStrength())
		}
		system, tools := harnessStrengthTestRequest(t, harnessStrengthTestRender(t, again, "Name a size.").request)
		if system != testHarnessSystem(before, harnessStrengthTestSkillText+"\n\n"+harnessStrongLimits) || !slices.Equal(tools, want) {
			t.Fatalf("the reopened call renders %v:\n%s", tools, system)
		}
	}
}

// A strength change whose added declaration does not fit the session record's item even on its own is refused before any
// of it is written, as a start refuses one (TestHarnessUnrecordableToolDoesNotWritePartialSystem): the person's change
// answers model_refused, the run journals no transition, model_change or system message, keeps its model and strength, and
// its next call runs as before.
func TestHarnessStrengthChangeRefusesAnUnrecordableDeclarationWhole(t *testing.T) {
	const hugeTool = "huge"
	// about 25 KiB of short schema members in one declaration, past the session item's cap with nothing to cut apart
	world := newHarnessStrengthTestWorldWith(t, nil, map[string]*HarnessToolSpec{hugeTool: harnessStrengthTestWideTool(hugeTool, 1000)})
	settings := world.harness.settings
	// a strong budget of the whole window, so only the session record can refuse the strong set
	world.check.settings.ToolBudgetWindowDivisor = 1
	selection := testInferHarnessStrengthResolution(t, world.check, harnessStrengthTestStrongModel)
	strongSet, err := newHarnessStrengthToolSet(settings, world.harness.tools, HarnessStrengthStrong, false, HarnessProfileLocal, nil,
		harnessStrengthTestSkillText, selection.Entry.ToolBudget)
	if err != nil || !slices.Contains(strongSet.names, hugeTool) {
		t.Fatalf("the fixture's strong set must fit the model's budget with the wide tool: %v", err)
	}
	tool, err := world.tools[hugeTool].New(world.harness)
	if err != nil {
		t.Fatal(err)
	}
	huge := &HarnessPiTool{Name: hugeTool, Description: tool.Description(), Parameters: tool.Schema()}
	if encoded, err := json.Marshal(huge); err != nil || len(encoded) <= DefaultSessionSettings().Body.SessionItemByteCount {
		t.Fatalf("the fixture's declaration must pass the session item's cap on its own: %d bytes, %v", len(encoded), err)
	}

	weak := world.agent(t, harnessStrengthTestWeakModel)
	weakTools := []string{"read", AgentToolWorkPlan}
	started := world.systems(weak)
	if len(started) != 1 || !slices.Equal(harnessStrengthTestDeclared(t, settings, started), weakTools) {
		t.Fatalf("the weak start's %d system messages", len(started))
	}
	journaled := func() int {
		world.journal.stateLock.Lock()
		defer world.journal.stateLock.Unlock()
		return len(world.journal.nodes)
	}
	before := journaled()
	systemNodeId, leafNodeId := weak.systemNodeId, weak.leafNodeId

	if err := weak.SetModel(harnessStrengthTestStrongModel); err != nil {
		t.Fatal(err)
	}
	err = weak.testLegacyTransition(t.Context())
	if InferErrorCodeOf(err) != InferErrorModelRefused {
		t.Fatalf("a change in strength with an unrecordable declaration: %v", err)
	}
	if after := journaled(); after != before {
		t.Fatalf("the refused strength change journaled %d nodes", after-before)
	}
	for _, entry := range world.journal.entries(weak.run.Id(), HarnessPiEntryCustom) {
		if _, transition := harnessStrengthTransitionTail(entry); transition {
			t.Fatal("the refused strength change left a transition behind")
		}
	}
	if changes := world.journal.entries(weak.run.Id(), HarnessPiEntryModelChange); len(changes) != 1 {
		t.Fatalf("%d model changes after the refused one", len(changes))
	}
	if weak.contextStrength() != HarnessStrengthWeak || weak.currentModel() != harnessStrengthTestWeakModel ||
		weak.systemNodeId != systemNodeId || weak.leafNodeId != leafNodeId || slices.Contains(weak.toolSet.names, hugeTool) {
		t.Fatalf("the refused strength change moved the run: %s on %s", weak.contextStrength(), weak.currentModel())
	}

	world.prompt(t, weak, "Name a color.")
	calls := world.check.direct.called()
	if len(calls) != 1 {
		t.Fatalf("the weak run reached %d calls after the refused change", len(calls))
	}
	if _, tools := harnessStrengthTestRequest(t, calls[0].Request); !slices.Equal(tools, weakTools) {
		t.Fatalf("the weak call after the refused change declares %v", tools)
	}
}

// Reproduce the multi-node transitions an older release could leave in the journal. Only tests write
// these records now. Interrupted legacy chains must still roll back to the preceding complete path.
func (self *harnessAgent) testLegacyTransition(ctx context.Context) error {
	model, changedBy, previous := self.pendingModel, self.pendingChangedBy, self.model
	self.pendingModel, self.pendingChangedBy = "", ""
	selection, err := self.harness.modelEntry(ctx, model)
	if err != nil {
		return err
	}
	settings := self.harness.settings
	strength := self.harness.selectionStrength(selection)
	current, toolSet, saltLine, headExtra := func() (HarnessStrength, *harnessToolSet, string, []string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.strength.effective(), self.toolSet, self.saltLine, self.headExtra
	}()
	skillText, err := self.harness.skill.Text(self.profile)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHarnessSkillUnavailable, err)
	}
	budget := harnessToolBudget(settings, selection.Entry)
	next := toolSet
	var sections []*HarnessPiSection
	var added []*HarnessPiTool
	if strength != current {
		target, err := newHarnessStrengthToolSet(settings, self.harness.tools, strength, false, self.profile, self.spec.Tools, skillText, budget)
		if err != nil {
			return harnessSelectionRefusal(selection, "the %s strength's tools do not fit the model: %v", strength, err)
		}
		next = toolSet.union(target)
		sections = []*HarnessPiSection{{Name: sessionHarnessSectionFirst, Text: inferCacheSaltText(saltLine, next.ownText(harnessStrengthSkillText(strength, skillText)))}}
		for _, skill := range next.skills {
			if !slices.Contains(toolSet.skills, skill) {
				sections = append(sections, &HarnessPiSection{Name: skill.Name, Text: skill.Text})
			}
		}
		for i, name := range next.names {
			// a tool the head already lists beyond the set, a child's parent's (harness_cache_affinity.go), is declared once
			if !slices.Contains(toolSet.names, name) && !slices.Contains(headExtra, name) {
				tool := next.tools[i]
				added = append(added, &HarnessPiTool{Name: name, Description: tool.Description(), Parameters: tool.Schema()})
			}
		}
	}
	if 0 < len(next.names) && !selection.Entry.Tools {
		return harnessSelectionRefusal(selection, "the model calls no tools, and the run declares %d", len(next.names))
	}
	// the strong small set is taken unchecked at a start, and so here
	if tokens := next.tokens(settings, harnessStrengthSkillText(strength, skillText)); !(strength == HarnessStrengthStrong && next.small) && budget < tokens {
		return harnessSelectionRefusal(selection, "the run's tools and skill take %d tokens, past the model's tool budget of %d", tokens, budget)
	}
	leaf := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.leafNodeId
	}()
	modelChange := &HarnessPiModelChange{Provider: selection.Entry.Provider, ModelId: selection.Name,
		PreviousModelId: previous, ChangedBy: changedBy}
	now := self.harness.clock.Now()
	// the next call's prefix moves here: another model's cache, or the new strength's system text and tools, or the same
	// model's effort, a setting the prefix counts that this build's forms change only by a break (D-CACHE-27)
	cacheBreak := InferCacheBreakModelChange
	if previous == selection.Name || self.effortChangeOnly(ctx, previous, selection) {
		cacheBreak = InferCacheBreakSettingChange
	}
	if strength == current {
		change := newHarnessStrengthChangeEntry(leaf, now, modelChange, strength)
		if err := self.journalWith(ctx, change, nil, false, ""); err != nil {
			return err
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.model = selection.Name
		self.noteCacheBreakWithLock(cacheBreak)
		return nil
	}
	transitionId := NewHarnessPiEntryId()
	change := NewHarnessPiModelChangeEntry(NewHarnessPiEntryId(), transitionId, now, modelChange)
	if strength == HarnessStrengthWeak {
		change.object.set("harnessMode", "lean")
	} else {
		change.object.set("harnessMode", "guided")
	}
	toolRuns := harnessPiToolRuns(added, settings.SystemToolByteCount)
	patches := harnessPiSystemEntries(change.Id(), sections, toolRuns, now)
	// every system message before any entry of the change, as journalStart checks a start's: a declaration the session
	// record refuses even on its own leaves no transition, model_change or partial chain behind
	if err := self.checkSystemEntries(patches, false); err != nil {
		if errors.Is(err, ErrSessionNodeRefused) {
			return harnessSelectionRefusal(selection, "the %s strength's system messages do not fit the session record: %v", strength, err)
		}
		return err
	}
	systemNodeId := patches[len(patches)-1].Id()
	tail, _ := json.Marshal(systemNodeId)
	transition := NewHarnessPiCustomEntry(transitionId, leaf, now, harnessStrengthTransitionCustomType, tail)
	for _, entry := range append([]*HarnessPiEntry{transition, change}, patches...) {
		if err := self.appendJournalNode(ctx, entry, nil, false, "", nil); err != nil {
			return err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.model = selection.Name
	self.strength = strength
	self.toolSet = next
	self.leafNodeId = systemNodeId
	self.systemNodeId = systemNodeId
	for _, node := range self.contextNodes {
		node.needsStrengthPatch = true
	}
	self.strengthPatchSections = harnessMergeSections(self.strengthPatchSections, sections)
	if _, _, declared := next.tool(AgentToolWorkPlan); declared {
		self.workPlanReminder.toolNotDeclared = false
	}
	self.noteCacheBreakWithLock(cacheBreak)
	return nil
}

// HSTR-2. The page's list of agents names each run's strength, as the apps' does.
func TestPageHostNamesTheStrength(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
	host, err := NewHarnessPageHost(&HarnessPageHostArgs{Harness: world.harness, Port: newHarnessTestPagePort()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Close)
	want := map[string]HarnessStrength{
		world.agent(t, harnessStrengthTestWeakModel).Id().String():   HarnessStrengthWeak,
		world.agent(t, harnessStrengthTestStrongModel).Id().String(): HarnessStrengthStrong,
	}
	listed := []*HarnessPageAgentView{}
	if reply := harnessTestPageCall(t, host, `{"id":"l1","op":"harness_agents"}`, &listed); !reply.Ok || len(listed) != len(want) {
		t.Fatalf("harness_agents: %+v %+v", reply, listed)
	}
	for _, view := range listed {
		if view.Strength != want[view.Agent] {
			t.Errorf("the page shows %s in a %q harness, want %q", view.Model, view.Strength, want[view.Agent])
		}
	}
}
