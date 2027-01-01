//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// tools_load through a weak agent's loop on the Sidecar's router, the signed-policy fixture and the session journal
// (harness_tools_load_run.go): the scripted model loads a tool, the next request declares it, a reopened run keeps it;
// a repeated load, a refused call, a recheck at the next admission and a policy change between turns.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The scripted provider: each call takes the next answer, each answer a text or tool calls.
type harnessToolsLoadScript struct {
	stateLock sync.Mutex
	answers   [][]*InferEvent
}

// Scripts world's direct path, which the weak model takes.
func newHarnessToolsLoadScript(world *harnessStrengthTestWorld) *harnessToolsLoadScript {
	script := &harnessToolsLoadScript{}
	world.check.direct.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
		script.stateLock.Lock()
		if len(script.answers) == 0 {
			script.stateLock.Unlock()
			return fmt.Errorf("no scripted answer is left")
		}
		events := script.answers[0]
		script.answers = script.answers[1:]
		script.stateLock.Unlock()
		for _, event := range events {
			emit(event)
		}
		return nil
	}
	return script
}

// Queues answers: a string answers text, a [][3]string calls tools, each {id, name, arguments}.
func (self *harnessToolsLoadScript) push(answers ...any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, answer := range answers {
		events := []*InferEvent{{Kind: InferEventStart}}
		switch answer := answer.(type) {
		case string:
			events = append(events, &InferEvent{Kind: InferEventText, Text: answer})
		case [][3]string:
			for _, call := range answer {
				events = append(events,
					&InferEvent{Kind: InferEventToolCallStart, ToolCall: &InferToolCall{Id: call[0], Name: call[1]}},
					&InferEvent{Kind: InferEventToolCallArgs, ToolCall: &InferToolCall{Id: call[0], Arguments: call[2]}},
					&InferEvent{Kind: InferEventToolCallEnd, ToolCall: &InferToolCall{Id: call[0], Name: call[1], Arguments: call[2]}})
			}
		}
		self.answers = append(self.answers, append(events, &InferEvent{Kind: InferEventUsage, Usage: &InferUsage{InputTokens: 3, OutputTokens: 1}}))
	}
}

// A world with tools_load, the test tools in extra, and a web_fetch from the small set whose calls run onFetch.
func newHarnessToolsLoadWorld(t *testing.T, extra map[string]*HarnessToolSpec, onFetch *func()) *harnessStrengthTestWorld {
	t.Helper()
	tools := map[string]*HarnessToolSpec{harnessToolToolsLoad: harnessToolSpecs[harnessToolToolsLoad]}
	for name, spec := range extra {
		tools[name] = spec
	}
	fetch := &harnessTestTool{name: "web_fetch", execute: func(context.Context, string, []byte, func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		if *onFetch != nil {
			(*onFetch)()
		}
		return &HarnessToolResult{Text: "fetched", Trust: HarnessToolTrusted}, nil
	}}
	tools["web_fetch"] = harnessTestSpec(fetch, true, HarnessProfileLocal)
	// The fixture exercises additional typed declarations on a model measured to use them.
	world := newHarnessStrengthTestWorldWith(t, nil, tools)
	world.measured = testHarnessSettingsPolicy(t, `"measured_on":"2026-12-14","typed_tools":true`)
	world.check.policy.setPolicy(world.measured, nil)
	return world
}

// The tool result of callId on agent's run.
func harnessToolsLoadResult(t *testing.T, world *harnessStrengthTestWorld, agent *harnessAgent, callId string) *HarnessPiMessage {
	t.Helper()
	for _, entry := range world.journal.entries(agent.run.Id(), HarnessPiEntryMessage) {
		if message := entry.Message(); message.Role() == HarnessPiRoleToolResult && message.ToolCallId() == callId {
			return message
		}
	}
	t.Fatalf("no result for %s", callId)
	return nil
}

// The tool names each system message after a tools_load start entry declares, one list per patch.
func harnessToolsLoadPatches(world *harnessStrengthTestWorld, agent *harnessAgent) [][]*HarnessPiTool {
	world.journal.stateLock.Lock()
	nodes := slices.Clone(world.journal.nodes)
	world.journal.stateLock.Unlock()
	patches := [][]*HarnessPiTool{}
	tail := ""
	for _, node := range nodes {
		if node.RunId != agent.run.Id() {
			continue
		}
		if started, ok := harnessToolsLoadTail(node.Entry); ok {
			tail = started
			patches = append(patches, []*HarnessPiTool{})
			continue
		}
		if tail != "" && sessionHarnessIsSystem(node.Entry) {
			added := []*HarnessPiTool{}
			node.Entry.Message().object.decode("toolsAdded", &added)
			patches[len(patches)-1] = append(patches[len(patches)-1], added...)
			if node.Entry.Id() == tail {
				tail = ""
			}
		}
	}
	return patches
}

// The declaration of name in request, nil for none.
func harnessToolsLoadDeclared(request *InferRequest, name string) *InferTool {
	for _, tool := range request.Tools {
		if tool.Name == name {
			return tool
		}
	}
	return nil
}

// The normal entry: a weak run on the scripted model calls tools_load, a call in the same batch is told to load it, the
// next request declares it exactly, a repeated load journals nothing more, and a reopened run has it and calls it.
func TestHarnessToolsLoadThroughTheWeakLoop(t *testing.T) {
	report := &harnessTestTool{name: "report", description: "Reports at 1 cent.", schema: []byte(`{"type":"object","properties":{"b":{"type":"string"},"a":{"type":"string"}}}`)}
	var onFetch func()
	world := newHarnessToolsLoadWorld(t, map[string]*HarnessToolSpec{"report": harnessTestSpec(report, true, HarnessProfileLocal)}, &onFetch)
	script := newHarnessToolsLoadScript(world)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	initial := []string{"read", "ls", "find", "grep", "web_fetch", AgentToolWorkPlan, harnessToolToolsLoad}
	if !agent.weakHarness() || !slices.Equal(agent.toolSet.names, initial) {
		t.Fatalf("the weak agent starts with %v", agent.toolSet.names)
	}
	strong := world.agent(t, harnessStrengthTestStrongModel)
	if _, _, ok := strong.toolSet.tool(harnessToolToolsLoad); ok || strong.weakHarness() {
		t.Fatalf("the strong agent declares tools_load: %v", strong.toolSet.names)
	}

	script.push([][3]string{{"c1", harnessToolToolsLoad, `{"names":["report"]}`}, {"c2", "report", `{}`}},
		[][3]string{{"c3", "report", `{}`}}, "Reported.")
	world.prompt(t, agent, "Report.")
	calls := world.check.direct.called()
	if len(calls) != 3 {
		t.Fatalf("%d provider calls", len(calls))
	}
	if harnessToolsLoadDeclared(calls[0].Request, "report") != nil {
		t.Fatal("the first request declared report before any load")
	}
	if loaded := harnessToolsLoadResult(t, world, agent, "c1"); loaded.IsError() || !strings.Contains(loaded.Text(), "Loaded report") {
		t.Fatalf("the load answered %q", loaded.Text())
	}
	// the batch was admitted against the tools its turn offered (§31.5)
	if early := harnessToolsLoadResult(t, world, agent, "c2"); !early.IsError() || early.Text() != `Use tools_load to load "report" before calling it.` {
		t.Fatalf("the same batch's call answered %q", early.Text())
	}
	// The model sees the tool's two fields and the loop's optional job flag.
	const canonical = `{"properties":{"a":{"type":"string"},"b":{"type":"string"},"background":{"type":"boolean"}},"type":"object"}`
	for _, call := range calls[1:] {
		declared := harnessToolsLoadDeclared(call.Request, "report")
		if declared == nil || declared.Description != report.description || string(declared.Schema) != canonical {
			t.Fatalf("the next request declared report as %+v", declared)
		}
	}
	if ran := harnessToolsLoadResult(t, world, agent, "c3"); ran.IsError() || ran.Text() != "ok" {
		t.Fatalf("the next turn's call answered %q", ran.Text())
	}
	patches := harnessToolsLoadPatches(world, agent)
	if len(patches) != 1 || len(patches[0]) != 1 || patches[0][0].Name != "report" {
		t.Fatalf("the run journaled patches %v", patches)
	}

	script.push([][3]string{{"c4", harnessToolToolsLoad, `{"names":["report","report"]}`}, {"c4u", harnessToolToolsLoad, `{"names":["nope"]}`}}, "Again.")
	world.prompt(t, agent, "Load it again.")
	if unknown := harnessToolsLoadResult(t, world, agent, "c4u"); !unknown.IsError() || !strings.Contains(unknown.Text(), ErrHarnessToolOutsideProfile.Error()) {
		t.Fatalf("an unknown name answered %q", unknown.Text())
	}
	if again := harnessToolsLoadResult(t, world, agent, "c4"); again.IsError() || !strings.Contains(again.Text(), "Already declared or loading: report") {
		t.Fatalf("the repeated load answered %q", again.Text())
	}
	if patches := harnessToolsLoadPatches(world, agent); len(patches) != 1 {
		t.Fatalf("a repeated load journaled %d patches", len(patches))
	}

	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Runs: world.runs,
		Skill: &harnessTestSkill{text: harnessStrengthTestSkillText}, Clock: newHarnessTestClock(), Tools: world.tools,
		TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), OpenRuns: world.openRuns, RunReader: world.journal})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var again *harnessAgent
	for _, open := range reopened {
		if open.Run().Id() == agent.Run().Id() {
			again = open.(*harnessAgent)
		}
	}
	if again == nil || !again.weakHarness() || !slices.Equal(again.toolsLoad.declared, []string{"report"}) || len(again.toolsLoad.pending) != 0 {
		t.Fatalf("the reopened run's loads: %+v", again)
	}
	if tool, _, ok := again.toolSet.tool("report"); !ok || tool != report {
		t.Fatal("the reopened run does not hold report's registered tool")
	}
	script.push([][3]string{{"c5", "report", `{}`}}, "Reopened.")
	world.prompt(t, again, "Report after the restart.")
	calls = world.check.direct.called()
	last := calls[len(calls)-1].Request
	if declared := harnessToolsLoadDeclared(last, "report"); declared == nil || declared.Description != report.description {
		t.Fatal("the reopened run's request does not declare report")
	}
	if ran := harnessToolsLoadResult(t, world, again, "c5"); ran.IsError() {
		t.Fatalf("the reopened run's call answered %q", ran.Text())
	}
	if patches := harnessToolsLoadPatches(world, again); len(patches) != 1 {
		t.Fatalf("the reopened run journaled %d patches", len(patches))
	}

	// a restart whose registry no longer serves report: the record's name gives the run no tool, and its next turn
	// stops with nothing sent
	without := map[string]*HarnessToolSpec{}
	for name, spec := range world.tools {
		if name != "report" {
			without[name] = spec
		}
	}
	revoked, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Runs: world.runs,
		Skill: &harnessTestSkill{text: harnessStrengthTestSkillText}, Clock: newHarnessTestClock(), Tools: without,
		TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), OpenRuns: world.openRuns, RunReader: world.journal})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(revoked.Close)
	reopened, err = revoked.Reopen(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var third *harnessAgent
	for _, open := range reopened {
		if open.Run().Id() == agent.Run().Id() {
			third = open.(*harnessAgent)
		}
	}
	if third == nil || !slices.Equal(third.toolsLoad.declared, []string{"report"}) {
		t.Fatal("the run did not reopen with its recorded load")
	}
	if _, _, ok := third.toolSet.tool("report"); ok {
		t.Fatal("the reopened run took report's tool from the record")
	}
	before := len(world.check.direct.called())
	log := harnessCollect(t, third)
	if err := third.Prompt(t.Context(), "Report once more.", nil); err != nil {
		t.Fatal(err)
	}
	end := log.until(t, HarnessEventAgentSettled)
	if err := third.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(end)
	if after := len(world.check.direct.called()); after != before || !strings.Contains(string(encoded), "no longer holds") {
		t.Fatalf("%d calls after the revoked restart: %s", after-before, encoded)
	}
}

// A call is refused whole: an unknown name, a name past the ceiling, an unavailable tool, a load past the tool budget
// and arguments past the schema each load nothing, and the next request declares none of the names.
func TestHarnessToolsLoadRefusesTheWholeCall(t *testing.T) {
	report := &harnessTestTool{name: "report", description: "Reports."}
	feature := &harnessToolsLoadAvailableTool{HarnessTool: &harnessTestTool{name: "feature"}}
	wide := &harnessTestTool{name: "wide", description: "Wide."}
	var onFetch func()
	world := newHarnessToolsLoadWorld(t, map[string]*HarnessToolSpec{
		"report":  harnessTestSpec(report, true, HarnessProfileLocal),
		"feature": harnessTestSpec(feature, true, HarnessProfileLocal),
		"wide":    harnessTestSpec(wide, true, HarnessProfileLocal),
	}, &onFetch)
	selection := testInferHarnessStrengthResolution(t, world.check, harnessStrengthTestWeakModel)
	budget := harnessToolBudget(world.harness.settings, selection.Entry)
	// about 25 bytes a property and 4 bytes a token: wide alone passes the budget
	wideTool, err := harnessStrengthTestWideTool("wide", int(budget)/5+10).New(nil)
	if err != nil || budget <= 0 {
		t.Fatalf("a wide tool for a budget of %d: %v", budget, err)
	}
	wide.schema = wideTool.Schema()
	script := newHarnessToolsLoadScript(world)
	started, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessStrengthTestWeakModel,
		Tools: []string{"read", "web_fetch", harnessToolToolsLoad, "report", "feature", "wide"}, Budget: &HarnessBudget{Id: NewId()}})
	if err != nil {
		t.Fatal(err)
	}
	agent := started.(*harnessAgent)
	if !slices.Equal(agent.toolSet.names, []string{"read", "web_fetch", harnessToolToolsLoad}) {
		t.Fatalf("the ceiling's weak set: %v", agent.toolSet.names)
	}
	refused := map[string]string{
		"unknown":  `{"names":["report","nope"]}`,
		"ceiling":  `{"names":["report","grep"]}`,
		"feature":  `{"names":["report","feature"]}`,
		"budget":   `{"names":["report","wide"]}`,
		"empty":    `{"names":[]}`,
		"extra":    `{"names":["report"],"more":true}`,
		"trailing": `{"names":["report"]} {}`,
		"long":     fmt.Sprintf(`{"names":["report",%q]}`, strings.Repeat("n", DefaultHarnessSettings().ToolsLoadNameByteCount+1)),
	}
	calls := [][3]string{}
	for id, args := range refused {
		calls = append(calls, [3]string{id, harnessToolToolsLoad, args})
	}
	script.push(calls, "Nothing loaded.")
	world.prompt(t, agent, "Load.")
	// arguments that don't fit tools_load's declaration are answered before it runs (§31.5), the rest by tools_load
	reasons := map[string]string{
		"unknown":  errHarnessToolOutsideCeiling.Error(),
		"ceiling":  errHarnessToolOutsideCeiling.Error(),
		"feature":  errHarnessToolUnavailable.Error(),
		"budget":   ErrHarnessToolBudget.Error(),
		"empty":    `Arguments member "names" must have at least 1 item.`,
		"extra":    `Arguments accepts only "names".`,
		"trailing": "Provide one JSON object as the tool arguments.",
		"long": fmt.Sprintf(`Arguments member "names" item 2 must have at most %d characters. It has`,
			DefaultHarnessSettings().ToolsLoadNameByteCount),
	}
	for id := range refused {
		if result := harnessToolsLoadResult(t, world, agent, id); !result.IsError() || !strings.Contains(result.Text(), reasons[id]) {
			t.Errorf("the %s call answered %q", id, result.Text())
		}
	}
	sent := world.check.direct.called()
	if len(sent) != 2 || harnessToolsLoadDeclared(sent[1].Request, "report") != nil {
		t.Fatalf("%d calls; a refused load declared report", len(sent))
	}
	if patches := harnessToolsLoadPatches(world, agent); len(patches) != 0 || len(agent.toolsLoad.pending) != 0 {
		t.Fatalf("refused loads left patches %v and pending %v", patches, agent.toolsLoad.pending)
	}
	// a strong spec naming tools_load leaves it out
	strong, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessStrengthTestStrongModel,
		Tools: []string{"read", harnessToolToolsLoad}, Budget: &HarnessBudget{Id: NewId()}})
	if err != nil {
		t.Fatal(err)
	}
	if names := strong.(*harnessAgent).toolSet.names; !slices.Equal(names, []string{"read"}) {
		t.Fatalf("the strong agent's set: %v", names)
	}
}

// At the next admission the Harness rechecks: a tool that lost its entitlement after the load is not declared, a
// declared tool whose description changed is declared again, a declared tool that lost its entitlement stops the turn
// with nothing sent, and a policy change to strong between turns drops what was accepted.
func TestHarnessToolsLoadRechecksAtTheNextAdmission(t *testing.T) {
	report := &harnessTestTool{name: "report", description: "Reports at 1 cent."}
	feature := &harnessToolsLoadAvailableTool{HarnessTool: &harnessTestTool{name: "feature"}, available: true}
	var onFetch func()
	world := newHarnessToolsLoadWorld(t, map[string]*HarnessToolSpec{
		"report":  harnessTestSpec(report, true, HarnessProfileLocal),
		"feature": harnessTestSpec(feature, true, HarnessProfileLocal),
	}, &onFetch)
	script := newHarnessToolsLoadScript(world)
	agent := world.agent(t, harnessStrengthTestWeakModel)

	// revoked between the load and the next admission: not declared
	onFetch = func() { feature.available = false }
	script.push([][3]string{{"c1", harnessToolToolsLoad, `{"names":["feature"]}`}, {"c2", "web_fetch", `{}`}}, "Done.")
	world.prompt(t, agent, "Load feature.")
	if loaded := harnessToolsLoadResult(t, world, agent, "c1"); loaded.IsError() {
		t.Fatalf("the load answered %q", loaded.Text())
	}
	sent := world.check.direct.called()
	if len(sent) != 2 || harnessToolsLoadDeclared(sent[1].Request, "feature") != nil || len(harnessToolsLoadPatches(world, agent)) != 0 {
		t.Fatal("a tool revoked before the next admission was declared")
	}

	// a price changed in a declared tool's description: declared again
	onFetch = func() { report.description = "Reports at 2 cents." }
	script.push([][3]string{{"c3", harnessToolToolsLoad, `{"names":["report"]}`}}, [][3]string{{"c4", "web_fetch", `{}`}}, "Done.")
	world.prompt(t, agent, "Load report.")
	sent = world.check.direct.called()
	if len(sent) != 5 {
		t.Fatalf("%d provider calls", len(sent))
	}
	if declared := harnessToolsLoadDeclared(sent[3].Request, "report"); declared == nil || declared.Description != "Reports at 1 cent." {
		t.Fatalf("the load's next request declared %+v", declared)
	}
	if declared := harnessToolsLoadDeclared(sent[4].Request, "report"); declared == nil || declared.Description != "Reports at 2 cents." {
		t.Fatalf("the request after the price change declared %+v", declared)
	}
	if patches := harnessToolsLoadPatches(world, agent); len(patches) != 2 || patches[1][0].Description != "Reports at 2 cents." {
		t.Fatalf("patches %v", patches)
	}

	// a declared tool revoked: the turn stops with nothing sent
	feature.available = true
	onFetch = func() { feature.available = false }
	script.push([][3]string{{"c5", harnessToolToolsLoad, `{"names":["feature"]}`}}, [][3]string{{"c6", "web_fetch", `{}`}})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Load feature again.", nil); err != nil {
		t.Fatal(err)
	}
	end := log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	sent = world.check.direct.called()
	if len(sent) != 7 || harnessToolsLoadDeclared(sent[6].Request, "feature") == nil {
		t.Fatalf("%d provider calls before the revoked turn", len(sent))
	}
	encoded, _ := json.Marshal(end)
	if !strings.Contains(string(encoded), "no longer holds") {
		t.Fatalf("the run did not stop on the revoked tool: %s", encoded)
	}
	feature.available = true

	// a new strong default between turns does not discard a weak run’s accepted tools
	other := world.agent(t, harnessStrengthTestWeakModel)
	replacement := testInferHarnessStrengthReplacement(t)
	onFetch = func() { world.check.policy.setPolicy(replacement, nil) }
	script.push([][3]string{{"c7", harnessToolToolsLoad, `{"names":["report"]}`}, {"c8", "web_fetch", `{}`}}, "Strong now.")
	world.prompt(t, other, "Load report, then the policy changes.")
	if !other.weakHarness() || len(other.toolsLoad.pending) != 0 || len(harnessToolsLoadPatches(world, other)) != 1 {
		t.Fatalf("after the policy change: weak %t, pending %v", other.weakHarness(), other.toolsLoad.pending)
	}
}

// The app's foreground state, switched by a test.
type harnessToolsLoadForeground struct {
	in atomic.Bool
	// closed at agent's look back once its paused run has ended, nil for no such agent
	agent    *harnessAgent
	lookOnce sync.Once
	looked   chan struct{}
}

// See HarnessForeground.
func (self *harnessToolsLoadForeground) Foreground() bool {
	in := self.in.Load()
	if self.agent != nil && !in && !self.agent.Running() {
		self.lookOnce.Do(func() { close(self.looked) })
	}
	return in
}

// Names accepted before the next admission reopen as requests: the app leaves the foreground after the load, the run
// pauses before its next turn, a restart reads the accepted names back from the load's result, and the reopened run's
// next admission declares them under the current checks.
func TestHarnessToolsLoadReopenDeclaresWhatWasAccepted(t *testing.T) {
	report := &harnessTestTool{name: "report", description: "Reports."}
	var onFetch func()
	world := newHarnessToolsLoadWorld(t, map[string]*HarnessToolSpec{"report": harnessTestSpec(report, true, HarnessProfileLocal)}, &onFetch)
	foreground := &harnessToolsLoadForeground{}
	foreground.in.Store(true)
	world.harness.foreground = foreground
	script := newHarnessToolsLoadScript(world)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	onFetch = func() { foreground.in.Store(false) }
	script.push([][3]string{{"c1", harnessToolToolsLoad, `{"names":["report"]}`}, {"c2", "web_fetch", `{}`}})
	world.prompt(t, agent, "Load report.")
	if sent := world.check.direct.called(); len(sent) != 1 || !slices.Equal(agent.toolsLoad.pending, []string{"report"}) ||
		len(harnessToolsLoadPatches(world, agent)) != 0 {
		t.Fatalf("%d calls before the pause, pending %v", len(sent), agent.toolsLoad.pending)
	}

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
	if !slices.Equal(again.toolsLoad.pending, []string{"report"}) || len(again.toolsLoad.declared) != 0 {
		t.Fatalf("the reopened run's loads: %+v", again.toolsLoad)
	}
	if _, _, ok := again.toolSet.tool("report"); ok {
		t.Fatal("the reopened run took report's tool from a result before its admission")
	}
	script.push("Reported.")
	world.prompt(t, again, "Go on.")
	sent := world.check.direct.called()
	if len(sent) != 2 || harnessToolsLoadDeclared(sent[1].Request, "report") == nil {
		t.Fatalf("%d calls; the reopened admission did not declare report", len(sent))
	}
	if patches := harnessToolsLoadPatches(world, again); len(patches) != 1 || patches[0][0].Name != "report" {
		t.Fatalf("patches %v", patches)
	}
}

// Reopen keeps the path before a patch whose last system entry is missing, so its declarations are not restored, and
// reads the accepted names after the newest complete patch as pending.
func TestHarnessToolsLoadReopenCutsAnIncompletePatch(t *testing.T) {
	now := time.UnixMilli(1_000_000)
	tool := func(name string) *HarnessPiTool {
		return &HarnessPiTool{Name: name, Description: name, Parameters: json.RawMessage(`{"type":"object"}`)}
	}
	node := func(entry *HarnessPiEntry) *HarnessJournalNode { return &HarnessJournalNode{Entry: entry} }
	system := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", now, NewHarnessPiSystemMessage(
		[]*HarnessPiSection{{Name: sessionHarnessSectionFirst, Text: "skill"}}, []*HarnessPiTool{tool("read")}, now.UnixMilli()))
	loaded := func(parent string, callId string, names ...string) *HarnessPiEntry {
		details, _ := json.Marshal(&harnessToolsLoadDetails{Names: names})
		return NewHarnessPiMessageEntry(NewHarnessPiEntryId(), parent, now, NewHarnessPiToolResultMessage(callId, harnessToolToolsLoad,
			[]*HarnessPiBlock{NewHarnessPiTextBlock("Loaded.")}, details, false, now.UnixMilli()))
	}
	patch := func(parent string, tools ...[]*HarnessPiTool) []*HarnessPiEntry {
		startId := NewHarnessPiEntryId()
		entries := harnessPiSystemEntries(NewHarnessPiEntryId, startId, nil, tools, now)
		tail, _ := json.Marshal(entries[len(entries)-1].Id())
		return append([]*HarnessPiEntry{NewHarnessPiCustomEntry(startId, parent, now, harnessToolsLoadCustomType, tail)}, entries...)
	}
	first := loaded(system.Id(), "c1", "a", "b")
	complete := patch(first.Id(), []*HarnessPiTool{tool("a")}, []*HarnessPiTool{tool("b")})
	second := loaded(complete[len(complete)-1].Id(), "c2", "c")
	incomplete := patch(second.Id(), []*HarnessPiTool{tool("c")}, []*HarnessPiTool{tool("d")})
	path := []*HarnessJournalNode{node(system), node(first)}
	for _, entry := range complete {
		path = append(path, node(entry))
	}
	path = append(path, node(second))
	whole := append(slices.Clone(path), node(incomplete[0]), node(incomplete[1]), node(incomplete[2]))
	if kept := harnessCompleteToolsLoadPath(whole); len(kept) != len(whole) {
		t.Fatalf("a complete path kept %d of %d nodes", len(kept), len(whole))
	}
	cut := append(slices.Clone(path), node(incomplete[0]), node(incomplete[1]))
	kept := harnessCompleteToolsLoadPath(cut)
	if len(kept) != len(path) {
		t.Fatalf("an incomplete patch kept %d nodes, expected %d", len(kept), len(path))
	}
	state := harnessReopenedToolsLoad(kept)
	if !slices.Equal(state.declared, []string{"a", "b"}) || !slices.Equal(state.pending, []string{"c"}) || len(state.declarations) != 2 {
		t.Fatalf("the reopened loads: %+v", state)
	}
	if state := harnessReopenedToolsLoad(whole); !slices.Equal(state.declared, []string{"a", "b", "c", "d"}) || len(state.pending) != 0 {
		t.Fatalf("the complete path's loads: %+v", state)
	}
}

// A compaction after a tools_load patch: the summary's call is a fork of the agent's own request (entry 25 §50.4 rule 7,
// D-CACHE-22), so it renders the system in force at the leaf and declares the same tools as the next request, the
// loaded one among them; the compaction's branch carries the patch, so the run's next request still declares it.
func TestHarnessToolsLoadCompactionBeforeThePatch(t *testing.T) {
	report := &harnessTestTool{name: "report", description: "Reports."}
	var onFetch func()
	world := newHarnessToolsLoadWorld(t, map[string]*HarnessToolSpec{"report": harnessTestSpec(report, true, HarnessProfileLocal)}, &onFetch)
	foreground := &harnessToolsLoadForeground{}
	foreground.in.Store(true)
	world.harness.foreground = foreground
	script := newHarnessToolsLoadScript(world)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	onFetch = func() { foreground.in.Store(false) }
	script.push([][3]string{{"c1", harnessToolToolsLoad, `{"names":["report"]}`}, {"c2", "web_fetch", `{}`}})
	foreground.agent, foreground.looked = agent, make(chan struct{})
	world.prompt(t, agent, "Load report.")
	// before that look the app's return would take the paused run up again
	<-foreground.looked
	// The next admission's patch, after the newest context node. The app stays away until the compaction is done, since
	// its return takes the paused run up again.
	selection, err := world.harness.modelEntry(t.Context(), agent.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.admitToolsLoad(t.Context(), selection); err != nil {
		t.Fatal(err)
	}
	if patches := harnessToolsLoadPatches(world, agent); len(patches) != 1 {
		t.Fatalf("patches %v", patches)
	}
	script.push("Summary.")
	if err := agent.Compact(t.Context(), ""); err != nil {
		t.Fatalf("the compaction before the patch: %v", err)
	}
	sent := world.check.direct.called()
	summary := sent[len(sent)-1].Request
	if harnessToolsLoadDeclared(summary, "report") == nil || len(summary.Messages) == 0 || summary.Messages[0].Role != InferRoleSystem {
		t.Fatalf("the summary's call carried %d tools, report not among them", len(summary.Tools))
	}
	script.push("Reported.")
	log := harnessCollect(t, agent)
	foreground.in.Store(true)
	world.harness.HostForegroundChanged(t.Context())
	events := log.until(t, HarnessEventAgentSettled)
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopEnded {
		t.Fatalf("the run taken up after the compaction settled as %s", reason)
	}
	sent = world.check.direct.called()
	if len(sent) != 3 {
		t.Fatalf("%d calls to the model, want the paused run's first, the summary's and the prompt's, which is the paused run's next too", len(sent))
	}
	next := sent[len(sent)-1].Request
	if harnessToolsLoadDeclared(next, "report") == nil || !slices.EqualFunc(summary.Tools, next.Tools, func(a *InferTool, b *InferTool) bool {
		return a.Name == b.Name && a.Description == b.Description && bytes.Equal(a.Schema, b.Schema)
	}) || summary.Messages[0].Text() != next.Messages[0].Text() {
		t.Fatal("the request after the compaction does not declare report, or declares other tools than the fork")
	}
}

// An agent paired with a mentor loads tools like any other: its mentor_ask, which its pairing gave it and no registry
// serves, stays declared beside what the load adds. The pairing alone gives that tool, so an unpaired agent cannot load
// it, and a tool the registry no longer serves is still refused.
func TestHarnessToolsLoadKeepsTheMentorsTool(t *testing.T) {
	report := &harnessTestTool{name: "report", description: "Reports."}
	var onFetch func()
	world := newHarnessToolsLoadWorld(t, map[string]*HarnessToolSpec{"report": harnessTestSpec(report, true, HarnessProfileLocal)}, &onFetch)
	script := newHarnessToolsLoadScript(world)
	for _, ceiling := range [][]string{nil, {"read", "report", harnessToolToolsLoad}} {
		started, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessStrengthTestWeakModel, Tools: ceiling,
			Mentor: harnessStrengthTestStrongModel, MentorLabelAcknowledged: true, Budget: &HarnessBudget{Id: NewId()}})
		if err != nil {
			t.Fatal(err)
		}
		agent := started.(*harnessAgent)
		held, _, ok := agent.toolSet.tool("mentor_ask")
		if !ok || !agent.weakHarness() {
			t.Fatalf("the paired agent starts with %v", agent.toolSet.names)
		}
		accepted, _, err := agent.acceptToolsLoad(t.Context(), "c0", []string{"report"})
		if err != nil || !slices.Equal(accepted, []string{"report"}) {
			t.Fatalf("under the ceiling %v the paired agent's load accepted %v, %v", ceiling, accepted, err)
		}
		selection, err := world.harness.modelEntry(t.Context(), agent.currentModel())
		if err != nil {
			t.Fatal(err)
		}
		if err := agent.admitToolsLoad(t.Context(), selection); err != nil {
			t.Fatal(err)
		}
		if after, _, ok := agent.toolSet.tool("mentor_ask"); !ok || after != held {
			t.Errorf("after the load the paired agent holds %v", agent.toolSet.names)
		}
		if _, _, ok := agent.toolSet.tool("report"); !ok {
			t.Errorf("the load gave the paired agent %v", agent.toolSet.names)
		}
		agent.toolSet.add("withdrawn", &harnessTestTool{name: "withdrawn"}, harnessTestSpec(&harnessTestTool{name: "withdrawn"}, true, HarnessProfileLocal))
		if _, _, err := agent.acceptToolsLoad(t.Context(), "c0", []string{"web_fetch"}); err == nil {
			t.Error("a load kept a tool that the registry no longer serves")
		}
	}

	unpaired := world.agent(t, harnessStrengthTestWeakModel)
	script.push([][3]string{{"c1", harnessToolToolsLoad, `{"names":["mentor_ask"]}`}}, "None.")
	world.prompt(t, unpaired, "Ask your mentor.")
	if refused := harnessToolsLoadResult(t, world, unpaired, "c1"); !refused.IsError() || !strings.Contains(refused.Text(), ErrHarnessToolOutsideProfile.Error()) {
		t.Errorf("an unpaired agent's load of mentor_ask answered %q", refused.Text())
	}
}

// The body a Messages writer sends for request, and its prefix.
func harnessToolsLoadWire(t *testing.T, request *InferRequest) (string, *InferCachePrefix) {
	t.Helper()
	body := testCacheFormBody(t, &InferCacheForm{Api: InferApiMessages, Settings: DefaultInferCacheFormSettings()}, testCacheFormArgs(request))
	prefix, err := InferCachePrefixOfBody([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return body, prefix
}

// On an API that defers tools, a loaded tool goes deferred with the result that accepted it referring to it, so each
// request keeps every byte of the one before, across the load, the tool's own call and a restart; no break is noted;
// and the request as the record keeps it says none of it. A result that left the context leaves its tool declared.
func TestHarnessToolsLoadDefersWhereTheApiDoes(t *testing.T) {
	specs := map[string]*HarnessToolSpec{}
	for _, name := range []string{"report", "second", "third"} {
		specs[name] = harnessTestSpec(&harnessTestTool{name: name, description: "Does " + name + "."}, true, HarnessProfileLocal)
	}
	var onFetch func()
	world := newHarnessToolsLoadWorld(t, specs, &onFetch)
	world.router.form = InferApiMessages
	script := newHarnessToolsLoadScript(world)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	script.push([][3]string{{"c1", harnessToolToolsLoad, `{"names":["report"]}`}, {"c2", "web_fetch", `{}`}}, [][3]string{{"c3", "report", `{}`}}, "Reported.")
	world.prompt(t, agent, "Report.")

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
	script.push("Still here.")
	world.prompt(t, again, "Are you there?")

	calls := world.check.direct.called()
	if len(calls) != 4 {
		t.Fatalf("%d provider calls", len(calls))
	}
	var before *InferCachePrefix
	for i, call := range calls {
		body, prefix := harnessToolsLoadWire(t, call.Request)
		if deferred, referred := strings.Count(body, `"defer_loading":true`), strings.Count(body, `"tool_reference"`); 0 < i && (deferred != 1 || referred != 1) || i == 0 && deferred+referred != 0 {
			t.Fatalf("request %d defers %d tools and refers to %d", i+1, deferred, referred)
		}
		if 0 < i && prefix.SharedByteCount(before) != before.ByteCount() {
			t.Fatalf("request %d keeps %d of the last one's %d bytes", i+1, prefix.SharedByteCount(before), before.ByteCount())
		}
		before = prefix
		recorded, err := json.Marshal(call.Request)
		if err != nil || bytes.Contains(recorded, []byte("defer_loading")) || bytes.Contains(recorded, []byte("tool_reference")) || harnessToolsLoadDeclared(call.Request, "report") == nil != (i == 0) {
			t.Fatalf("the record keeps request %d as %s: %v", i+1, recorded, err)
		}
	}
	if head := again.parentHead(); !slices.Equal(head.deferred, []string{"report"}) {
		t.Fatalf("a child reads its parent's deferred tools as %v", head.deferred)
	}

	selection, err := restarted.modelEntry(t.Context(), harnessStrengthTestWeakModel)
	if err != nil {
		t.Fatal(err)
	}
	for _, load := range []struct {
		name   string
		form   InferApiForm
		breaks []InferCacheBreak
	}{
		{name: "second", form: InferApiMessages},
		{name: "third", form: InferApiChatCompletions, breaks: []InferCacheBreak{InferCacheBreakToolLoad}},
	} {
		world.router.form = load.form
		if _, _, err := again.acceptToolsLoad(t.Context(), "load-"+load.name, []string{load.name}); err != nil {
			t.Fatal(err)
		}
		if err := again.admitToolsLoad(t.Context(), selection); err != nil || !slices.Equal(again.cacheMiss.breaks, load.breaks) {
			t.Fatalf("a load on %s noted %v: %v", load.form, again.cacheMiss.breaks, err)
		}
	}

	last := calls[len(calls)-1].Request
	compacted := &InferRequest{Tools: last.Tools, Messages: last.Messages[:1]}
	world.router.form = InferApiMessages
	for _, tool := range last.Tools {
		tool.deferLoading = nil
	}
	if names := again.deferLoadedTools(compacted, selection); len(names) != 0 || harnessToolsLoadDeclared(compacted, "report").deferLoading != nil {
		t.Fatalf("with its result gone, a loaded tool is still deferred: %v", names)
	}
}
