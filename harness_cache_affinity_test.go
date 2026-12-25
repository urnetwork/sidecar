//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Affinity, a child's head and model changes inside the Harness (DESIGN-SECOND-PASS.md entry 25 §50.4 rules 2 and 9,
// §50.6; CACHE-7's, CACHE-21's and CACHE-24's device halves): every call of a run names the run's root as its
// affinity, a retry and a compaction's summary call among them, and a launched child its root's; a child takes its
// parent's salt and, on its parent's model, its parent's head, the whole tool list on Messages and its own subset in
// its parent's order on an automatic cache, held to its own set by the Harness's tool gate; a change of model for
// price waits until it pays; and a person's switch shows its cache cost first.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A scripted router whose models speak the forms forms names, and the catalog's own elsewhere.
type harnessFormTestRouter struct {
	*harnessScriptedRouter
	forms map[string]InferApiForm
}

// The form model speaks.
func (self *harnessFormTestRouter) apiForm(model string, entry *InferCatalogEntry) InferApiForm {
	if form, ok := self.forms[model]; ok {
		return form
	}
	return inferApiFormOf(entry)
}

// Four tools a test's agents may hold, each counting its runs.
type harnessAffinityTestTools struct {
	stateLock sync.Mutex
	ran       map[string]int
}

// The tools, by name.
func (self *harnessAffinityTestTools) specs() map[string]*HarnessToolSpec {
	self.ran = map[string]int{}
	specs := map[string]*HarnessToolSpec{}
	for _, name := range []string{"alpha", "beta", "gamma", "delta"} {
		specs[name] = harnessLoopTool(name, "", HarnessToolTierRead, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.ran[name] += 1
			return &HarnessToolResult{Text: name + " ran", Trust: HarnessToolTrusted}, nil
		})
	}
	return specs
}

// How many times name ran.
func (self *harnessAffinityTestTools) runs(name string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ran[name]
}

// The requests agent made, in order.
func harnessRequestsOf(router *harnessScriptedRouter, agent HarnessAgent) []*InferRequest {
	requests := []*InferRequest{}
	for _, request := range router.made() {
		if request.AgentId != nil && *request.AgentId == agent.Id() {
			requests = append(requests, request)
		}
	}
	return requests
}

// The names of request's tools, in order.
func harnessRequestToolNames(request *InferRequest) []string {
	names := []string{}
	for _, tool := range request.Tools {
		names = append(names, tool.Name)
	}
	return names
}

// Settle both the child and the parent prompt its pushed answer starts.
// A missing scripted reply must identify the affected agent before the
// next launch is allowed to consume its neighbor's response.
func harnessAwaitFamily(t *testing.T, child, parent HarnessAgent) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	if err := child.WaitForIdle(ctx); err != nil {
		t.Fatalf("child did not settle: %v", err)
	}
	if err := parent.WaitForIdle(ctx); err != nil {
		t.Fatalf("parent did not settle after its child: %v", err)
	}
}

// Launch a child and directly verify the affinity of its parent's reply.
func harnessLaunchSettled(t *testing.T, world *harnessTestWorld, parent HarnessAgent, model string, tools []string, brief string) HarnessAgent {
	t.Helper()
	before := len(harnessRequestsOf(world.router, parent))
	world.router.script(harnessTextCall("Child answer received."))
	child, err := world.harness.Launch(t.Context(), parent.Id(), &HarnessLaunchSpec{Model: model, Tools: tools, Instructions: brief})
	if err != nil {
		t.Fatal(err)
	}
	harnessAwaitFamily(t, child, parent)
	requests := harnessRequestsOf(world.router, parent)
	if len(requests) != before+1 {
		t.Fatalf("expected one parent wake, got %d", len(requests)-before)
	}
	if affinity := requests[before].cacheAffinity(); affinity == nil || affinity.RunId != parent.Run().Id() || affinity.Conversation != "" {
		t.Fatal("the parent's follow-up lost its original affinity")
	}
	return child
}

// CACHE-7 on the device: a run's calls name its run as their affinity, a retry within §6.4's tries and a compaction's
// summary call among them; a child launched on its parent's model and one on another model name the parent's run and
// take its salt line; and a quick question to another model goes to a child whose request carries its brief and none
// of its parent's conversation (D-CACHE-8, D-CACHE-9, D-CACHE-29).
func TestHarnessCallsGoWhereTheirPrefixIsWarm(t *testing.T) {
	other := testInferRemoteEntry("chutes", "kimi-3", ComputeLabelNone, InferEffortHigh)
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh), other)
	tools := &harnessAffinityTestTools{}
	world := newHarnessTestWorld(t, router, tools.specs(), nil)
	parent := world.agent(t, &HarnessAgentSpec{Name: "parent", Tools: []string{"alpha", "beta", "gamma", "delta"}})
	root := parent.Run().Id()
	log := harnessCollect(t, parent)

	// a dropped connection is retried on the parent's affinity
	capacity := &InferError{Code: InferErrorCapacity, Model: harnessTestModel, Message: "the connection dropped"}
	router.script(&harnessScriptedCall{refuse: capacity}, harnessTextCall("the answer"))
	if err := parent.Prompt(t.Context(), "The secret word of the parent's conversation is marmalade.", nil); err != nil {
		t.Fatal(err)
	}
	<-router.called
	if err := world.clock.AwaitTimers(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(world.harness.settings.RetryBase)
	log.until(t, HarnessEventAgentSettled)
	if err := parent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	// the summary call, a fork of the agent's own request, on the same affinity
	router.script(harnessTextCall("the summary"))
	if err := parent.Compact(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	parentRequests := harnessRequestsOf(router, parent)
	if len(parentRequests) != 3 {
		t.Fatalf("the parent made %d requests", len(parentRequests))
	}
	for i, request := range parentRequests {
		if affinity := request.cacheAffinity(); affinity == nil || affinity.RunId != root || affinity.Conversation != "" {
			t.Fatalf("the parent's request %d names the affinity %+v, not its run's", i+1, affinity)
		}
		if request.callableTools() != nil {
			t.Fatalf("the parent's request %d names callable tools %v", i+1, request.callableTools())
		}
	}
	parentSalt, _ := InferCacheSaltCut(parentRequests[0].Messages[0].Text())

	// a child on the parent's model, naming its tools out of the parent's order
	router.script(harnessTextCall("the child's answer"))
	same := harnessLaunchSettled(t, world, parent, harnessTestModel, []string{"delta", "beta"}, "Check beta and delta.")
	// a quick question to another model: a child with a short brief
	router.script(harnessTextCall("4"))
	quick := harnessLaunchSettled(t, world, parent, "chutes-kimi-3-high", []string{"alpha"}, "Quick question: what is 2 + 2?")
	for _, child := range []HarnessAgent{same, quick} {
		requests := harnessRequestsOf(router, child)
		if len(requests) != 1 {
			t.Fatalf("the child %s made %d requests", child.Name(), len(requests))
		}
		request := requests[0]
		if affinity := request.cacheAffinity(); affinity == nil || affinity.RunId != root || child.Run().Id() == root {
			t.Fatalf("the child %s's request names the affinity %+v, not its root's", child.Name(), affinity)
		}
		if salt, _ := InferCacheSaltCut(request.Messages[0].Text()); salt == "" || salt != parentSalt {
			t.Fatalf("the child %s's salt line %q is not its parent's %q", child.Name(), salt, parentSalt)
		}
		for _, message := range request.Messages {
			if strings.Contains(message.Text(), "marmalade") {
				t.Fatalf("the child %s's request carries its parent's conversation", child.Name())
			}
		}
	}
	// on an automatic cache the child lists its own tools, in its parent's order, and may call each
	sameRequest := harnessRequestsOf(router, same)[0]
	if names := harnessRequestToolNames(sameRequest); !slices.Equal(names, []string{"beta", "delta"}) || sameRequest.callableTools() != nil {
		t.Fatalf("the child's tools: %v, callable %v", names, sameRequest.callableTools())
	}
	if !bytes.Equal([]byte(sameRequest.Messages[0].Text()), []byte(parentRequests[0].Messages[0].Text())) {
		t.Fatalf("the child's system text is not its parent's:\n%q\n%q", sameRequest.Messages[0].Text(), parentRequests[0].Messages[0].Text())
	}
	quickRequest := harnessRequestsOf(router, quick)[0]
	// The inherited deadline appends one trusted reminder after the child's own brief.
	const reminder = "Deliver the first pass on its checks. Later work follows once it passes."
	end := len(quickRequest.Messages)
	if quickRequest.Model != "chutes-kimi-3-high" || end < 3 {
		t.Fatalf("the quick question went to %s with %d messages", quickRequest.Model, end)
	}
	brief, phase := quickRequest.Messages[end-2].Text(), quickRequest.Messages[end-1].Text()
	if !strings.Contains(brief, "Quick question: what is 2 + 2?") || phase != reminder {
		t.Fatalf("the quick question and its deadline reminder were %q, %q", brief, phase)
	}

	// a continuation of the parent's run names the parent's affinity and keeps its salt
	nodes := []*HarnessPiEntry{}
	for _, node := range parent.(*harnessAgent).contextNodes {
		nodes = append(nodes, node.entry)
	}
	continued, err := world.harness.Continue(t.Context(), &HarnessAgentSpec{Model: harnessTestModel},
		&HarnessContinuation{ParentRunId: root, ParentNodeId: parent.(*harnessAgent).leafNodeId, Nodes: nodes, CacheSaltLine: parentSalt})
	if err != nil {
		t.Fatal(err)
	}
	continuedLog := harnessCollect(t, continued)
	router.script(harnessTextCall("continued"))
	if err := continued.Prompt(t.Context(), "go on", nil); err != nil {
		t.Fatal(err)
	}
	continuedLog.until(t, HarnessEventAgentSettled)
	if requests := harnessRequestsOf(router, continued); len(requests) != 1 || requests[0].cacheAffinity() == nil ||
		requests[0].cacheAffinity().RunId != root || continued.Run().AffinityRunId() != root {
		t.Fatal("the continuation does not name its continued run's affinity")
	}
}

// CACHE-7's Messages leg on the device (Q-CACHE-4, D-CACHE-5): a child on its parent's Messages model lists its
// parent's whole tool list, byte for byte and in its order, under its parent's system text, so it reads its parent's
// head; the request names the tools it may call; and the Harness's tool gate refuses its call to a tool outside its
// own set, which never runs.
func TestHarnessChildOnMessagesListsItsParentsWholeToolList(t *testing.T) {
	scripted := newHarnessScriptedRouter(t)
	router := &harnessFormTestRouter{harnessScriptedRouter: scripted, forms: map[string]InferApiForm{harnessTestModel: InferApiMessages}}
	tools := &harnessAffinityTestTools{}
	world := newHarnessTestWorld(t, scripted, tools.specs(), &HarnessArgs{Router: router})
	parent := world.agent(t, &HarnessAgentSpec{Name: "parent", Tools: []string{"alpha", "beta", "gamma", "delta"}})
	scripted.script(harnessTextCall("ready"))
	harnessPromptIdle(t, parent, "Plan the work.")
	if err := parent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}

	// the child calls alpha, which its set does not hold, then answers
	scripted.script(harnessToolsCall([3]string{"call_1", "alpha", `{}`}), harnessTextCall("done"))
	child := harnessLaunchSettled(t, world, parent, harnessTestModel, []string{"delta", "beta"}, "Use beta and delta only.")

	parentRequest := harnessRequestsOf(scripted, parent)[0]
	childRequests := harnessRequestsOf(scripted, child)
	if len(childRequests) != 2 {
		t.Fatalf("the child made %d requests", len(childRequests))
	}
	parentTools, err := json.Marshal(parentRequest.Tools)
	if err != nil {
		t.Fatal(err)
	}
	for i, request := range childRequests {
		childTools, err := json.Marshal(request.Tools)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(childTools, parentTools) {
			t.Fatalf("the child's request %d lists other tools than its parent's:\n%s\n%s", i+1, childTools, parentTools)
		}
		if request.Messages[0].Text() != parentRequest.Messages[0].Text() {
			t.Fatalf("the child's request %d has another system text than its parent's", i+1)
		}
		if callable := request.callableTools(); !slices.Equal(callable, []string{"beta", "delta"}) {
			t.Fatalf("the child's request %d names callable tools %v", i+1, callable)
		}
	}
	if names := harnessRequestToolNames(parentRequest); !slices.Equal(names, []string{"alpha", "beta", "gamma", "delta"}) {
		t.Fatalf("the parent's tools: %v", names)
	}
	refusal := childRequests[1].Messages[len(childRequests[1].Messages)-1]
	if refusal.Role != InferRoleTool || refusal.ToolCallId != "call_1" || !strings.Contains(refusal.Text(), "That tool is unavailable") ||
		strings.Contains(refusal.Text(), "alpha") || strings.Contains(refusal.Text(), "gamma") {
		t.Fatalf("the call outside the child's set answered %q", refusal.Text())
	}
	if ran := tools.runs("alpha"); ran != 0 {
		t.Fatalf("alpha ran %d times for a child that does not hold it", ran)
	}
	if extra := child.(*harnessAgent).headExtra; !slices.Equal(extra, []string{"alpha", "gamma"}) {
		t.Fatalf("the child's head lists %v past its set", extra)
	}
}

// A provider's half that calls some of its models on another API than Chat Completions.
type inferFormTestHalf struct {
	InferProviderHalf
	forms map[string]InferApiForm
}

// See inferProviderHalfForms.
func (self *inferFormTestHalf) ApiForm(providerModelId string) InferApiForm {
	if form, ok := self.forms[providerModelId]; ok {
		return form
	}
	return InferApiChatCompletions
}

// CACHE-7 through a Sidecar's own router: the half its direct path calls says which API each model is called on, by the
// provider's id for the model, so a child on a Messages model takes its parent's whole tool list and one on Chat
// Completions keeps its own. A half that names none, a route with no path here and a Sidecar with no router read as the
// kind's own API.
func TestHarnessReadsAModelsApiFromItsRoute(t *testing.T) {
	path := &InferDirectPath{settings: DefaultInferSettings(), halves: func(provider string, settings *InferSettings) (InferProviderHalf, error) {
		if provider == "engy" {
			return &inferFormTestHalf{forms: map[string]InferApiForm{"messages-id": InferApiMessages, "responses-id": InferApiResponses}}, nil
		}
		return nil, fmt.Errorf("no half for %s", provider)
	}}
	core := &Sidecar{}
	harness := &Harness{router: &harnessSidecarRouter{sidecar: core}}
	entry := func(provider string, id string, label ComputeLabel) *InferCatalogResolution {
		listed := testInferRemoteEntry(provider, "model", label, InferEffortHigh)
		listed.Remote.ProviderModelId = id
		return &InferCatalogResolution{Name: provider + "-model-high", Entry: listed}
	}
	messages := entry("engy", "messages-id", ComputeLabelNone)
	if form := harness.apiForm(messages); form != InferApiChatCompletions {
		t.Fatalf("a Sidecar with no router: %s", form)
	}
	core.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{{
		registration: &sidecarComputeRegistration{name: computeInferComponentName},
		component: &sidecarInfer{router: &inferRouter{remotePaths: &inferRemotePaths{
			paths: map[InferCatalogKind]InferRemotePath{InferCatalogKindDirect: path},
		}}},
	}}})
	for _, test := range []struct {
		selection *InferCatalogResolution
		form      InferApiForm
	}{
		{selection: messages, form: InferApiMessages},
		{selection: entry("engy", "responses-id", ComputeLabelNone), form: InferApiResponses},
		{selection: entry("engy", "chat-id", ComputeLabelNone), form: InferApiChatCompletions},
		{selection: entry("other", "messages-id", ComputeLabelNone), form: InferApiChatCompletions},
		{selection: entry("engy", "messages-id", ComputeLabelA1), form: InferApiChatCompletions},
	} {
		if form := harness.apiForm(test.selection); form != test.form {
			t.Errorf("%s as %s, %s: %s, want %s", test.selection.Name, test.selection.Entry.Remote.ProviderModelId, test.selection.Entry.Kind, form, test.form)
		}
	}

	parent := &harnessParentHead{model: messages.Name, tools: &harnessToolSet{names: []string{"read", "write"}}}
	own := &harnessToolSet{names: []string{"read"}}
	if head := harness.childHead(parent, messages, HarnessStrengthStrong, own); head.tools != parent.tools {
		t.Error("a child on Messages does not list its parent's tools")
	}
	// a tool its parent sends deferred is in no prefix: a child without it lists the rest, one that names it its own
	parent.deferred = []string{"write"}
	parent.tools.tools, parent.tools.specs = make([]HarnessTool, 2), make([]*HarnessToolSpec, 2)
	if head := harness.childHead(parent, messages, HarnessStrengthStrong, own); !slices.Equal(head.tools.names, []string{"read"}) || head.skills != parent.tools {
		t.Errorf("a child on Messages lists %v beside a tool its parent sends deferred", head.tools.names)
	}
	writer := &harnessToolSet{names: []string{"write"}}
	if head := harness.childHead(parent, messages, HarnessStrengthStrong, writer); head.tools != writer {
		t.Error("a child that names a deferred tool does not declare it")
	}
	parent.deferred = nil
	chat := entry("engy", "chat-id", ComputeLabelNone)
	if head := harness.childHead(parent, chat, HarnessStrengthStrong, own); head.tools != own || head.skills != parent.tools {
		t.Error("a child on Chat Completions does not keep its own tools under its parent's head")
	}
}

// CACHE-24 on the device (D-CACHE-29): with the run some way in on a model, a cheaper model is weighed at two estimates
// of the input still to come; under the switch's break-even the run keeps its model, over it the change is taken at the
// next call, its model_change naming price. The cost a person's switch shows first names the context written cold.
func TestHarnessModelChangeForPriceWaitsUntilItPays(t *testing.T) {
	cheap := testInferRemoteEntry("chutes", "kimi-3", ComputeLabelNone, InferEffortHigh)
	cheap.Remote.InputNanoUsdPerMillion = 9 * 1000 * 1000
	cheap.Remote.CachedInputNanoUsdPerMillion = 3 * 1000 * 1000
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh), cheap)
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Name: "priced"})
	cached := harnessTextCall("read")
	cached.events[2].Usage = &InferUsage{InputTokens: 10_000, CachedTokens: 8_000, OutputTokens: 2}
	router.script(cached)
	harnessPromptIdle(t, agent, strings.Repeat("The context grows with this sentence. ", 2000))
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}

	cost, err := agent.ModelSwitchCost(t.Context(), "chutes-kimi-3-high")
	if err != nil {
		t.Fatal(err)
	}
	if cost.From != harnessTestModel || cost.To != "chutes-kimi-3-high" || cost.ContextTokens < 10_000 || cost.CachedPercent != 80 {
		t.Fatalf("the switch's cost: %+v", cost)
	}
	if want := harnessTokensNanoUsd(cost.ContextTokens, 9*1000*1000); cost.WriteNanoUsd != want || cost.ReadNanoUsd != harnessTokensNanoUsd(cost.ContextTokens, 15*1000*1000) {
		t.Fatalf("the switch writes %d and reads %d nano-USD", cost.WriteNanoUsd, cost.ReadNanoUsd)
	}
	if text := cost.Text(); !strings.Contains(text, "cold on chutes-kimi-3-high") || !strings.Contains(text, "80% of the run's input") {
		t.Fatalf("the switch's line: %q", text)
	}
	// the gap per input token, at the run's h of 0.8: (45 × 0.2 + 15 × 0.8) − (9 × 0.2 + 3 × 0.8) nano-USD, so the
	// change pays once the input still to come passes the write over that gap
	gap := (45.0*0.2 + 15.0*0.8) - (9.0*0.2 + 3.0*0.8)
	breakEven := int64(float64(cost.WriteNanoUsd) / gap)
	if changed := func() bool {
		_, changed, err := agent.ChangeModelForPrice(t.Context(), "chutes-kimi-3-high", breakEven/2)
		if err != nil {
			t.Fatal(err)
		}
		return changed
	}(); changed {
		t.Fatal("a change that does not pay for its write was taken")
	}
	router.script(harnessTextCall("still here"))
	harnessPromptIdle(t, agent, "go on")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if requests := harnessRequestsOf(router, agent); requests[len(requests)-1].Model != harnessTestModel {
		t.Fatalf("the run moved to %s", requests[len(requests)-1].Model)
	}
	_, changed, err := agent.ChangeModelForPrice(t.Context(), "chutes-kimi-3-high", breakEven*2)
	if err != nil || !changed {
		t.Fatalf("a change that pays was not taken: %v", err)
	}
	router.script(harnessTextCall("on the cheaper model"))
	harnessPromptIdle(t, agent, "and on")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	requests := harnessRequestsOf(router, agent)
	if requests[len(requests)-1].Model != "chutes-kimi-3-high" {
		t.Fatalf("the run is on %s", requests[len(requests)-1].Model)
	}
	changedBy := ""
	for _, node := range world.journal.runNodes[agent.Run().Id()] {
		if node.Entry.Type() == HarnessPiEntryModelChange && node.Entry.object.str("modelId") == "chutes-kimi-3-high" {
			changedBy = node.Entry.object.str("changedBy")
		}
	}
	if changedBy != HarnessModelChangedByPrice {
		t.Fatalf("the model_change names %q", changedBy)
	}
	// a model that costs no less never pays
	if _, changed, err := agent.ChangeModelForPrice(t.Context(), harnessTestModel, 1<<40); err != nil || changed {
		t.Fatalf("a dearer model was taken for price: %v", err)
	}
}

// CACHE-21's device half (D-CACHE-27): a run's turns keep the settings its first set, tool_choice, the schema, the
// effort, the output cap and the sampling, and a change of effort alone on the same model is a planned break labeled a
// setting change, not a model change.
func TestHarnessSettingsStayFixedAndAnEffortChangeIsASettingChange(t *testing.T) {
	scripted := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortLow, InferEffortHigh),
		testInferRemoteEntry("chutes", "kimi-3", ComputeLabelNone, InferEffortHigh))
	half, err := newInferProviderEngy(DefaultInferProviderOpenAiSettings(), DefaultInferEngySettings())
	if err != nil {
		t.Fatal(err)
	}
	router := &harnessCacheTestRouter{harnessScriptedRouter: scripted, half: half}
	world := newHarnessRecordTestWorld(t, router, nil)
	agent := world.agent(t, &HarnessAgentSpec{Name: "settled"})
	log := harnessCollect(t, agent)
	labels := map[uint64]string{}
	prompt := func(text string, input uint64, cached uint64) {
		t.Helper()
		scripted.script(harnessCacheTextCall(text, input, cached))
		harnessPromptIdle(t, agent, text)
		for _, event := range log.until(t, HarnessEventAgentSettled) {
			if event.Type != HarnessEventUsage {
				continue
			}
			var tokens uint64
			event.Decode("inputTokens", &tokens)
			labels[tokens] = "none"
			if miss := event.CacheMiss(); miss != nil {
				labels[tokens] = miss.Text()
			}
		}
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	prompt("one", 4000, 0)
	prompt("two", 4300, 4000)
	if err := agent.SetModel("engy-glm-5.2-low"); err != nil {
		t.Fatal(err)
	}
	prompt("three", 4600, 0)
	if err := agent.SetModel("chutes-kimi-3-high"); err != nil {
		t.Fatal(err)
	}
	prompt("four", 4900, 0)
	want := map[uint64]string{4000: "none", 4300: "none", 4600: "planned break (setting_change)", 4900: "planned break (model_change)"}
	for input, label := range want {
		if labels[input] != label {
			t.Errorf("the call of %d input tokens is labeled %q, want %q", input, labels[input], label)
		}
	}
	requests := harnessRequestsOf(scripted, agent)
	first := requests[0]
	for i, request := range requests[1:] {
		if request.ToolChoice != first.ToolChoice || !bytes.Equal(request.Schema, first.Schema) || request.Reasoning != first.Reasoning ||
			request.MaxOutput != first.MaxOutput || fmt.Sprint(request.Sampling) != fmt.Sprint(first.Sampling) {
			t.Fatalf("request %d changes a setting the prefix counts", i+2)
		}
	}
}

// A switch to a model that charges more for a cache write than for input is shown and weighed at that price, as the
// seller bills the context's write (§50.11), and its line says from how much more input the lower price makes up for
// it. One that lists no write price costs its input price, and a dearer model's line names no such point.
func TestHarnessModelSwitchCountsTheListedWritePrice(t *testing.T) {
	marked := testInferRemoteEntry("chutes", "kimi-3", ComputeLabelNone, InferEffortHigh)
	marked.Remote.InputNanoUsdPerMillion = 10 * 1000 * 1000
	marked.Remote.CachedInputNanoUsdPerMillion = 1000 * 1000
	marked.Remote.Cache = &InferRemoteCache{Mode: InferCacheModeMarked, Lifetimes: []*InferRemoteCacheLifetime{
		{Seconds: 300, WriteNanoUsdPerMillion: 12_500_000}, {Seconds: 3600, WriteNanoUsdPerMillion: 20_000_000}}}
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh), marked)
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Name: "marked"})
	router.script(harnessTextCall("read"))
	harnessPromptIdle(t, agent, strings.Repeat("The context grows with this sentence. ", 2000))
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	cost, err := agent.ModelSwitchCost(t.Context(), "chutes-kimi-3-high")
	if err != nil {
		t.Fatal(err)
	}
	if want := harnessTokensNanoUsd(cost.ContextTokens, 12_500_000); cost.ContextTokens < 10_000 || cost.WriteNanoUsd != want {
		t.Fatalf("a write of %d tokens is shown at %d nano-USD, want %d", cost.ContextTokens, cost.WriteNanoUsd, want)
	}
	if cost.PaysFromTokens <= 1 || !cost.PaysOver(cost.PaysFromTokens+1) || cost.PaysOver(cost.PaysFromTokens-1) {
		t.Errorf("the change is said to pay from %d tokens", cost.PaysFromTokens)
	}
	if text := cost.Text(); !strings.Contains(text, "Its lower price makes up for that once the run reads about "+
		harnessMeterTokens(uint64(cost.PaysFromTokens), harnessMeterTokenUnit(uint64(cost.PaysFromTokens)))+" more tokens.") {
		t.Errorf("the switch's line: %q", text)
	}
	if err := agent.SetModel("chutes-kimi-3-high"); err != nil {
		t.Fatal(err)
	}
	router.script(harnessTextCall("switched"))
	harnessPromptIdle(t, agent, "go on")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	back, err := agent.ModelSwitchCost(t.Context(), harnessTestModel)
	if err != nil {
		t.Fatal(err)
	}
	if want := harnessTokensNanoUsd(back.ContextTokens, 45*1000*1000); back.WriteNanoUsd != want || back.PaysFromTokens != 0 || strings.Contains(back.Text(), "makes up") {
		t.Errorf("the switch back to the dearer model: %+v, want a write of %d", back, want)
	}
}

// The pieces: a child's tools in its parent's order, those its parent lacks after them; tokens priced per million,
// saturating; and a change that costs as much or more never paying.
func TestHarnessCacheAffinityPieces(t *testing.T) {
	if got := harnessParentOrder([]string{"read", "ls", "grep", "find"}, []string{"find", "web", "ls"}); !slices.Equal(got, []string{"ls", "find", "web"}) {
		t.Fatalf("the parent's order: %v", got)
	}
	if got := harnessParentOrder([]string{"read"}, nil); got != nil {
		t.Fatalf("no tools named: %v", got)
	}
	if got := harnessTokensNanoUsd(80_000, 5_000_000_000); got != 400_000_000 {
		t.Fatalf("80K tokens at $5 per million: %d nano-USD", got)
	}
	if got := harnessTokensNanoUsd(1<<62, 1<<62); got != ^uint64(0) {
		t.Fatalf("an overflow saturates: %d", got)
	}
	same := &HarnessModelSwitchCost{fromInput: 10, fromCached: 1, toInput: 10, toCached: 1, hitRate: 0.5}
	if same.PaysOver(1 << 40) {
		t.Fatal("a model of the same price pays")
	}
	cheaper := &HarnessModelSwitchCost{fromInput: 10_000_000, toInput: 1_000_000, WriteNanoUsd: 9}
	if cheaper.PaysOver(1) || !cheaper.PaysOver(2) || cheaper.paysFrom() != 2 {
		t.Fatalf("a 9 nano-USD write against a 9 nano-USD saving a token pays from %d tokens", cheaper.paysFrom())
	}
	if same.paysFrom() != 0 || (&HarnessModelSwitchCost{fromInput: 1, WriteNanoUsd: math.MaxUint64}).paysFrom() != 0 {
		t.Fatal("a change that never pays names the tokens it pays from")
	}
	if (&HarnessModelSwitchCost{WriteNanoUsd: 5, ReadNanoUsd: 7}).CacheNanoUsd() != 0 {
		t.Fatal("a write cheaper than the read costs the cache")
	}
}
