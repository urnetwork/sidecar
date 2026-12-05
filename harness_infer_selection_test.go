//go:build !ios_extension && !sidecar_http && !js

// Exercises the private model selection through journal rendering, native admission and the Work stream relay.

package sidecar

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"slices"
	"testing"
)

// A same-name policy replacement refuses the old selection before Work or dispatch. A fresh render reaches the
// provider with its journaled request and the replacement pin.
func TestHarnessSelectedWorkRelayPreservesRenderedCall(t *testing.T) {
	const name = "directtest-test-model-35b-high"
	const activity = "working on a turn"
	ctx := t.Context()
	world, initialPolicy, _ := testInferHarnessModeCheck(t)
	host := &Sidecar{log: NewNoopLogger()}
	registration := newSidecarComputeRegistration(computeInferComponentName, func(_ *Sidecar) (*sidecarInfer, error) {
		return &sidecarInfer{router: world.router}, nil
	}, nil)
	host.compute.Store(newSidecarComputeComponents(host, []*sidecarComputeRegistration{registration}))
	t.Cleanup(host.closeComputeComponents)
	router := &harnessSidecarRouter{sidecar: host}

	instance, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	store, err := instance.Store(&testNetworkId).Directory(sessionComponentName, sessionComponentName)
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := NewSessionJournal(&SessionJournalArgs{Record: newHarnessTestRecordLog(), Store: store, Redactor: redactor,
		Settings: DefaultSessionSettings(), Ingest: DefaultSidecarSettings().Ingest})
	if err != nil {
		t.Fatal(err)
	}
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return sessions, nil })
	clock := newHarnessTestClock()
	harness, err := NewHarness(&HarnessArgs{
		Router: router, Journal: journal, Runs: runs, Skill: &harnessTestSkill{text: "Answer briefly."}, Clock: clock,
		Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	spec := &HarnessAgentSpec{Model: name, Budget: &HarnessBudget{Id: NewId()}}
	started, err := harness.NewAgent(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	agent := started.(*harnessAgent)
	runId, agentId := agent.run.Id(), agent.Id()
	budget := &InferBudgetRef{Kind: InferBudgetHarness, Id: spec.Budget.Id}
	input, err := agent.journalMessage(ctx, NewHarnessPiUserMessage("Name a color.", nil, clock.Now().UnixMilli()), false, "")
	if err != nil {
		t.Fatal(err)
	}
	resolve := func() *InferCatalogResolution {
		t.Helper()
		selected, err := harness.modelEntry(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		return selected
	}
	render := func(selected *InferCatalogResolution) *InferRequest {
		t.Helper()
		request, err := journal.Render(ctx, &HarnessRenderArgs{RunId: runId, InputNodeId: input.Id(),
			SystemNodeId: agent.systemNodeId, Model: selected.Name, AgentId: &agentId, Budget: budget})
		if err != nil {
			t.Fatal(err)
		}
		return request
	}
	workSerial := func() uint64 {
		work := &agent.workActivity
		work.stateLock.Lock()
		defer work.stateLock.Unlock()
		return work.serial
	}
	initialSerial := workSerial()
	var received []*InferEvent
	receive := func(event *InferEvent) {
		received = append(received, event)
		member, _, _ := agent.workMember(clock.Now())
		switch event.Kind {
		case InferEventStart:
			if member.Busy != AgentStateWorking || member.Activity != activity {
				t.Errorf("work at start: %s %q", member.Busy, member.Activity)
			}
		case InferEventEnd:
			if member.Busy != AgentStateIdle {
				t.Errorf("work at end: %s", member.Busy)
			}
		}
	}

	selected := resolve()
	if entry := selected.Entry; !entry.matchesPolicyModel() || entry.policyModel.policy != initialPolicy {
		t.Fatal("the initial resolution lost its verified policy")
	}
	request := render(selected)
	refusedInput := func(request *InferRequest, selected *InferCatalogResolution) {
		t.Helper()
		refused := testInferErrorOf(t, agent.inferSelectedWithWork(ctx, request, selected, activity, receive), InferErrorModelRefused)
		if refused.Reason == inferRefusedRuleSelectionChanged {
			t.Fatal("an invalid input was reported as policy turnover")
		}
	}
	refusedInput(request, nil)
	wrongModel := *request
	wrongModel.Model = "directtest-test-model-35b-off"
	refusedInput(&wrongModel, selected)
	replacement := testInferHarnessModeReplacement(t)
	world.policy.setPolicy(replacement, nil)
	refused := testInferErrorOf(t, agent.inferSelectedWithWork(ctx, request, selected, activity, receive), InferErrorModelRefused)
	if refused.Reason != inferRefusedRuleSelectionChanged || refused.Model != name {
		t.Fatalf("stale selection returned %q for %q", refused.Reason, refused.Model)
	}
	if len(received) != 0 || world.dispatched() != 0 || world.budgets.asked != 0 || len(world.policy.operations) != 0 ||
		workSerial() != initialSerial {
		t.Fatal("a refused open reached the provider, admission effects, or Work relay")
	}

	freshSelection := resolve()
	fresh := render(freshSelection)
	callContext := journal.callContext(runId, "")
	if callContext == nil || !callContext.GetExact() || callContext.GetRenderer() != SessionRendererHarness2 {
		t.Fatal("the plain-text render has no exact call context")
	}
	var params InferRequest
	if err := json.Unmarshal(callContext.GetParams(), &params); err != nil {
		t.Fatal(err)
	}
	if params.Model != name || params.RunId == nil || *params.RunId != runId || params.AgentId == nil ||
		*params.AgentId != agentId || params.Budget == nil || *params.Budget != *budget {
		t.Fatalf("the recorded call params changed: %s", callContext.GetParams())
	}
	if err := agent.inferSelectedWithWork(ctx, fresh, freshSelection, activity, receive); err != nil {
		t.Fatal(err)
	}
	calls := world.direct.called()
	if len(calls) != 1 || world.dispatched() != 1 || world.budgets.asked != 1 || len(world.policy.operations) != 1 {
		t.Fatalf("fresh selection reached %d providers, %d budget checks and %d remote gates",
			world.dispatched(), world.budgets.asked, len(world.policy.operations))
	}
	call := calls[0]
	if call.Request != fresh || call.Name != name || call.Policy != replacement ||
		call.Entry.HarnessMode != HarnessModeGuided || call.Entry.Remote.ProviderModelId != "test/repinned-model" {
		t.Fatalf("the provider received a different request or selection: %+v", call)
	}
	if sent := call.Request; sent.Model != params.Model || sent.RunId == nil || *sent.RunId != *params.RunId ||
		sent.AgentId == nil || *sent.AgentId != *params.AgentId || sent.Budget == nil || *sent.Budget != *params.Budget {
		t.Fatalf("the provider request lost its recorded model, run, agent or budget: %+v", sent)
	}
	hash, err := SessionRequestSha256Of(call.Request)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hash[:], callContext.GetRequestSha256()) {
		t.Fatalf("the provider request hashes to %x and the journal has %x", hash, callContext.GetRequestSha256())
	}
	wantKinds := []InferEventKind{InferEventStart, InferEventText, InferEventUsage, InferEventEnd}
	if kinds := testInferKinds(received); !slices.Equal(kinds, wantKinds) {
		t.Fatalf("relayed events: %v", kinds)
	}
	if usage := received[2].Usage; testInferText(received) != "direct" || usage == nil ||
		usage.InputTokens != 3 || usage.OutputTokens != 1 {
		t.Fatalf("the relay changed the text or usage: %+v", received)
	}
	if workSerial() != initialSerial+1 {
		t.Fatal("the fresh stream must begin one Work operation")
	}
}

// An injected public router is available to legacy calls and cannot take an explicitly bound request.
func TestHarnessSelectedWorkRelayRefusesPublicOnlyRouter(t *testing.T) {
	ctx := t.Context()
	router := newHarnessScriptedRouter(t)
	agent := &harnessAgent{harness: &Harness{router: router}}
	selected, err := agent.harness.modelEntry(ctx, harnessTestModel)
	if err != nil {
		t.Fatal(err)
	}
	request := testInferRequest(selected.Name, "")
	err = agent.inferSelectedWithWork(ctx, request, selected, "working on a turn", func(_ *InferEvent) {
		t.Error("an unsupported bound router relayed an event")
	})
	refused := testInferErrorOf(t, err, InferErrorModelRefused)
	if refused.Reason == inferRefusedRuleSelectionChanged || len(router.made()) != 0 {
		t.Fatal("an unsupported bound router must refuse before calling the public opener")
	}
}
