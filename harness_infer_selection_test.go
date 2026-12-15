//go:build !ios_extension && !sidecar_http && !js

// Exercises the private model selection through journal rendering, native admission and the Work stream relay.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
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
	systemNodeId, _, ok := sessions.Node(runId, agent.systemNodeId)
	if !ok {
		t.Fatal("the system node did not journal")
	}
	journalInput := func(prompt string) Id {
		t.Helper()
		input, err := agent.journalMessage(ctx, NewHarnessPiUserMessage(prompt, nil, clock.Now().UnixMilli()), false, "")
		if err != nil {
			t.Fatal(err)
		}
		inputNodeId, _, ok := sessions.Node(runId, input.Id())
		if !ok {
			t.Fatal("the user node did not journal")
		}
		return inputNodeId
	}
	prepare := func() *harnessTurnCall {
		t.Helper()
		prepared, refused, fatal := agent.prepareTurnCall(ctx)
		if prepared == nil || refused != nil || fatal != nil {
			t.Fatalf("preparing the turn returned refusal %v and fatal error %v", refused, fatal)
		}
		return prepared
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

	inputNodeId := journalInput("Name a color.")
	initial := prepare()
	request, selected := initial.request, initial.selection
	if entry := selected.Entry; !entry.matchesPolicyModel() || entry.policyModel.policy != initialPolicy ||
		entry.Remote.ProviderModelId != "test/model-35b" {
		t.Fatal("the initial resolution lost its verified pin")
	}
	initialHash, err := SessionRequestSha256Of(request)
	if err != nil {
		t.Fatal(err)
	}
	initialContext := journal.callContext(runId, "")
	if initialContext == nil || !initialContext.GetExact() || !bytes.Equal(initialContext.GetInputNodeId(), inputNodeId.Bytes()) ||
		!bytes.Equal(initialContext.GetSystemNodeId(), systemNodeId.Bytes()) || !bytes.Equal(initialContext.GetRequestSha256(), initialHash[:]) {
		t.Fatal("the initial render lost its exact journal context")
	}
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

	const freshPrompt = "Name a shape."
	freshInputNodeId := journalInput(freshPrompt)
	fresh := prepare()
	callContext := journal.callContext(runId, "")
	if callContext == nil || !callContext.GetExact() || callContext.GetRenderer() != SessionRendererHarness2 {
		t.Fatal("the plain-text render has no exact call context")
	}
	// the replacement measures no mode, so the lean context took the guided prompt in a system message after the input
	patchNodeId, _, ok := sessions.Node(runId, agent.systemNodeId)
	if !ok || patchNodeId == systemNodeId || agent.contextMode() != HarnessModeGuided {
		t.Fatal("the fresh render did not take the replacement's mode")
	}
	if freshInputNodeId == inputNodeId || !bytes.Equal(callContext.GetInputNodeId(), patchNodeId.Bytes()) ||
		!bytes.Equal(callContext.GetSystemNodeId(), patchNodeId.Bytes()) || bytes.Equal(callContext.GetRequestSha256(), initialHash[:]) {
		t.Fatalf("the fresh render reused the stale context: %+v", callContext)
	}
	var params InferRequest
	if err := json.Unmarshal(callContext.GetParams(), &params); err != nil {
		t.Fatal(err)
	}
	if params.Model != name || params.RunId == nil || *params.RunId != runId || params.AgentId == nil ||
		*params.AgentId != agentId || params.Budget == nil || *params.Budget != *budget {
		t.Fatalf("the recorded call params changed: %s", callContext.GetParams())
	}
	if err := agent.inferSelectedWithWork(ctx, fresh.request, fresh.selection, activity, receive); err != nil {
		t.Fatal(err)
	}
	calls := world.direct.called()
	if len(calls) != 1 || world.dispatched() != 1 || world.budgets.asked != 1 || len(world.policy.operations) != 1 {
		t.Fatalf("fresh selection reached %d providers, %d budget checks and %d remote gates",
			world.dispatched(), world.budgets.asked, len(world.policy.operations))
	}
	call := calls[0]
	if call.Request != fresh.request || call.Request == request || call.Name != name || call.Policy != replacement ||
		call.Entry.HarnessMode != HarnessModeGuided || call.Entry.Remote.ProviderModelId != "test/repinned-model" {
		t.Fatalf("the provider received a different request or selection: %+v", call)
	}
	if sent := call.Request; sent.Model != params.Model || sent.RunId == nil || *sent.RunId != *params.RunId ||
		sent.AgentId == nil || *sent.AgentId != *params.AgentId || sent.Budget == nil || *sent.Budget != *params.Budget {
		t.Fatalf("the provider request lost its recorded model, run, agent or budget: %+v", sent)
	}
	messages := call.Request.Messages
	if len(messages) == 0 {
		t.Fatal("the provider request has no messages")
	}
	if last := messages[len(messages)-1]; last == nil || last.Role != InferRoleUser || last.Text() != freshPrompt {
		t.Fatalf("the provider request did not end with the fresh user input: %+v", last)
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

// Overrides the request renderer while the embedded journal keeps the run's nodes.
type harnessTestTurnJournal struct {
	HarnessContextJournal
	render func(context.Context, *HarnessRenderArgs) (*InferRequest, error)
}

// Produces the injected request or error.
func (self *harnessTestTurnJournal) Render(ctx context.Context, args *HarnessRenderArgs) (*InferRequest, error) {
	return self.render(ctx, args)
}

// The public opener sends the turn's identity fields even when the injected render fills them differently.
func TestHarnessCallOnceUsesPreparedLegacyRequest(t *testing.T) {
	ctx := t.Context()
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	world.harness.journal = &harnessTestTurnJournal{
		HarnessContextJournal: world.journal,
		render: func(ctx context.Context, args *HarnessRenderArgs) (*InferRequest, error) {
			request, err := world.journal.Render(ctx, args)
			if err != nil {
				return nil, err
			}
			otherRunId, otherAgentId := NewId(), NewId()
			request.Model = "directtest-test-model-35b-high"
			request.RunId = &otherRunId
			request.AgentId = &otherAgentId
			request.Budget = &InferBudgetRef{Kind: InferBudgetGrant, Id: NewId()}
			return request, nil
		},
	}
	budgetId := NewId()
	agent := world.agent(t, &HarnessAgentSpec{Budget: &HarnessBudget{Id: budgetId}}).(*harnessAgent)
	if _, err := agent.journalMessage(ctx, NewHarnessPiUserMessage("Continue.", nil, world.clock.Now().UnixMilli()), false, ""); err != nil {
		t.Fatal(err)
	}
	router.script(harnessTextCall("Done."))
	message, refused, fatal := agent.callOnce(ctx)
	if message == nil || message.Text() != "Done." || message.Model() != harnessTestModel || refused != nil || fatal != nil {
		t.Fatalf("the legacy call returned message %v, refusal %v, and fatal error %v", message, refused, fatal)
	}
	requests := router.made()
	if len(requests) != 1 {
		t.Fatalf("the legacy router received %d requests", len(requests))
	}
	request := requests[0]
	if request.Model != harnessTestModel || request.RunId == nil || *request.RunId != agent.run.Id() ||
		request.AgentId == nil || *request.AgentId != agent.Id() || request.Budget == nil ||
		request.Budget.Kind != InferBudgetHarness || request.Budget.Id != budgetId {
		t.Fatalf("the legacy request used conflicting render fields: %+v", request)
	}
}

// An inference error wrapped by an injected renderer remains a fatal render failure before dispatch.
func TestHarnessCallOncePreservesInjectedRenderFailure(t *testing.T) {
	ctx := t.Context()
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	renderFailure := fmt.Errorf("test render failed: %w", newInferError(InferErrorModelRefused, "the test renderer stopped"))
	world.harness.journal = &harnessTestTurnJournal{
		HarnessContextJournal: world.journal,
		render: func(context.Context, *HarnessRenderArgs) (*InferRequest, error) {
			return nil, renderFailure
		},
	}
	agent := world.agent(t, nil).(*harnessAgent)
	if _, err := agent.journalMessage(ctx, NewHarnessPiUserMessage("Continue.", nil, world.clock.Now().UnixMilli()), false, ""); err != nil {
		t.Fatal(err)
	}
	message, refused, fatal := agent.callOnce(ctx)
	if message != nil || refused != nil || !errors.Is(fatal, renderFailure) || len(router.made()) != 0 {
		t.Fatalf("the failed render returned message %v, refusal %v, fatal error %v, and %d requests",
			message, refused, fatal, len(router.made()))
	}
}
