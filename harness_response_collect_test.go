//go:build !ios_extension && !sidecar_http && !js

// Exercises one-shot collection with a native journal, signed admission and a scripted path.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Synthetic model, user prompt and Work label shared by the checked fixtures.
const (
	testHarnessResponseModel    = "directtest-test-model-35b-high"
	testHarnessResponsePrompt   = "Name a color."
	testHarnessResponseActivity = "working on a turn"
)

// One resident user leaf under the checked native Sidecar router.
type testHarnessResponseWorld struct {
	infer        *testInferCheckWorld
	policy       *ComputePolicy
	agent        *harnessAgent
	journal      *harnessSessionJournal
	renderArgs   HarnessRenderArgs
	inputNodeId  Id
	systemNodeId Id
}

// Sets up the real render and checked open over memory stores and local signed fixture policy.
func newTestHarnessResponseWorld(t *testing.T) *testHarnessResponseWorld {
	t.Helper()
	infer, policy, _ := testInferHarnessStrengthCheck(t)
	host := &Sidecar{log: NewNoopLogger()}
	registration := newSidecarComputeRegistration(computeInferComponentName, func(_ *Sidecar) (*sidecarInfer, error) {
		return &sidecarInfer{router: infer.router}, nil
	}, nil)
	host.compute.Store(newSidecarComputeComponents(host, []*sidecarComputeRegistration{registration}))
	t.Cleanup(host.closeComputeComponents)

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
	harness, err := NewHarness(&HarnessArgs{Router: &harnessSidecarRouter{sidecar: host}, Journal: journal, Runs: runs,
		Skill: &harnessTestSkill{text: "Answer briefly."}, Clock: clock, WorkspaceParent: t.TempDir(),
		Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	budgetId := NewId()
	started, err := harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: testHarnessResponseModel, Budget: &HarnessBudget{Id: budgetId}})
	if err != nil {
		t.Fatal(err)
	}
	agent := started.(*harnessAgent)
	input, err := agent.journalMessage(t.Context(), NewHarnessPiUserMessage(testHarnessResponsePrompt, nil, clock.Now().UnixMilli()), false, "")
	if err != nil {
		t.Fatal(err)
	}
	runId, agentId := agent.run.Id(), agent.Id()
	inputNodeId, _, ok := sessions.Node(runId, input.Id())
	if !ok {
		t.Fatal("the user node did not journal")
	}
	systemNodeId, _, ok := sessions.Node(runId, agent.systemNodeId)
	if !ok {
		t.Fatal("the system node did not journal")
	}
	return &testHarnessResponseWorld{infer: infer, policy: policy, agent: agent, journal: journal,
		inputNodeId: inputNodeId, systemNodeId: systemNodeId,
		renderArgs: HarnessRenderArgs{RunId: runId, AgentId: &agentId, InputNodeId: input.Id(), SystemNodeId: agent.systemNodeId,
			Model: testHarnessResponseModel, Budget: &InferBudgetRef{Kind: InferBudgetHarness, Id: budgetId}}}
}

// Renders a fresh typed request from the retained leaf.
func (self *testHarnessResponseWorld) prepare(t *testing.T) *harnessTurnCall {
	t.Helper()
	prepared, refused, fatal := self.agent.prepareTurnCall(t.Context())
	if prepared == nil || refused != nil || fatal != nil {
		t.Fatalf("preparing the response returned refusal %v and fatal error %v", refused, fatal)
	}
	return prepared
}

// Samples the number of Work operations without racing the relay.
func (self *testHarnessResponseWorld) workSerial() uint64 {
	work := &self.agent.workActivity
	work.stateLock.Lock()
	defer work.stateLock.Unlock()
	return work.serial
}

// Frames the expected synthetic events independently of the collector.
func testHarnessResponseDigest(t *testing.T, events ...*InferEvent) [sha256.Size]byte {
	t.Helper()
	var frames bytes.Buffer
	for _, event := range events {
		encoded, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		if err := binary.Write(&frames, binary.BigEndian, uint64(len(encoded))); err != nil {
			t.Fatal(err)
		}
		frames.Write(encoded)
	}
	return sha256.Sum256(frames.Bytes())
}

// Opens the same signed model on the same journal parent four times. Content and usage evidence can differ or agree,
// while only the original occurrence can consume each completion.
func TestHarnessCollectedResponseKeepsCheckedAttemptsSeparate(t *testing.T) {
	world := newTestHarnessResponseWorld(t)
	snapshot, err := world.journal.renderSnapshot(&world.renderArgs)
	if err != nil {
		t.Fatal(err)
	}
	recorded := snapshot.recordedContext()
	if !recorded.GetExact() || !bytes.Equal(recorded.GetInputNodeId(), world.inputNodeId.Bytes()) ||
		!bytes.Equal(recorded.GetSystemNodeId(), world.systemNodeId.Bytes()) {
		t.Fatal("the fixture did not render the retained input and system nodes")
	}
	attempts := []struct {
		name       string
		text       string
		usage      InferUsage
		request    *InferRequest
		occurrence *harnessResponseOccurrence
		completion *harnessResponseCompletion
		digest     [sha256.Size]byte
	}{
		{name: "A", text: "red", usage: InferUsage{InputTokens: 71, OutputTokens: 1}},
		{name: "B", text: "blue", usage: InferUsage{InputTokens: 71, OutputTokens: 1}},
		{name: "C", text: "red", usage: InferUsage{InputTokens: 71, OutputTokens: 3}},
		{name: "D", text: "red", usage: InferUsage{InputTokens: 71, OutputTokens: 1}},
	}
	for i := range attempts {
		attempt := &attempts[i]
		prepared := world.prepare(t)
		attempt.request = prepared.request
		requestJson, err := json.Marshal(attempt.request)
		if err != nil {
			t.Fatal(err)
		}
		requestHash, err := SessionRequestSha256Of(attempt.request)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(requestJson, snapshot.requestBytes()) || !bytes.Equal(requestHash[:], recorded.GetRequestSha256()) ||
			!proto.Equal(world.journal.callContext(world.renderArgs.RunId, ""), recorded) {
			t.Fatalf("attempt %s changed the live request or recorded context", attempt.name)
		}
		world.infer.direct.script = func(_ context.Context, _ *InferCall, emit InferEmit) error {
			emit(&InferEvent{Kind: InferEventText, Text: attempt.text})
			emit(&InferEvent{Kind: InferEventUsage, Usage: &attempt.usage})
			return nil
		}
		attempt.occurrence = newHarnessResponseOccurrence()
		accepted, completion, err := attempt.occurrence.open(t.Context(), world.agent, prepared,
			testHarnessResponseActivity, world.infer.settings.EventPendingMaxByteCount, nil)
		if err != nil || !accepted || completion == nil {
			t.Fatalf("attempt %s accepted %t, completion %v, error %v", attempt.name, accepted, completion, err)
		}
		attempt.completion = completion
	}
	calls := world.infer.direct.called()
	if len(calls) != len(attempts) || world.infer.dispatched() != len(attempts) {
		t.Fatalf("dispatched %d direct and %d total calls", len(calls), world.infer.dispatched())
	}
	sentRequests := map[*InferRequest]bool{}
	for i, call := range calls {
		sent := call.Request
		if sent != attempts[i].request || sentRequests[sent] || call.Policy != world.policy || !call.Entry.matchesPolicyModel() ||
			call.Name != testHarnessResponseModel || call.Entry.Remote.ProviderModelId != "test/model-35b" ||
			sent.Model != testHarnessResponseModel || sent.RunId == nil || *sent.RunId != world.renderArgs.RunId ||
			sent.AgentId == nil || *sent.AgentId != *world.renderArgs.AgentId || sent.Budget == nil || *sent.Budget != *world.renderArgs.Budget {
			t.Fatalf("provider call %s did not carry its own request and the common signed pin", attempts[i].name)
		}
		sentRequests[sent] = true
		if len(sent.Messages) == 0 {
			t.Fatalf("provider call %s lost the rendered messages", attempts[i].name)
		}
		if last := sent.Messages[len(sent.Messages)-1]; last == nil || last.Role != InferRoleUser || last.Text() != testHarnessResponsePrompt {
			t.Fatalf("provider call %s lost the common user input", attempts[i].name)
		}
	}
	first := &attempts[0]
	for _, other := range attempts[1:] {
		if first.occurrence.take(other.completion) != nil || other.occurrence.take(first.completion) != nil {
			t.Fatalf("attempts A and %s could exchange completions", other.name)
		}
	}
	for i := range attempts {
		attempt := &attempts[i]
		evidence := attempt.occurrence.take(attempt.completion)
		want := testHarnessResponseDigest(t, &InferEvent{Kind: InferEventStart}, &InferEvent{Kind: InferEventText, Text: attempt.text},
			&InferEvent{Kind: InferEventUsage, Usage: &attempt.usage}, &InferEvent{Kind: InferEventEnd})
		if evidence == nil || evidence.digest != want || evidence.usage == nil || *evidence.usage != attempt.usage ||
			evidence.terminal == nil || evidence.terminal.Kind != InferEventEnd || attempt.occurrence.take(attempt.completion) != nil {
			t.Fatalf("attempt %s could not take its exact evidence once", attempt.name)
		}
		attempt.digest = evidence.digest
	}
	if first.digest != attempts[3].digest || first.digest == attempts[1].digest || first.digest == attempts[2].digest {
		t.Fatal("the identical stream, changed text, and changed usage did not produce the expected digest relationships")
	}
}

// An observer can change original relay events without changing any owned logical evidence.
func TestHarnessCollectedResponseOwnsEventsBeforeObservation(t *testing.T) {
	world := newTestHarnessResponseWorld(t)
	attestation := &protocol.AttestationResult{Provider: "fixture", ProfileId: "fixture-profile", Gpus: []string{"fixture-gpu"},
		EvidenceSha256: []byte{1, 2, 3}, KeySha256: []byte{4, 5, 6}, PolicyVersion: 1<<60 | 1}
	toolCall := &InferToolCall{Id: "fixture-call", Name: "fixture-tool", Arguments: `{"answer":"red"}`}
	firstUsage := &InferUsage{InputTokens: 17}
	lastUsage := &InferUsage{InputTokens: 17, OutputTokens: 3}
	failure := &InferError{Code: InferErrorEngineFailed, Model: testHarnessResponseModel, Message: "fixture failure", Reason: "fixture reason"}
	wantEvents := []*InferEvent{
		{Kind: InferEventStart}, {Kind: InferEventAttestation, Attest: attestation}, {Kind: InferEventText, Text: "red"},
		{Kind: InferEventToolCallEnd, ToolCall: toolCall}, {Kind: InferEventUsage, Usage: firstUsage},
		{Kind: InferEventUsage, Usage: lastUsage}, {Kind: InferEventError, Error: failure},
	}
	world.infer.direct.script = func(_ context.Context, _ *InferCall, emit InferEmit) error {
		for _, event := range wantEvents[1 : len(wantEvents)-1] {
			emit(event)
		}
		return failure
	}
	var received []InferEventKind
	occurrence := newHarnessResponseOccurrence()
	accepted, completion, err := occurrence.open(t.Context(), world.agent, world.prepare(t),
		testHarnessResponseActivity, world.infer.settings.EventPendingMaxByteCount, func(event *InferEvent) {
			received = append(received, event.Kind)
			switch event.Kind {
			case InferEventText:
				event.Text = "changed text"
			case InferEventToolCallEnd:
				event.ToolCall.Name, event.ToolCall.Arguments = "changed name", `{"changed":true}`
			case InferEventUsage:
				event.Usage.InputTokens = 0
			case InferEventAttestation:
				event.Attest.ProfileId = "changed profile"
				event.Attest.Gpus[0] = "changed gpu"
				event.Attest.EvidenceSha256[0] = 0
			case InferEventError:
				event.Error.Message, event.Error.Reason = "changed error", "changed reason"
			}
		})
	if err != nil || !accepted || completion == nil || !slices.Equal(received, testInferKinds(wantEvents)) {
		t.Fatalf("mutating observer saw %v, accepted %t, completion %v, error %v", received, accepted, completion, err)
	}
	evidence := occurrence.take(completion)
	if evidence == nil || evidence.digest != testHarnessResponseDigest(t, wantEvents...) || evidence.usage == nil ||
		*evidence.usage != *lastUsage || !proto.Equal(evidence.attestation, attestation) || evidence.terminal == nil || evidence.terminal.Kind != InferEventError ||
		evidence.terminal.Error == nil || *evidence.terminal.Error != *failure {
		t.Fatal("the owned evidence changed after the observer mutated the original events")
	}
}

// Checks pre-open stale refusal separately from successful, failed and canceled accepted streams.
func TestHarnessCollectedResponseSeparatesRefusalEndErrorAndCancellation(t *testing.T) {
	world := newTestHarnessResponseWorld(t)
	limit := world.infer.settings.EventPendingMaxByteCount
	staleCall := world.prepare(t)
	world.infer.policy.setPolicy(testInferHarnessStrengthReplacement(t), nil)
	stale := newHarnessResponseOccurrence()
	beforeWork := world.workSerial()
	observed := 0
	accepted, completion, err := stale.open(t.Context(), world.agent, staleCall, testHarnessResponseActivity, limit,
		func(*InferEvent) { observed++ })
	refused := testInferErrorOf(t, err, InferErrorModelRefused)
	if accepted || completion != nil || refused.Reason != inferRefusedRuleSelectionChanged || observed != 0 ||
		world.infer.dispatched() != 0 || world.workSerial() != beforeWork || stale.take(completion) != nil {
		t.Fatal("stale selection was accepted or reached the provider, observer, or Work")
	}
	if accepted, completion, err := stale.open(t.Context(), world.agent, world.prepare(t), testHarnessResponseActivity, limit, nil); accepted || completion != nil || !errors.Is(err, errHarnessResponseOccurrenceUnavailable) || world.infer.dispatched() != 0 {
		t.Fatal("the refused occurrence opened a second time with the fresh selection")
	}

	engineFailure := &InferError{Code: InferErrorEngineFailed, Message: "scripted provider failure", Model: testHarnessResponseModel}
	for _, outcome := range []struct {
		terminal InferEventKind
		failure  *InferError
	}{
		{terminal: InferEventEnd},
		{terminal: InferEventError, failure: engineFailure},
	} {
		world.infer.direct.script = func(_ context.Context, _ *InferCall, _ InferEmit) error {
			if outcome.failure != nil {
				return outcome.failure
			}
			return nil
		}
		var kinds []InferEventKind
		occurrence := newHarnessResponseOccurrence()
		accepted, completion, err := occurrence.open(t.Context(), world.agent, world.prepare(t), testHarnessResponseActivity, limit,
			func(event *InferEvent) { kinds = append(kinds, event.Kind) })
		if err != nil || !accepted || completion == nil || !slices.Equal(kinds, []InferEventKind{outcome.terminal}) {
			t.Fatalf("wanted accepted %s, observed %v, accepted %t, error %v", outcome.terminal, kinds, accepted, err)
		}
		evidence := occurrence.take(completion)
		if evidence == nil || evidence.terminal == nil || evidence.terminal.Kind != outcome.terminal {
			t.Fatalf("missing the accepted %s evidence", outcome.terminal)
		}
		if failure := evidence.terminal.Error; outcome.failure == nil && failure != nil ||
			outcome.failure != nil && (failure == nil || *failure != *outcome.failure) {
			t.Fatalf("accepted %s retained error %+v", outcome.terminal, failure)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	providerDone := make(chan struct{})
	world.infer.direct.script = func(ctx context.Context, _ *InferCall, emit InferEmit) error {
		defer close(providerDone)
		emit(&InferEvent{Kind: InferEventStart})
		<-ctx.Done()
		return ctx.Err()
	}
	var kinds []InferEventKind
	occurrence := newHarnessResponseOccurrence()
	accepted, completion, err = occurrence.open(ctx, world.agent, world.prepare(t), testHarnessResponseActivity, limit, func(event *InferEvent) {
		kinds = append(kinds, event.Kind)
		if event.Kind == InferEventStart {
			cancel()
		}
	})
	if err != nil || !accepted || completion == nil || !slices.Equal(kinds, []InferEventKind{InferEventStart, InferEventError}) {
		t.Fatalf("canceled stream accepted %t, events %v, error %v", accepted, kinds, err)
	}
	select {
	case <-providerDone:
	case <-time.After(testScaled(60 * time.Second)):
		t.Fatal("the canceled provider did not exit")
	}
	evidence := occurrence.take(completion)
	if evidence == nil || evidence.terminal == nil || evidence.terminal.Kind != InferEventError || evidence.terminal.Error == nil ||
		evidence.terminal.Error.Code != InferErrorCanceled || evidence.terminal.Error.Model != testHarnessResponseModel ||
		world.infer.dispatched() != 3 || world.workSerial() != beforeWork+1 {
		t.Fatal("the admitted cancel lost its terminal, provider, or Work identity")
	}
}

// A private capture overflow leaves the checked provider and observer on the existing Work relay.
func TestHarnessCollectedResponseKeepsRelayingAfterCaptureRefusal(t *testing.T) {
	world := newTestHarnessResponseWorld(t)
	const maxEventByteCount = 256
	text := strings.Repeat("x", maxEventByteCount+1)
	usage := InferUsage{InputTokens: 3, OutputTokens: 2}
	providerDone := make(chan struct{})
	world.infer.direct.script = func(_ context.Context, _ *InferCall, emit InferEmit) error {
		defer close(providerDone)
		emit(&InferEvent{Kind: InferEventText, Text: text})
		emit(&InferEvent{Kind: InferEventUsage, Usage: &usage})
		return nil
	}
	prepared := world.prepare(t)
	occurrence := newHarnessResponseOccurrence()
	beforeWork := world.workSerial()
	var observed []*InferEvent
	accepted, completion, err := occurrence.open(t.Context(), world.agent, prepared, testHarnessResponseActivity, maxEventByteCount,
		func(event *InferEvent) {
			observed = append(observed, event)
			member, _, _ := world.agent.workMember(world.agent.harness.clock.Now())
			if event.Kind == InferEventStart && (member.Busy != AgentStateWorking || member.Activity != testHarnessResponseActivity) {
				t.Errorf("work at start was %s %q", member.Busy, member.Activity)
			}
			if event.Kind == InferEventEnd && member.Busy != AgentStateIdle {
				t.Errorf("work at end was %s", member.Busy)
			}
		})
	if err != nil || !accepted || completion != nil || occurrence.take(completion) != nil {
		t.Fatalf("capture overflow accepted %t, completion %v, error %v", accepted, completion, err)
	}
	select {
	case <-providerDone:
	default:
		t.Fatal("the provider returned no completion before the relay ended")
	}
	if kinds := testInferKinds(observed); !slices.Equal(kinds, []InferEventKind{InferEventStart, InferEventText, InferEventUsage, InferEventEnd}) ||
		testInferText(observed) != text || observed[2].Usage == nil || *observed[2].Usage != usage {
		t.Fatalf("the capture limit changed the observer's stream: %v", kinds)
	}
	if accepted, completion, err := occurrence.open(t.Context(), world.agent, prepared, testHarnessResponseActivity, maxEventByteCount, nil); accepted || completion != nil || !errors.Is(err, errHarnessResponseOccurrenceUnavailable) ||
		world.infer.dispatched() != 1 || world.workSerial() != beforeWork+1 {
		t.Fatal("the overflowing capture did not complete exactly one provider call and Work interval")
	}
}

// Invalid or oversized frames make the whole capture unavailable, even with a later terminal.
func TestHarnessResponseCaptureRejectsIncompleteEvidence(t *testing.T) {
	const maxEventByteCount = 128
	end := &InferEvent{Kind: InferEventEnd}
	tooLarge := &InferEvent{Kind: InferEventText, Text: strings.Repeat("x", maxEventByteCount+1)}
	largeReason := &InferEvent{Kind: InferEventError, Error: &InferError{Code: InferErrorEngineFailed, Reason: tooLarge.Text}}
	escaped := &InferEvent{Kind: InferEventText, Text: strings.Repeat("\x00", 32)}
	escapedFrame, err := json.Marshal(escaped)
	if err != nil || len(escaped.Text) >= maxEventByteCount || len(escapedFrame) <= maxEventByteCount ||
		harnessResponseNormalizedEvent(escaped, maxEventByteCount) == nil || harnessResponseNormalizedEvent(tooLarge, maxEventByteCount) != nil ||
		harnessResponseNormalizedEvent(largeReason, maxEventByteCount) != nil {
		t.Fatal("the fixtures did not reach the intended raw and encoded limits")
	}
	attestationWithUnknown := &protocol.AttestationResult{ProfileId: "fixture"}
	attestationWithUnknown.ProtoReflect().SetUnknown([]byte{0x80, 0x01, 0x01})
	invalidProfile := &protocol.AttestationResult{ProfileId: "\xff"}
	invalidGpu := &protocol.AttestationResult{ProfileId: "fixture", Gpus: []string{"valid", "\xff"}}
	for _, fixture := range []struct {
		name   string
		events []*InferEvent
	}{
		{name: "missing terminal", events: []*InferEvent{{Kind: InferEventStart}}},
		{name: "duplicate terminal", events: []*InferEvent{end, end}},
		{name: "event after terminal", events: []*InferEvent{end, {Kind: InferEventText, Text: "late"}}},
		{name: "missing error payload", events: []*InferEvent{{Kind: InferEventError}, end}},
		{name: "missing error code", events: []*InferEvent{{Kind: InferEventError, Error: &InferError{Message: "failed"}}, end}},
		{name: "oversized raw input", events: []*InferEvent{tooLarge, end}},
		{name: "oversized terminal field", events: []*InferEvent{largeReason, end}},
		{name: "oversized encoded frame", events: []*InferEvent{escaped, end}},
		{name: "unknown attestation field", events: []*InferEvent{{Kind: InferEventAttestation, Attest: attestationWithUnknown}, end}},
		{name: "invalid UTF-8 profile", events: []*InferEvent{{Kind: InferEventAttestation, Attest: invalidProfile}, end}},
		{name: "invalid UTF-8 GPU", events: []*InferEvent{{Kind: InferEventAttestation, Attest: invalidGpu}, end}},
	} {
		capture := newHarnessResponseCapture(maxEventByteCount)
		for _, event := range fixture.events {
			capture.record(event)
		}
		if capture.finish() != nil {
			t.Errorf("captured evidence with %s", fixture.name)
		}
		capture.record(end)
		if capture.finish() != nil {
			t.Errorf("the ended capture reopened after %s", fixture.name)
		}
	}
	endFrame, err := json.Marshal(end)
	if err != nil {
		t.Fatal(err)
	}
	capture := newHarnessResponseCapture(len(endFrame))
	capture.record(end)
	if evidence := capture.finish(); evidence == nil || evidence.terminal == nil || evidence.terminal.Kind != InferEventEnd ||
		evidence.digest != testHarnessResponseDigest(t, end) {
		t.Fatal("a terminal-only frame at the exact limit must finish")
	}
	valid := &protocol.AttestationResult{ProfileId: "fixture", Gpus: []string{"first", "second"}}
	capture = newHarnessResponseCapture(maxEventByteCount)
	capture.record(&InferEvent{Kind: InferEventAttestation, Attest: valid})
	capture.record(end)
	if evidence := capture.finish(); evidence == nil || !proto.Equal(evidence.attestation, valid) {
		t.Fatal("a valid attestation and terminal must finish")
	}
}

// Pre-open and completed wrapper copies share both one-shot decisions.
func TestHarnessCollectedResponseOpensAndConsumesOnlyOnce(t *testing.T) {
	world := newTestHarnessResponseWorld(t)
	limit := world.infer.settings.EventPendingMaxByteCount
	firstCall, repeatCall := world.prepare(t), world.prepare(t)
	providerEntered, releaseProvider := make(chan struct{}), make(chan struct{})
	world.infer.direct.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
		if call.Request == firstCall.request {
			emit(&InferEvent{Kind: InferEventStart})
			close(providerEntered)
			select {
			case <-releaseProvider:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	occurrence := newHarnessResponseOccurrence()
	preOpenCopy := *occurrence
	type openResult struct {
		accepted   bool
		completion *harnessResponseCompletion
		err        error
	}
	finished := make(chan openResult, 1)
	go func() {
		accepted, completion, err := occurrence.open(ctx, world.agent, firstCall, testHarnessResponseActivity, limit, nil)
		finished <- openResult{accepted: accepted, completion: completion, err: err}
	}()
	select {
	case <-providerEntered:
	case result := <-finished:
		t.Fatalf("the first open finished before reaching the provider: %+v", result)
	case <-time.After(testScaled(60 * time.Second)):
		t.Fatal("the first open did not reach the checked provider")
	}
	if accepted, completion, err := preOpenCopy.open(ctx, world.agent, repeatCall, testHarnessResponseActivity, limit, nil); accepted || completion != nil || !errors.Is(err, errHarnessResponseOccurrenceUnavailable) || world.infer.dispatched() != 1 {
		t.Fatal("a pre-open copy gained another opening opportunity")
	}
	close(releaseProvider)
	var result openResult
	select {
	case result = <-finished:
	case <-time.After(testScaled(60 * time.Second)):
		t.Fatal("the first open did not finish after releasing the provider")
	}
	if !result.accepted || result.completion == nil || result.err != nil {
		t.Fatalf("the original open did not produce a completion: %+v", result)
	}
	var missing *harnessResponseOccurrence
	for _, invalid := range []*harnessResponseOccurrence{missing, {}} {
		accepted, completion, err := invalid.open(ctx, world.agent, repeatCall, testHarnessResponseActivity, limit, nil)
		if accepted || completion != nil || !errors.Is(err, errHarnessResponseOccurrenceUnavailable) || invalid.take(result.completion) != nil {
			t.Fatal("an absent occurrence opened or consumed evidence")
		}
	}
	copiedCompletion := *result.completion
	for _, invalid := range []*harnessResponseCompletion{nil, {}, &copiedCompletion} {
		if occurrence.take(invalid) != nil {
			t.Fatal("a missing or copied completion consumed evidence")
		}
	}
	if newHarnessResponseOccurrence().take(result.completion) != nil {
		t.Fatal("a different occurrence consumed evidence")
	}
	postOpenCopy := *occurrence
	startTake := make(chan struct{})
	taken := make(chan *harnessResponseEvidence, 2)
	for _, contender := range []*harnessResponseOccurrence{occurrence, &postOpenCopy} {
		go func() {
			<-startTake
			taken <- contender.take(result.completion)
		}()
	}
	close(startTake)
	successfulTakes := 0
	for range 2 {
		select {
		case evidence := <-taken:
			if evidence != nil {
				successfulTakes++
				if evidence.terminal == nil || evidence.terminal.Kind != InferEventEnd {
					t.Error("the winning take lost the accepted End")
				}
			}
		case <-time.After(testScaled(60 * time.Second)):
			t.Fatal("concurrent take did not return")
		}
	}
	if successfulTakes != 1 || preOpenCopy.take(result.completion) != nil || occurrence.take(result.completion) != nil ||
		world.infer.dispatched() != 1 {
		t.Fatalf("%d concurrent takes and %d dispatched calls", successfulTakes, world.infer.dispatched())
	}
}
