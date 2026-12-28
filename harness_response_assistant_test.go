//go:build !ios_extension && !sidecar_http && !js

// Exercises private Pi assembly through the checked native stream without a journal append or public response.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Sizes for short, synthetic checked responses.
func testHarnessAssistantLimits() harnessResponseAssemblyLimits {
	return harnessResponseAssemblyLimits{maxEventByteCount: 4096, maxResponseByteCount: 16384,
		maxToolArgumentDepth: 16, maxToolArgumentWork: 32768}
}

// Replays synthetic provider events through the real router's normal Start and terminal behavior.
func testHarnessAssistantScript(events []*InferEvent, failure error) testInferScript {
	return func(_ context.Context, _ *InferCall, emit InferEmit) error {
		for _, event := range events {
			emit(event)
		}
		return failure
	}
}

// Uses two real same-parent opens and mutates delivered data after each private capture.
func TestHarnessCollectedAssistantOwnsAcceptedStream(t *testing.T) {
	world := newTestHarnessResponseWorld(t)
	ctx := t.Context()
	harness := world.agent.harness
	clock := harness.clock.(*harnessTestClock)
	beforeWork, beforeCharge := world.workSerial(), world.agent.runCharge()
	var emissions []HarnessEventType
	unlock := harness.stamper.lockAgent(world.agent.id)
	observer := harness.observer
	harness.observer = func(agentId Id, event *HarnessEvent) {
		if observer != nil {
			observer(agentId, event)
		}
		switch event.Type {
		case HarnessEventMessageStart, HarnessEventMessageUpdate, HarnessEventMessageEnd, HarnessEventAttestation:
			emissions = append(emissions, event.Type)
		}
	}
	unlock()
	snapshot, err := world.journal.renderSnapshot(&world.renderArgs)
	if err != nil {
		t.Fatal(err)
	}
	attempts := []struct {
		argument   string
		usage      InferUsage
		prepared   *harnessTurnCall
		occurrence *harnessResponseOccurrence
		completion *harnessResponseCompletion
		startedAt  time.Time
		endedAt    time.Time
		events     []*InferEvent
	}{
		{argument: ` { "answer" : "red" } `, usage: InferUsage{InputTokens: 17, OutputTokens: 3, CachedTokens: 2,
			ReasoningTokens: 1, ChargeNanoUsd: 901}},
		{argument: ` { "answer" : "blue" } `, usage: InferUsage{InputTokens: 17, OutputTokens: 5, CachedTokens: 2,
			ReasoningTokens: 1, ChargeNanoUsd: 2019}},
	}
	attestation := &protocol.AttestationResult{Provider: "fixture", ProfileId: "fixture-profile", Gpus: []string{"fixture-gpu"},
		EvidenceSha256: []byte{1, 2, 3}, PolicyVersion: 1<<60 | 1}
	for i := range attempts {
		attempt := &attempts[i]
		attempt.prepared = world.prepare(t)
		live, err := json.Marshal(attempt.prepared.request)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(live, snapshot.requestBytes()) ||
			!proto.Equal(world.journal.callContext(world.renderArgs.RunId), snapshot.recordedContext()) {
			t.Fatalf("attempt %d changed the common native render", i)
		}
		attempt.events = []*InferEvent{
			{Kind: InferEventStart},
			{Kind: InferEventAttestation, Attest: attestation},
			{Kind: InferEventReasoning, Text: "consider both"},
			{Kind: InferEventText, Text: "same answer"},
			{Kind: InferEventToolCallStart, ToolCall: &InferToolCall{Id: "whole", Name: "fixture_whole"}},
			{Kind: InferEventToolCallArgs, ToolCall: &InferToolCall{Id: "whole", Arguments: `{"discard":true}`}},
			{Kind: InferEventToolCallEnd, ToolCall: &InferToolCall{Id: "whole", Name: "fixture_whole", Arguments: attempt.argument}},
			{Kind: InferEventToolCallStart, ToolCall: &InferToolCall{Id: "fallback", Name: "fixture_fallback"}},
			{Kind: InferEventToolCallArgs, ToolCall: &InferToolCall{Id: "fallback", Arguments: `{"parts":`}},
			{Kind: InferEventUsage, Usage: &InferUsage{InputTokens: 15}},
			{Kind: InferEventToolCallArgs, ToolCall: &InferToolCall{Id: "fallback", Arguments: `[1, 2]}`}},
			{Kind: InferEventToolCallEnd, ToolCall: &InferToolCall{Id: "fallback"}},
			{Kind: InferEventToolCallEnd, ToolCall: &InferToolCall{Id: "broken", Name: "fixture_broken", Arguments: `{`}},
			{Kind: InferEventUsage, Usage: &attempt.usage},
			{Kind: InferEventEnd},
		}
		world.infer.direct.script = testHarnessAssistantScript(attempt.events[1:len(attempt.events)-1], nil)
		attempt.occurrence = newHarnessResponseOccurrence()
		attempt.startedAt = clock.Now()
		attempt.endedAt = attempt.startedAt.Add(3 * time.Second)
		var observed []InferEventKind
		accepted, completion, err := attempt.occurrence.openAssistant(ctx, world.agent, attempt.prepared, testHarnessResponseActivity,
			testHarnessAssistantLimits(), func(event *InferEvent) {
				observed = append(observed, event.Kind)
				switch event.Kind {
				case InferEventStart:
					clock.Advance(3 * time.Second)
				case InferEventEnd:
					clock.Advance(4 * time.Second)
				case InferEventText, InferEventReasoning:
					event.Text = "observer changed the text"
				case InferEventToolCallStart, InferEventToolCallArgs, InferEventToolCallEnd:
					event.ToolCall.Id, event.ToolCall.Name, event.ToolCall.Arguments = "replacement", "wrong_tool", `{"wrong":0}`
				case InferEventUsage:
					event.Usage.OutputTokens, event.Usage.ChargeNanoUsd = 1<<32, 0
				case InferEventAttestation:
					event.Attest.Gpus[0], event.Attest.EvidenceSha256[0] = "wrong gpu", 0
				}
			})
		if !accepted || completion == nil || err != nil || !clock.Now().Equal(attempt.endedAt.Add(4*time.Second)) ||
			!slices.Equal(observed, testInferKinds(attempt.events)) {
			t.Fatalf("attempt %d accepted %t, observed %v, completion %v, error %v", i, accepted, observed, completion, err)
		}
		attempt.completion = completion
	}
	first, second := &attempts[0], &attempts[1]
	if first.occurrence.take(second.completion) != nil || second.occurrence.take(first.completion) != nil {
		t.Fatal("same-parent streams could exchange their actual assistant")
	}
	for i := range attempts {
		attempt := &attempts[i]
		evidence := attempt.occurrence.take(attempt.completion)
		if evidence == nil || evidence.assistant == nil || evidence.assistant.message == nil || evidence.terminal == nil ||
			evidence.terminal.Kind != InferEventEnd ||
			evidence.digest != testHarnessResponseDigest(t, attempt.events...) || !proto.Equal(evidence.attestation, attestation) ||
			evidence.usage == nil || *evidence.usage != attempt.usage || attempt.occurrence.take(attempt.completion) != nil {
			t.Fatalf("attempt %d lost its owned event data or one-shot result", i)
		}
		assistant := evidence.assistant
		message := assistant.message
		if assistant.startedAt == nil || !assistant.startedAt.Equal(attempt.startedAt) || !assistant.finishedAt.Equal(attempt.endedAt) ||
			message.TimestampMs() != attempt.endedAt.UnixMilli() || message.Role() != HarnessPiRoleAssistant ||
			message.Model() != testHarnessResponseModel || message.object.str("provider") != "directtest" ||
			message.StopReason() != HarnessPiStopToolUse || message.Field(harnessResponseUsageMember) != nil {
			t.Fatalf("attempt %d lost its own route, timing or stop reason", i)
		}
		blocks := message.Blocks()
		if len(blocks) != 5 || blocks[0] == nil || blocks[1] == nil ||
			blocks[0].Type() != HarnessPiBlockThinking || blocks[0].Text() != "consider both" ||
			blocks[1].Type() != HarnessPiBlockText || blocks[1].Text() != "same answer" {
			t.Fatalf("attempt %d changed the ordered thinking and text blocks", i)
		}
		whole := []string{`{"answer":"red"}`, `{"answer":"blue"}`}
		for j, want := range []struct{ id, name, arguments string }{
			{id: "whole", name: "fixture_whole", arguments: whole[i]},
			{id: "fallback", name: "fixture_fallback", arguments: `{"parts":[1,2]}`},
			{id: "broken", name: "fixture_broken", arguments: `"{"`},
		} {
			if blocks[j+2] == nil {
				t.Fatalf("attempt %d lost tool block %d", i, j)
			}
			if got := blocks[j+2].ToolCall(); got == nil || got.Id != want.id || got.Name != want.name || string(got.Arguments) != want.arguments {
				t.Fatalf("attempt %d tool block %d got %+v, want %+v", i, j, got, want)
			}
		}
		if usage := message.Usage(); usage == nil || usage.Input != int64(attempt.usage.InputTokens) ||
			usage.Output != int64(attempt.usage.OutputTokens) || usage.CacheRead != int64(attempt.usage.CachedTokens) ||
			usage.TotalTokens != int64(attempt.usage.InputTokens+attempt.usage.OutputTokens) || usage.Reasoning == nil ||
			*usage.Reasoning != int64(attempt.usage.ReasoningTokens) || usage.Cost.Total != float64(attempt.usage.ChargeNanoUsd)/1e9 {
			t.Fatalf("attempt %d did not preserve Pi usage", i)
		}
	}
	if calls := world.infer.direct.called(); len(calls) != 2 || calls[0].Request != first.prepared.request ||
		calls[1].Request != second.prepared.request || calls[0].Request == calls[1].Request ||
		calls[0].Policy != world.policy || calls[1].Policy != world.policy || calls[0].Entry.Remote.ProviderModelId != "test/model-35b" ||
		calls[1].Entry.Remote.ProviderModelId != "test/model-35b" || world.infer.dispatched() != 2 || world.workSerial() != beforeWork+2 {
		t.Fatal("the assistants did not come from two distinct real checked Work intervals")
	}
	unlock = harness.stamper.lockAgent(world.agent.id)
	publicEvents := slices.Clone(emissions)
	unlock()
	if len(publicEvents) != 0 || world.agent.runCharge() != beforeCharge {
		t.Fatalf("the private assembly emitted %v or counted usage", publicEvents)
	}
}

// Builds each ordinary Pi disposition from the accepted terminal, including a partial after actual cancellation.
func TestHarnessCollectedAssistantUsesActualTerminalOutcome(t *testing.T) {
	world := newTestHarnessResponseWorld(t)
	limits := testHarnessAssistantLimits()
	partial := &InferEvent{Kind: InferEventText, Text: "only the partial"}
	tool := &InferEvent{Kind: InferEventToolCallEnd, ToolCall: &InferToolCall{Id: "fixture", Name: "fixture_tool", Arguments: `{}`}}
	failure := &InferError{Code: InferErrorEngineFailed, Message: "synthetic provider failure", Model: testHarnessResponseModel}
	providerCanceled := &InferError{Code: InferErrorCanceled, Message: "synthetic provider cancellation", Model: testHarnessResponseModel}
	fixtures := []struct {
		name             string
		events           []*InferEvent
		failure          *InferError
		cancelAtTerminal bool
		maxOutput        int
		reachOutputLimit bool
		stopReason       string
	}{
		{name: "terminal only", stopReason: HarnessPiStopStop},
		{name: "normal", events: []*InferEvent{partial}, stopReason: HarnessPiStopStop},
		{name: "tool use", events: []*InferEvent{partial, tool}, stopReason: HarnessPiStopToolUse},
		{name: "request limit", events: []*InferEvent{partial, tool}, maxOutput: 4, reachOutputLimit: true, stopReason: HarnessPiStopLength},
		{name: "selected fallback limit", events: []*InferEvent{partial, tool}, reachOutputLimit: true, stopReason: HarnessPiStopLength},
		{name: "provider error", events: []*InferEvent{partial}, failure: failure, stopReason: HarnessPiStopError},
		{name: "provider canceled", events: []*InferEvent{partial}, failure: providerCanceled, cancelAtTerminal: true, stopReason: HarnessPiStopError},
	}
	for _, fixture := range fixtures {
		prepared := world.prepare(t)
		if fixture.maxOutput != 0 {
			args := world.renderArgs
			args.MaxOutput = fixture.maxOutput
			request, err := world.journal.Render(t.Context(), &args)
			if err != nil {
				t.Fatal(err)
			}
			prepared.request = request
			if prepared.request.MaxOutput != fixture.maxOutput || prepared.selection.Entry.MaxOutput <= int64(fixture.maxOutput) {
				t.Fatal("the request limit fixture did not differ from the selected default")
			}
		}
		events := slices.Clone(fixture.events)
		if fixture.reachOutputLimit {
			maxOutput := int64(prepared.request.MaxOutput)
			if maxOutput == 0 {
				maxOutput = prepared.selection.Entry.MaxOutput
			}
			if maxOutput <= 0 {
				t.Fatal("the length witness needs a positive limit")
			}
			events = append(events, &InferEvent{Kind: InferEventUsage, Usage: &InferUsage{OutputTokens: uint64(maxOutput)}})
		}
		var providerError error
		if fixture.failure != nil {
			providerError = fixture.failure
		}
		world.infer.direct.script = testHarnessAssistantScript(events, providerError)
		callCtx, cancel := context.WithCancel(t.Context())
		liveAtTerminal := false
		occurrence := newHarnessResponseOccurrence()
		accepted, completion, err := occurrence.openAssistant(callCtx, world.agent, prepared, testHarnessResponseActivity, limits,
			func(event *InferEvent) {
				if fixture.cancelAtTerminal && event.Kind == InferEventError {
					liveAtTerminal = callCtx.Err() == nil
					cancel()
				}
			})
		cancel()
		if err != nil || !accepted || completion == nil || fixture.cancelAtTerminal && !liveAtTerminal {
			t.Fatalf("%s accepted %t, completion %v, error %v", fixture.name, accepted, completion, err)
		}
		evidence := occurrence.take(completion)
		if evidence == nil || evidence.assistant == nil || evidence.assistant.message == nil || evidence.terminal == nil ||
			evidence.assistant.message.StopReason() != fixture.stopReason ||
			(evidence.assistant.startedAt != nil) != (len(events) != 0) {
			t.Fatalf("%s incorrectly assembled its terminal outcome", fixture.name)
		}
		if fixture.failure == nil {
			if evidence.terminal.Kind != InferEventEnd || evidence.terminal.Error != nil || evidence.assistant.message.Field("errorMessage") != nil {
				t.Fatalf("%s invented an error", fixture.name)
			}
		} else if evidence.terminal.Kind != InferEventError || evidence.terminal.Error == nil || *evidence.terminal.Error != *fixture.failure ||
			evidence.assistant.message.object.str("errorMessage") != fixture.failure.Error() {
			t.Fatalf("%s lost the accepted provider failure", fixture.name)
		}
		if len(events) == 0 {
			if evidence.assistant.message.Text() != "" || evidence.usage != nil {
				t.Fatal("terminal-only End invented content or observed usage")
			}
		} else if evidence.assistant.message.Text() != partial.Text {
			t.Fatalf("%s lost delivered text", fixture.name)
		}
		if fixture.stopReason == HarnessPiStopLength && len(evidence.assistant.message.ToolCalls()) != 1 {
			t.Fatalf("%s erased the truncated response's tool block", fixture.name)
		}
	}

	callCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	providerDone := make(chan struct{})
	world.infer.direct.script = func(ctx context.Context, _ *InferCall, emit InferEmit) error {
		defer close(providerDone)
		emit(partial)
		<-ctx.Done()
		return ctx.Err()
	}
	occurrence := newHarnessResponseOccurrence()
	var observed []InferEventKind
	accepted, completion, err := occurrence.openAssistant(callCtx, world.agent, world.prepare(t), testHarnessResponseActivity, limits,
		func(event *InferEvent) {
			observed = append(observed, event.Kind)
			if event.Kind == InferEventText {
				cancel()
			}
		})
	if err != nil || !accepted || completion == nil || !slices.Equal(observed, []InferEventKind{InferEventStart, InferEventText, InferEventError}) {
		t.Fatalf("caller cancel accepted %t, observed %v, error %v", accepted, observed, err)
	}
	select {
	case <-providerDone:
	case <-time.After(testScaled(60 * time.Second)):
		t.Fatal("the provider did not stop after the delivered partial")
	}
	evidence := occurrence.take(completion)
	if evidence == nil || evidence.assistant == nil || evidence.assistant.message == nil || evidence.assistant.message.StopReason() != HarnessPiStopAborted ||
		evidence.assistant.message.Text() != partial.Text || evidence.terminal == nil || evidence.terminal.Error == nil ||
		evidence.terminal.Error.Code != InferErrorCanceled || world.infer.dispatched() != len(fixtures)+1 {
		t.Fatal("the accepted caller cancellation lost its owned partial")
	}
	stale := world.prepare(t)
	world.infer.policy.setPolicy(testInferHarnessStrengthReplacement(t), nil)
	beforeWork := world.workSerial()
	staleOccurrence := newHarnessResponseOccurrence()
	accepted, completion, err = staleOccurrence.openAssistant(t.Context(), world.agent, stale, testHarnessResponseActivity, limits,
		func(*InferEvent) { t.Error("a stale open reached the observer") })
	refusal := testInferErrorOf(t, err, InferErrorModelRefused)
	if accepted || completion != nil || refusal.Reason != inferRefusedRuleSelectionChanged || staleOccurrence.take(completion) != nil ||
		world.workSerial() != beforeWork || world.infer.dispatched() != len(fixtures)+1 {
		t.Fatal("a stale signed selection produced an accepted assistant")
	}
}

// Calculates both cap boundaries from the actual logical event fixtures, independently of the collector.
func testHarnessAssistantFrameSizes(t *testing.T, events []*InferEvent) (largest, total int) {
	t.Helper()
	for _, event := range events {
		frame, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		largest = max(largest, len(frame))
		total += 8 + len(frame)
	}
	return largest, total
}

// Exercises a private capture limit while the real checked provider and Work relay finish normally.
func testHarnessAssistantBoundedOpen(t *testing.T, world *testHarnessResponseWorld, name string,
	limits harnessResponseAssemblyLimits, events []*InferEvent, wantCompletion bool) *harnessResponseEvidence {
	t.Helper()
	beforeDispatch, beforeWork := world.infer.dispatched(), world.workSerial()
	providerDone := make(chan struct{})
	world.infer.direct.script = func(_ context.Context, _ *InferCall, emit InferEmit) error {
		defer close(providerDone)
		for _, event := range events[1 : len(events)-1] {
			emit(event)
		}
		return nil
	}
	occurrence := newHarnessResponseOccurrence()
	prepared := world.prepare(t)
	var observed []*InferEvent
	accepted, completion, err := occurrence.openAssistant(t.Context(), world.agent, prepared, testHarnessResponseActivity, limits,
		func(event *InferEvent) {
			observed = append(observed, event)
			if event.Kind == InferEventEnd {
				member, _, _ := world.agent.workMember(world.agent.harness.clock.Now())
				if member.Busy != AgentStateIdle {
					t.Errorf("%s left Work %s at End", name, member.Busy)
				}
			}
		})
	if err != nil || !accepted || (completion != nil) != wantCompletion {
		t.Fatalf("%s accepted %t, completion %v, error %v", name, accepted, completion, err)
	}
	select {
	case <-providerDone:
	default:
		t.Fatalf("%s ended its relay before the provider returned", name)
	}
	if testHarnessResponseDigest(t, observed...) != testHarnessResponseDigest(t, events...) ||
		world.workSerial() != beforeWork+1 || world.infer.dispatched() != beforeDispatch+1 {
		t.Fatalf("%s changed observer events or the checked Work interval", name)
	}
	if accepted, reused, err := occurrence.openAssistant(t.Context(), world.agent, prepared,
		testHarnessResponseActivity, limits, nil); accepted || reused != nil || !errors.Is(err, errHarnessResponseOccurrenceUnavailable) ||
		world.infer.dispatched() != beforeDispatch+1 || world.workSerial() != beforeWork+1 {
		t.Fatalf("%s reopened the occurrence", name)
	}
	evidence := occurrence.take(completion)
	if wantCompletion && (evidence == nil || evidence.assistant == nil || evidence.assistant.message == nil ||
		evidence.terminal == nil || evidence.terminal.Kind != InferEventEnd) {
		t.Fatalf("%s lost the accepted assistant", name)
	}
	if !wantCompletion && evidence != nil {
		t.Fatalf("%s kept an assistant after local capture refusal", name)
	}
	return evidence
}

// An individually valid frame can cross the aggregate limit without canceling the accepted stream.
func TestHarnessCollectedAssistantBoundsWholeResponse(t *testing.T) {
	world := newTestHarnessResponseWorld(t)
	text := strings.Repeat("x", 97)
	events := []*InferEvent{
		{Kind: InferEventStart},
		{Kind: InferEventReasoning, Text: strings.Repeat("y", 73)},
		{Kind: InferEventText, Text: text},
		{Kind: InferEventUsage, Usage: &InferUsage{InputTokens: 12, OutputTokens: 13}},
		{Kind: InferEventEnd},
	}
	largest, total := testHarnessAssistantFrameSizes(t, events)
	limits := testHarnessAssistantLimits()
	limits.maxEventByteCount, limits.maxResponseByteCount = largest, total
	evidence := testHarnessAssistantBoundedOpen(t, world, "exact framed total", limits, events, true)
	if evidence.assistant.message.Text() != text || evidence.digest != testHarnessResponseDigest(t, events...) {
		t.Fatal("the exact framed limit altered the accepted assistant")
	}
	limits.maxResponseByteCount--
	testHarnessAssistantBoundedOpen(t, world, "one byte past the framed total", limits, events, false)
}

// Both argument sources are bounded before Pi construction, including flat member work and repeated delta copies.
func TestHarnessCollectedAssistantBoundsToolNormalization(t *testing.T) {
	world := newTestHarnessResponseWorld(t)
	shallow := `{"a":1}`
	deep := `{"outer":[["deep"]]}`
	wide := `{"a":1,"b":2,"c":3,"d":4}`
	fallback := `{"buffer":"` + strings.Repeat("x", 128) + `"}`
	fixtures := []struct {
		name            string
		deltas          []string
		whole           string
		ends            int
		depth           int
		work            int
		wantCompletion  bool
		wantedArguments string
	}{
		{name: "within depth and work", whole: shallow, ends: 1, depth: 1, work: 5 * len(shallow),
			wantCompletion: true, wantedArguments: shallow},
		{name: "whole argument selected over deep delta", deltas: []string{deep}, whole: shallow, ends: 1, depth: 1,
			work: 5 * len(shallow), wantCompletion: true, wantedArguments: shallow},
		{name: "over-depth whole argument", whole: deep, ends: 1, depth: 2, work: 4096},
		{name: "over-depth delta fallback", deltas: []string{`{"outer":`, `[["deep"]]}`}, ends: 1, depth: 2, work: 4096},
		{name: "flat member work", whole: wide, ends: 1, depth: 8, work: 11*len(wide) - 1},
		{name: "one affordable delta copy", deltas: []string{fallback}, ends: 1, depth: 8, work: 6 * len(fallback),
			wantCompletion: true, wantedArguments: fallback},
		{name: "repeated delta copies", deltas: []string{fallback}, ends: 7, depth: 8, work: 6 * len(fallback)},
	}
	for _, fixture := range fixtures {
		events := []*InferEvent{
			{Kind: InferEventStart},
			{Kind: InferEventToolCallStart, ToolCall: &InferToolCall{Id: "fixture", Name: "fixture_tool"}},
		}
		for _, delta := range fixture.deltas {
			events = append(events, &InferEvent{Kind: InferEventToolCallArgs, ToolCall: &InferToolCall{Id: "fixture", Arguments: delta}},
				&InferEvent{Kind: InferEventUsage, Usage: &InferUsage{InputTokens: 3}})
		}
		for range fixture.ends {
			events = append(events, &InferEvent{Kind: InferEventToolCallEnd,
				ToolCall: &InferToolCall{Id: "fixture", Arguments: fixture.whole}})
		}
		events = append(events, &InferEvent{Kind: InferEventEnd})
		limits := testHarnessAssistantLimits()
		limits.maxEventByteCount, limits.maxResponseByteCount = testHarnessAssistantFrameSizes(t, events)
		limits.maxToolArgumentDepth, limits.maxToolArgumentWork = fixture.depth, fixture.work
		evidence := testHarnessAssistantBoundedOpen(t, world, fixture.name, limits, events, fixture.wantCompletion)
		if fixture.wantCompletion {
			calls := evidence.assistant.message.ToolCalls()
			if len(calls) != 1 || calls[0].Id != "fixture" || calls[0].Name != "fixture_tool" ||
				string(calls[0].Arguments) != fixture.wantedArguments || evidence.assistant.message.StopReason() != HarnessPiStopToolUse {
				t.Fatalf("%s changed the accepted tool block", fixture.name)
			}
		}
	}
}
