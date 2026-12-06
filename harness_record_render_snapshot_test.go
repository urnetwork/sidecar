//go:build !ios_extension && !sidecar_http && !js

// Exercises the native render snapshot against the journal's live and recorded views.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Renders the same parent and model with two different limits. Each snapshot owns its bytes independently of the
// legacy render slot and any copies returned to its reader.
func TestHarnessOwnedRenderKeepsSameParentAttemptsSeparate(t *testing.T) {
	ctx := t.Context()
	world := newHarnessRecordTestWorld(t, nil, nil)
	budgetId := NewId()
	agent := world.agent(t, &HarnessAgentSpec{Budget: &HarnessBudget{Id: budgetId}}).(*harnessAgent)
	runId, agentId := agent.Run().Id(), agent.Id()
	input, err := agent.journalMessage(ctx, NewHarnessPiUserMessage("Name a color.", nil, world.clock.Now().UnixMilli()), false, "")
	if err != nil {
		t.Fatal(err)
	}
	inputNodeId, _, ok := world.sessions.Node(runId, input.Id())
	if !ok {
		t.Fatal("the user node did not journal")
	}
	systemNodeId, _, ok := world.sessions.Node(runId, agent.systemNodeId)
	if !ok {
		t.Fatal("the system node did not journal")
	}
	args := HarnessRenderArgs{RunId: runId, InputNodeId: input.Id(), SystemNodeId: agent.systemNodeId, Model: harnessTestModel,
		AgentId: &agentId, Budget: &InferBudgetRef{Kind: InferBudgetHarness, Id: budgetId}, MaxOutput: 31}
	missing := args
	missing.InputNodeId = NewHarnessPiEntryId()
	if snapshot, err := world.journal.renderSnapshot(&missing); snapshot != nil || !errors.Is(err, ErrSessionRenderRefused) {
		t.Fatalf("a missing input returned snapshot %v with error %v", snapshot, err)
	}
	absentRun := args
	absentRun.RunId = NewId()
	if snapshot, err := world.journal.renderSnapshot(&absentRun); snapshot != nil || !errors.Is(err, ErrSessionRenderRefused) {
		t.Fatalf("an absent run with known node keys returned snapshot %v with error %v", snapshot, err)
	}
	if world.journal.callContext(runId, "") != nil || world.journal.callContext(absentRun.RunId, "") != nil {
		t.Fatal("the failed snapshot populated the legacy cache")
	}
	if _, err := world.journal.Render(ctx, &args); err != nil {
		t.Fatal(err)
	}
	seed := world.journal.callContext(runId, "")
	if seed == nil {
		t.Fatal("the ordinary render did not populate the cache")
	}
	seed = proto.Clone(seed).(*protocol.CallContext)

	snapshotFor := func(args *HarnessRenderArgs) *harnessRenderSnapshot {
		t.Helper()
		snapshot, err := world.journal.renderSnapshot(args)
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	firstArgs, secondArgs := args, args
	firstArgs.MaxOutput, secondArgs.MaxOutput = 17, 23
	first := snapshotFor(&firstArgs)
	second := snapshotFor(&secondArgs)
	repeated := snapshotFor(&firstArgs)
	// Keep comparison values independent of the accessors being tested.
	firstBytes, secondBytes := bytes.Clone(first.requestBytes()), bytes.Clone(second.requestBytes())
	firstContext := proto.Clone(first.recordedContext()).(*protocol.CallContext)
	secondContext := proto.Clone(second.recordedContext()).(*protocol.CallContext)
	if first == repeated || !bytes.Equal(repeated.requestBytes(), firstBytes) || !proto.Equal(repeated.recordedContext(), firstContext) {
		t.Fatal("an identical render did not produce an independent snapshot with the same values")
	}
	if bytes.Equal(firstContext.GetRequestSha256(), secondContext.GetRequestSha256()) {
		t.Fatal("different limits produced the same recorded request hash")
	}
	if !proto.Equal(world.journal.callContext(runId, ""), seed) {
		t.Fatal("the snapshots changed the seeded legacy context")
	}

	checkAgainstRender := func(snapshot *harnessRenderSnapshot, args *HarnessRenderArgs) {
		t.Helper()
		request, err := world.journal.Render(ctx, args)
		if err != nil {
			t.Fatal(err)
		}
		live, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		if request.MaxOutput != args.MaxOutput || !bytes.Equal(snapshot.requestBytes(), live) {
			t.Fatal("the snapshot changed the ordinary rendered request bytes")
		}
		canonical, err := CanonicalJson(live)
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(canonical)
		recorded := snapshot.recordedContext()
		if !proto.Equal(recorded, world.journal.callContext(runId, "")) || !recorded.GetExact() ||
			recorded.GetRenderer() != SessionRendererHarness2 || len(recorded.GetOutputNodeIds()) != 0 ||
			!bytes.Equal(recorded.GetInputNodeId(), inputNodeId.Bytes()) || !bytes.Equal(recorded.GetSystemNodeId(), systemNodeId.Bytes()) ||
			!bytes.Equal(recorded.GetRequestSha256(), hash[:]) || len(recorded.GetParams()) == 0 {
			t.Fatalf("the snapshot changed the recorded context: %+v", recorded)
		}
		var params InferRequest
		if err := json.Unmarshal(recorded.GetParams(), &params); err != nil {
			t.Fatal(err)
		}
		if params.Model != args.Model || params.MaxOutput != args.MaxOutput || params.RunId == nil || *params.RunId != runId ||
			params.AgentId == nil || *params.AgentId != agentId || params.Budget == nil || *params.Budget != *args.Budget {
			t.Fatalf("the recorded params differ from the render arguments: %s", recorded.GetParams())
		}
	}
	checkAgainstRender(first, &firstArgs)
	checkAgainstRender(second, &secondArgs)
	if current := world.journal.callContext(runId, ""); proto.Equal(current, seed) || !proto.Equal(current, secondContext) {
		t.Fatal("the later ordinary render did not replace the legacy context")
	}

	first.requestBytes()[0] ^= 0xff
	changed := first.recordedContext()
	changed.InputNodeId[0] ^= 0xff
	changed.SystemNodeId[0] ^= 0xff
	changed.RequestSha256[0] ^= 0xff
	changed.Params[0] ^= 0xff
	if !bytes.Equal(first.requestBytes(), firstBytes) || !proto.Equal(first.recordedContext(), firstContext) ||
		!bytes.Equal(second.requestBytes(), secondBytes) || !proto.Equal(second.recordedContext(), secondContext) {
		t.Fatal("the legacy overwrite or a reader's mutation changed a snapshot")
	}
	if len(world.router.made()) != 0 {
		t.Fatal("the render setup reached an inference opener")
	}
}

// A recorded mail reference changes the recorded hash while the owned live JSON keeps the original rendered text.
func TestHarnessOwnedRenderPreservesRecordedMailReference(t *testing.T) {
	const mailText = "Text from the fixture mail."
	const toolCallId = "fixture_mail_call"
	ctx := t.Context()
	world := newHarnessRecordTestWorld(t, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	stamp := world.clock.Now().UnixMilli()
	if _, err := agent.journalMessage(ctx, NewHarnessPiUserMessage("Read a sample message.", nil, stamp), false, ""); err != nil {
		t.Fatal(err)
	}
	toolCall := &HarnessPiToolCall{Id: toolCallId, Name: HarnessToolMailRead, Arguments: json.RawMessage(`{}`)}
	assistant := NewHarnessPiAssistantMessage(&HarnessPiAssistant{
		Content: []*HarnessPiBlock{NewHarnessPiToolCallBlock(toolCall)},
		Api: HarnessPiApi, Provider: "engy", Model: harnessTestModel, StopReason: HarnessPiStopToolUse, TimestampMs: stamp,
	})
	if _, err := agent.journalMessage(ctx, assistant, false, ""); err != nil {
		t.Fatal(err)
	}
	repoId := NewId()
	details := json.RawMessage(fmt.Sprintf(`{"kind":"mail_read","mail_reference":{"repo_id":"%x",`+
		`"message_ids":["202612/a"],"start":0,"max_chars":16000,"sign_in_withheld":false}}`, repoId[:]))
	result := NewHarnessPiToolResultMessage(toolCallId, HarnessToolMailRead, []*HarnessPiBlock{NewHarnessPiTextBlock(mailText)},
		details, false, stamp)
	input, err := agent.journalMessageOf(ctx, result, true, HarnessToolMailRead, &HarnessJournalTool{Name: HarnessToolMailRead, BuiltIn: true})
	if err != nil {
		t.Fatal(err)
	}
	agentId := agent.Id()
	snapshot, err := world.journal.renderSnapshot(&HarnessRenderArgs{RunId: agent.Run().Id(), InputNodeId: input.Id(),
		SystemNodeId: agent.systemNodeId, Model: harnessTestModel, AgentId: &agentId})
	if err != nil {
		t.Fatal(err)
	}
	live := snapshot.requestBytes()
	canonicalLive, err := CanonicalJson(live)
	if err != nil {
		t.Fatal(err)
	}
	liveHash := sha256.Sum256(canonicalLive)
	var referenceRequest InferRequest
	if err := json.Unmarshal(live, &referenceRequest); err != nil {
		t.Fatal(err)
	}
	textHash := sha256.Sum256([]byte(mailText))
	marker := fmt.Sprintf("[mail reference: 1 messages, sha256 %x]", textHash)
	replaced := 0
	for _, message := range referenceRequest.Messages {
		for _, part := range message.Parts {
			if part != nil && strings.Contains(part.Text, mailText) {
				replaced += strings.Count(part.Text, mailText)
				part.Text = strings.ReplaceAll(part.Text, mailText, marker)
			}
		}
	}
	if replaced != 1 {
		t.Fatalf("the live render carried the fixture mail %d times", replaced)
	}
	recordedHash, err := SessionRequestSha256Of(&referenceRequest)
	if err != nil {
		t.Fatal(err)
	}
	if recorded := snapshot.recordedContext(); recorded.GetExact() || !bytes.Equal(recorded.GetRequestSha256(), recordedHash[:]) ||
		bytes.Equal(recorded.GetRequestSha256(), liveHash[:]) || len(recorded.GetOutputNodeIds()) != 0 {
		t.Fatalf("the inexact snapshot lost the recorded mail form: %+v", recorded)
	}
	if !bytes.Equal(snapshot.requestBytes(), live) || len(world.router.made()) != 0 {
		t.Fatal("the mail snapshot changed its live bytes or reached an inference opener")
	}
}
