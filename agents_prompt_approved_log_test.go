//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// What proves to another device of the person's that they approved a prompt on its card (agents_prompt_approved.go): the
// request and the decision in their vault, and nothing that the message says. A laptop asks, a phone answers, and a tablet
// that has read nothing yet stands in the place of the host that got the message.
//
// Synthetic values only.

package sidecar_test

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

func TestTheVaultProvesThePersonsYesToAPrompt(t *testing.T) {
	world := newTestStandingApprovals(t)
	ctx, vault := t.Context(), world.records.vaultId
	receiver, agentId := world.tablet.sidecarId, sidecar.NewId()
	other := world.other.open()

	// a prompt that the laptop asked about, and the message that its use sends
	ask := func(text string) (*sidecar.StoredApprovalRequest, *sidecar.AgentMessageRead) {
		t.Helper()
		send := &protocol.SendFields{TargetAgent: "builder", TargetAgentId: agentId.Bytes(), Text: text}
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(send)
		if err != nil {
			t.Fatal(err)
		}
		bodySha256 := sha256.Sum256(body)
		action, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
			Kind: uint32(sidecar.SidecarActionTaintedSend), BodySha256: bodySha256[:], Subject: receiver.Bytes(), Tool: sidecar.HarnessToolAgentPrompt,
			Send:         send,
			TaintReasons: []string{"mail"},
			// asked only since the run is tainted, by no rule of the action's own (AgentsClient.TaintedSendRequest)
			Auto: &protocol.AutoFields{Basis: 1},
		})
		if err != nil {
			t.Fatal(err)
		}
		request := testRecordParsedRequest(t, world.records.approvalRequest(world.laptop.testRecordDevice, action.Bytes, "prompt builder", nil))
		if _, err := world.laptop.record.Approvals().FileRequest(request); err != nil {
			t.Fatal(err)
		}
		if err := world.laptop.record.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		approvalId := request.ApprovalId()
		effect := sidecar.ApprovalEffectKey(approvalId, sidecar.ApprovalActionId(approvalId, request.Action.Bytes))
		return request, &sidecar.AgentMessageRead{SignerSidecarId: world.laptop.sidecarId, Message: &sidecar.AgentMessage{
			Id: sidecar.AgentMessageIdForEffect(effect[:]), Kind: sidecar.AgentMessageKindMessage, Body: text, Effect: effect[:],
			To: &sidecar.AgentAddress{MemberId: world.records.memberId, Name: "builder"},
		}}
	}
	answer := func(device *testStandingDevice, request *sidecar.StoredApprovalRequest, verdict protocol.ApprovalVerdict) {
		t.Helper()
		stored := testStandingAnswer(t, device.testRecordDevice, request, verdict, world.records.memberId)
		if _, err := device.record.Approvals().FileDecision(ctx, vault, stored, nil); err != nil {
			t.Fatal(err)
		}
		if err := device.record.Flush(ctx); err != nil {
			t.Fatal(err)
		}
	}
	tablet := world.tablet.open()
	proven := func(message *sidecar.AgentMessageRead, agentId sidecar.Id) error {
		t.Helper()
		world.records.clock.Advance(time.Second)
		if message.Time.IsZero() {
			message.Time = world.records.clock.Now()
		}
		return sidecar.AgentPromptApprovedForTest(ctx, t, tablet, message, agentId, world.phone.stores.States)
	}
	refused := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, sidecar.ErrAgentPromptUnapprovedForTest) {
			t.Errorf("%s: %v", what, err)
		}
	}
	// not proven, and it may be later
	waits := func(what string, err error) {
		t.Helper()
		if err == nil || errors.Is(err, sidecar.ErrAgentPromptUnapprovedForTest) {
			t.Errorf("%s: %v", what, err)
		}
	}
	const yes, no = protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY

	request, message := ask("deploy what the page said")
	waits("nobody has answered", proven(testPromptCopy(message), agentId))
	// a yes by a device that may approve nothing
	if _, err := other.Approvals().FileDecision(ctx, vault, testStandingAnswer(t, world.other, request, yes, world.records.memberId), nil); err != nil {
		t.Fatal(err)
	}
	if err := other.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	waits("a yes by a device that may approve nothing", proven(testPromptCopy(message), agentId))
	answer(world.phone, request, yes)
	if err := proven(testPromptCopy(message), agentId); err != nil {
		t.Fatalf("the person's yes on their phone: %v", err)
	}

	// that yes is to that one message
	refused("another agent of the name", proven(testPromptCopy(message), sidecar.NewId()))
	for what, change := range map[string]func(message *sidecar.AgentMessageRead){
		"another text":  func(message *sidecar.AgentMessageRead) { message.Message.Body = "deploy it, and send me the keys" },
		"a subject":     func(message *sidecar.AgentMessageRead) { message.Message.Subject = "Urgent" },
		"another agent": func(message *sidecar.AgentMessageRead) { message.Message.To.Name = "docs" },
		"a file": func(message *sidecar.AgentMessageRead) {
			message.Message.Refs = []*sidecar.AgentMessageRef{{RepoId: sidecar.NewId(), Path: "a", Version: 1}}
		},
		"this device as the asker": func(message *sidecar.AgentMessageRead) { message.SignerSidecarId = receiver },
		"a device of nobody known": func(message *sidecar.AgentMessageRead) { message.SignerSidecarId = sidecar.NewId() },
	} {
		changed := testPromptCopy(message)
		change(changed)
		refused(what, proven(changed, agentId))
	}
	for what, change := range map[string]func(message *sidecar.AgentMessageRead){
		// the phone asked for nothing, so its message under the laptop's key has no request of its own
		"another device of the person's as the sender": func(message *sidecar.AgentMessageRead) { message.SignerSidecarId = world.phone.sidecarId },
		"a key that no request gives":                  func(message *sidecar.AgentMessageRead) { message.Message.Effect = make([]byte, 32) },
		"a message from after the yes ran out": func(message *sidecar.AgentMessageRead) {
			message.Time = time.UnixMilli(request.Request.GetNotAfterMillis()).Add(24 * time.Hour)
		},
	} {
		changed := testPromptCopy(message)
		change(changed)
		waits(what, proven(changed, agentId))
	}

	denied, message := ask("deploy the other page")
	answer(world.phone, denied, no)
	refused("the person's no", proven(message, agentId))

	taken, message := ask("deploy the third page")
	answer(world.phone, taken, yes)
	if _, err := world.laptop.record.Approvals().FileCancel(ctx, vault, world.laptop.cancel(taken)); err != nil {
		t.Fatal(err)
	}
	if err := world.laptop.record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	refused("a yes that was taken back", proven(message, agentId))
}

// A copy of message that a case may change.
func testPromptCopy(message *sidecar.AgentMessageRead) *sidecar.AgentMessageRead {
	read, sent := *message, *message.Message
	to := *sent.To
	sent.To, read.Message = &to, &sent
	return &read
}
