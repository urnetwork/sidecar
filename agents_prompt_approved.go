//go:build !ios_extension && !sidecar_http

// A prompt that the person approved on its card starts a turn of the idle agent it names on another host (CO-23, owner
// decision 1717, DESIGN-COMPUTE §20.7's Loops and wakes). A run that read what nobody vouches for asks before its
// agent_prompt goes into an enclave that reaches the internet (kind 24, agents_effect.go), and the yes is to that one
// message. The message says no more than the key of the use that sent it, which proves nothing by itself. The proof is in
// the person's own vault, which their devices and their agents' enclaves read, and is read again here:
//
//	request   the asking device's own, signed by its stream in the vault: the approval whose id and action give the
//	          message's effect key (ApprovalEffectKey)
//	action    kind 24 for agent_prompt, to this agent by its name and its card's id, on this device, with the message's
//	          text and refs to the letter: nothing that the person didn't read on the card is in what starts the turn
//	decision  approves that request by its stored bytes, signed by the key of a device of the person's that may approve,
//	          and it still spends as the config that this device follows stands (SpendableSet), at the message's own time
//	person    it is the person's own: on another device of theirs, with a presence key, by the asking computer's unlock or
//	          at its prompt. The automatic check's yes and a schedule's standing one start nothing
//	since     nobody of theirs took it back
//	once      each yes starts one turn, which this device keeps in its own store before it starts it, over a restart too
//
// So no run can say it for itself: the vault's entries are signed by their writers' devices, and a decision by the
// approver's. Whatever isn't proven leaves the message waiting for the agent's next turn, as anybody else's does. What the
// vault doesn't show yet is looked up again (agentsHarnessInbox.readApprovals), since a message can come before the
// record's newest entries. An enclave's own prompt starts nothing here, approved or not: the person's untagged devices
// alone do (agentsPlace.attachedSender).
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The record says for good that the person gave no yes to the prompt that would start a turn, or that the yes was used.
var errAgentPromptUnapproved = errors.New("agents: no yes of the person's starts a turn on this prompt")

// The device's record of the approved prompts that started a turn, in the agents store.
const agentsApprovedPromptDirectory = "approved-prompts"

// Whether message says that an approval sent it: what a tainted run of the member's on an untagged consented device wrote
// to one agent under a use's effect key, neither imported nor under limited use. Whose yes it was, if any, is
// RecordApprovals.promptApproved's to prove.
func (self *agentsPlace) claimsApproval(message *AgentMessageRead) bool {
	sent := message.Message
	if sent.Kind != AgentMessageKindMessage && sent.Kind != AgentMessageKindReply || sent.ToAll() || sent.From.Person {
		return false
	}
	return message.attachedTaint && len(sent.Effect) == sha256.Size && sent.Id == AgentMessageIdForEffect(sent.Effect) &&
		self.attachedSender(message, false)
}

// Nil where the person approved message on its card, for the agent whose card has agentId on this device: see the file
// header. errAgentPromptUnapproved where the record says that they did not; any other error may pass.
func (self *Sidecar) agentPromptApproved(ctx context.Context, message *AgentMessageRead, agentId Id) error {
	record, err := self.Record()
	if err != nil {
		return err
	}
	follower := self.ConfigFollower()
	if follower == nil || record.Approvals() == nil {
		return ErrApprovalNoState
	}
	client := follower.Client()
	states, err := follower.ApprovalStates(client)
	if err != nil {
		return err
	}
	if err := record.Approvals().promptApproved(ctx, message, agentId, states); err != nil {
		return err
	}
	if follower != self.ConfigFollower() || client != follower.Client() || client.Fork() != nil {
		return ErrApprovalNoState
	}
	return nil
}

// See Sidecar.agentPromptApproved, over this device's record and P as states has it.
func (self *RecordApprovals) promptApproved(ctx context.Context, message *AgentMessageRead, agentId Id, states SpendState) error {
	auth, device := self.writer.auth(), self.writer.sidecarId
	if auth == nil || states == nil {
		return ErrApprovalNoState
	}
	owner, ordinary := auth.Member(device)
	vault, ok := recordProgramVault(auth, device)
	if !ordinary {
		owner, vault, ok = recordProgramRunnerVault(auth, device)
	}
	if !ok || !auth.Reads(vault, device) {
		return fmt.Errorf("%w: the vault of this device's person", ErrRecordNotReader)
	}
	asker := message.SignerSidecarId
	if member, ok := auth.Member(asker); !ok || member != owner || asker == device {
		return errAgentPromptUnapproved
	}
	if err := self.reader.Sync(ctx, vault); err != nil {
		return err
	}
	entry, request := self.promptRequest(vault, asker, message.Message.Effect)
	if request == nil {
		return fmt.Errorf("%w: of the use that sent the prompt", ErrRecordApprovalUnknown)
	}
	if !agentPromptIs(request.Action.Action, message.Message, agentId, device) || programScheduleCancelled(auth, request, self.answers(vault)) {
		return errAgentPromptUnapproved
	}
	decisions, _, err := self.decisionsIn(&recordApprovalPlace{logId: vault, entry: entry}, request.ApprovalId())
	if err != nil {
		return err
	}
	persons := false
	for _, decision := range decisions {
		if protocol.ApprovalVerdict(decision.Decision.GetDecision()) != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE {
			return errAgentPromptUnapproved
		}
		if !agentPromptPersonsOwn(decision.Decision, owner) {
			continue
		}
		persons = true
		_, err = SpendableSet([]*StoredApprovalDecision{decision}, &SpendInput{Action: request.Action, Spender: asker, Now: message.Time}, states, nil)
		if err == nil {
			return ctx.Err()
		}
	}
	if len(decisions) != 0 && !persons {
		// the automatic check answered it, or another member alone
		return errAgentPromptUnapproved
	}
	return errors.Join(ErrRecordApprovalPending, err)
}

// Whether decision was given by the person whose id is owner themselves, and neither by the automatic check nor by a
// schedule's standing yes.
func agentPromptPersonsOwn(decision *protocol.ApprovalDecision, owner Id) bool {
	channel := protocol.ApprovalChannel(decision.GetChannel())
	return (channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS || approvalPersonChannel(channel)) &&
		bytes.Equal(decision.GetApproverMemberId(), owner[:])
}

// The request in vault whose use has effect as its key, filed by asker itself, with its entry; nil for none. The newest
// are read first, since a prompt follows its approval.
func (self *RecordApprovals) promptRequest(vault Id, asker Id, effect []byte) (*RecordReadEntry, *StoredApprovalRequest) {
	entries, _ := self.reader.EntriesOfKinds(vault, 0, RecordKindApproval)
	for _, entry := range slices.Backward(entries) {
		if entry.Body == nil || entry.BodyInvalid || entry.State != RecordEntryLive || entry.Header == nil ||
			!bytes.Equal(entry.Header.Header.GetWriterSidecarId(), asker[:]) {
			continue
		}
		request, err := ParseStoredApprovalRequest(entry.Body)
		if err != nil || !bytes.Equal(request.Request.GetRequesterSidecarId(), asker[:]) {
			continue
		}
		approvalId := request.ApprovalId()
		if key := ApprovalEffectKey(approvalId, ApprovalActionId(approvalId, request.Action.Bytes)); bytes.Equal(key[:], effect) {
			return entry, request
		}
	}
	return nil, nil
}

// Whether action, which the person read on its card, is sent itself: agent_prompt's message to the agent of agentId on
// device, in its text and its refs.
func agentPromptIs(action *protocol.CanonicalAction, sent *AgentMessage, agentId Id, device Id) bool {
	card := action.GetSend()
	if SidecarActionKind(action.GetKind()) != SidecarActionTaintedSend || action.GetTool() != HarnessToolAgentPrompt || action.GetScope() ||
		card == nil || sent.To == nil || agentId == (Id{}) || len(card.GetTargetMemberId()) != 0 {
		return false
	}
	return bytes.Equal(action.GetSubject(), device[:]) && bytes.Equal(card.GetTargetAgentId(), agentId[:]) &&
		card.GetTargetAgent() == string(sent.To.Name) && card.GetText() == agentTaintedSendText(sent) &&
		slices.EqualFunc(card.GetRefs(), sent.Refs, func(shown *protocol.RefFields, ref *AgentMessageRef) bool {
			return bytes.Equal(shown.GetRepoId(), ref.RepoId[:]) && shown.GetPath() == ref.Path && shown.GetVersion() == ref.Version
		})
}

// Keeps that the yes to message starts a turn here, before it does: errAgentPromptUnapproved where it started one
// already, in this process or an earlier one. Past SkillSettings.EffectRecordMaxCount the oldest are dropped, whose yes ran
// out long before.
func (self *AgentsClient) spendApprovedPrompt(message *AgentMessageRead) error {
	if self.args.Store == nil {
		return ErrAgentsOutboxUnavailable
	}
	agents, err := self.args.Store()
	if err != nil {
		return err
	}
	store, err := agents.Directory(agentsApprovedPromptDirectory, "")
	if err != nil {
		return err
	}
	entries, err := store.List("")
	if err != nil {
		return err
	}
	suffix := "-" + hex.EncodeToString(message.Message.Effect)
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name, suffix) {
			return errAgentPromptUnapproved
		}
	}
	// named by their times in fixed-width hex, so they sort by age
	for i := 0; i < len(entries) && self.settings.EffectRecordMaxCount <= len(entries)-i; i += 1 {
		if err := store.Remove(entries[i].Name); err != nil {
			return err
		}
	}
	writer, err := store.Create(fmt.Sprintf("%016x%s", uint64(self.clock.Now().UnixMilli()), suffix))
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(message.Message.Effect); err != nil {
		return err
	}
	return writer.Commit()
}
