//go:build !ios_extension

// The local runner's decision is useless without the current, verified
// program and the request it actually made (§29.10, QD-1520). Neither
// the server nor the public Spendable path receives this evidence.
package sidecar

import (
	"bytes"
	"crypto/sha256"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The checked basis and ordinary evidence channel for one local action.
// No host-provided field or external approval request can set this value.
type programStandingDecision struct {
	scope   *ProgramStandingApproval
	member  Id
	runner  Id
	run     Id
	agent   Id
	basis   *protocol.StandingBasis
	channel protocol.ApprovalChannel
	action  [sha256.Size]byte
}

// A person authorized the basis on the same member's approval-capable
// device. A classifier or another standing approval cannot be its source.
func (self *programStandingDecision) admits(request *StoredApprovalRequest) bool {
	if self == nil || self.basis == nil || self.member == (Id{}) || self.runner == (Id{}) || self.run == (Id{}) || self.agent == (Id{}) ||
		request == nil || request.Request == nil || request.Action == nil || request.Action.Action == nil || request.Action.Action.GetScope() ||
		self.action != request.Action.PayloadSha256() || len(self.basis.GetApprovalId()) != recordIdByteCount || len(self.basis.GetPayloadSha256()) != sha256.Size {
		return false
	}
	switch self.channel {
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE, protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS:
	default:
		return false
	}
	switch SidecarActionKind(request.Action.Action.GetKind()) {
	case SidecarActionCalendarWrite, SidecarActionMail:
	default:
		return false
	}
	body := request.Request
	if uses, named := request.Uses(); named && uses != 1 {
		return false
	}
	return !body.GetTainted() && bytes.Equal(body.GetRunId(), self.run[:]) && bytes.Equal(body.GetAgentId(), self.agent[:]) &&
		bytes.Equal(body.GetRequesterSidecarId(), self.runner[:]) && len(body.GetApprovers()) == 1 && bytes.Equal(body.GetApprovers()[0], self.member[:])
}

// The request must still match at the spend. Bind its hash and all of
// the selected events in a calendar batch, in addition to the payload.
func (self *programStandingDecision) binds(request *StoredApprovalRequest, decision *StoredApprovalDecision) bool {
	if !self.admits(request) || decision == nil || decision.Decision == nil || decision.Signed == nil || !decision.Binds(request) {
		return false
	}
	body := decision.Decision
	events := request.Action.Action.GetCalendarEvents()
	if len(body.GetSelected()) != len(events) {
		return false
	}
	for i, index := range body.GetSelected() {
		if uint32(i) != index {
			return false
		}
	}
	return body.GetVersion() == approvalDecisionVersionStanding && protocol.ApprovalChannel(body.GetChannel()) == ApprovalChannelStanding &&
		protocol.ApprovalVerdict(body.GetDecision()) == protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE && body.GetUses() == 1 &&
		body.GetNotAfterMillis() == request.Request.GetNotAfterMillis() && bytes.Equal(decision.Signed.GetSignerId(), self.runner[:]) &&
		bytes.Equal(body.GetApproverMemberId(), self.member[:]) && proto.Equal(body.GetBasis(), self.basis)
}
