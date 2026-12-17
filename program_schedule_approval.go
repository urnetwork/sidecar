//go:build !ios_extension && !sidecar_http

// The schedule points to its own approved request. The launch or review
// also compares the original activation's action id to the returned bytes.
// A canceled request, missing history or lost signer authority cannot
// supply a standing scope.
package sidecar

import (
	"bytes"
	"context"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
)

// Read the committed approval from the current member's verified log.
// This does not spend the request a second time. The original decision
// authorized the activation, whose linked effect the caller must verify.
func (self *Sidecar) programScheduleDecision(ctx context.Context, id Id) ([]byte, error) {
	verified, err := self.programScheduleApproval(ctx, id)
	if err != nil {
		return nil, err
	}
	return verified.action, nil
}

// What the runner must be able to read again before a scheduled action.
// The governing evidence remains the person's own decision channel.
type programScheduleApproval struct {
	action  []byte
	channel protocol.ApprovalChannel
	member  Id
}

// Read the signed request and decision from the same member's vault.
// A different member's approval cannot serve as this schedule's basis.
func (self *Sidecar) programScheduleApproval(ctx context.Context, id Id) (*programScheduleApproval, error) {
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	follower := self.ConfigFollower()
	if follower == nil || record.Approvals() == nil {
		return nil, ErrProgramStandingHistoryUnproved
	}
	client := follower.Client()
	states, err := follower.ApprovalStates(client)
	if err != nil {
		return nil, err
	}
	approvals := record.Approvals()
	log, entry, err := approvals.requestLog(ctx, id)
	if err != nil {
		return nil, err
	}
	auth := record.writer.auth()
	vault, ok := recordProgramVault(auth, record.writer.sidecarId)
	if !ok || vault != log || entry == nil || entry.State != RecordEntryLive || entry.BodyInvalid {
		return nil, ErrProgramStandingHistoryUnproved
	}
	request, err := ParseStoredApprovalRequest(entry.Body)
	if err != nil {
		return nil, err
	}
	requester := recordIdOf(request.Request.GetRequesterSidecarId())
	member, memberOk := auth.Member(requester)
	owner, ownerOk := auth.Member(record.writer.sidecarId)
	if !memberOk || !ownerOk || member != owner || !bytes.Equal(entry.Header.Header.GetWriterSidecarId(), requester[:]) {
		return nil, ErrProgramStandingHistoryUnproved
	}
	if _, err := ParseProgramScheduleAction(request.Action.Bytes, nil); err != nil {
		return nil, err
	}
	decision, err := approvals.decisionIn(log, id, entry)
	if err != nil {
		return nil, err
	}
	if _, err := approvals.Cancel(ctx, id); !errors.Is(err, ErrRecordApprovalPending) {
		return nil, ErrProgramScheduleRefused
	}
	if protocol.ApprovalVerdict(decision.Decision.GetDecision()) != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE ||
		!decision.Binds(request) || !bytes.Equal(decision.Decision.GetRequesterSidecarId(), requester[:]) {
		return nil, ErrProgramScheduleRefused
	}
	if err := approvalVerifyDecision(decision, states, requester); err != nil {
		return nil, err
	}
	rule, err := states.Govern(request.Action, requester, self.settings.ClockOrReal().Now())
	if err != nil {
		return nil, err
	}
	approver := recordIdOf(decision.Decision.GetApproverMemberId())
	if approver != owner || rule.ApproverCount() > 1 || !rule.Names(approver) || !rule.AdminClauseMet([]Id{approver}) {
		return nil, ErrProgramScheduleRefused
	}
	if refusal := spendUnderRuleAt(decision, rule, request.Action, states); refusal != nil {
		return nil, refusal
	}
	if follower != self.ConfigFollower() || client != follower.Client() || client.Fork() != nil {
		return nil, ErrProgramStandingHistoryUnproved
	}
	return &programScheduleApproval{action: bytes.Clone(request.Action.Bytes), member: owner, channel: protocol.ApprovalChannel(decision.Decision.GetChannel())}, ctx.Err()
}
