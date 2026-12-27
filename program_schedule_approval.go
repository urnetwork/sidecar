//go:build !ios_extension && !sidecar_http

// The schedule points to its own approved request. The launch or review
// also compares the original activation's action id to the returned bytes.
// A canceled request, missing history or lost signer authority cannot
// supply a standing scope.
package sidecar

import (
	"bytes"
	"context"
	"slices"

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
	auth := record.writer.auth()
	device := record.writer.sidecarId
	owner, ordinary := auth.Member(device)
	log, ok := recordProgramVault(auth, device)
	if !ordinary {
		owner, log, ok = recordProgramRunnerVault(auth, device)
	}
	if !ok || !auth.Reads(log, device) {
		return nil, ErrProgramStandingHistoryUnproved
	}
	if err := approvals.reader.Sync(ctx, log); err != nil {
		return nil, err
	}
	// another writer of the vault may have filed a request under the same id: the member's own is the one it asks about
	entry, _, ok := approvals.requestEntryWhere(log, id, func(entry *RecordReadEntry, request *protocol.ApprovalRequest) bool {
		requester := request.GetRequesterSidecarId()
		member, memberOk := auth.Member(recordIdOf(requester))
		return memberOk && member == owner && entry.Header != nil && bytes.Equal(entry.Header.Header.GetWriterSidecarId(), requester)
	})
	if !ok || entry == nil || entry.State != RecordEntryLive || entry.BodyInvalid {
		return nil, ErrProgramStandingHistoryUnproved
	}
	request, err := ParseStoredApprovalRequest(entry.Body)
	if err != nil {
		return nil, err
	}
	requester := recordIdOf(request.Request.GetRequesterSidecarId())
	member, memberOk := auth.Member(requester)
	if !memberOk || member != owner || !bytes.Equal(entry.Header.Header.GetWriterSidecarId(), requester[:]) {
		return nil, ErrProgramStandingHistoryUnproved
	}
	terms, err := ParseProgramScheduleAction(request.Action.Bytes, nil)
	if err != nil {
		return nil, err
	}
	if !ordinary && terms.Schedule.RunnerSidecarId != device {
		return nil, ErrProgramScheduleRefused
	}
	decision, err := approvals.decisionIn(log, id, entry)
	if err != nil {
		return nil, err
	}
	// A later cancellation still counts. Look only in the same synced,
	// verified vault that supplied the approval and the decision.
	if programScheduleCancelled(auth, request, approvals.answers(log)) {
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

// Whether entries, the log of request, hold what ends its schedule: a cancel
// of it by a member who may give one, or an answer whose writer's right was
// not judged (recordAnswerStops). A sidecar that deposits in the vault can
// file a cancel in another's name, and that ends no schedule.
func programScheduleCancelled(auth RecordAuthView, request *StoredApprovalRequest, entries []*RecordReadEntry) bool {
	return slices.ContainsFunc(entries, func(answer *RecordReadEntry) bool {
		answered, ok := recordAnswerApprovalId(answer)
		return ok && answered == request.ApprovalId() && (answer.Kind() == RecordKindApprovalCancel || answer.Right != RecordEntryRightJudged) &&
			recordAnswerStops(auth, request, answer)
	})
}
