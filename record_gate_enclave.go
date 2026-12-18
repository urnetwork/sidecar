//go:build !ios_extension

// The requesting daemon can act for its own native run under a
// sponsor's automatic approval settings. This grants no personal vote.
package sidecar

import (
	"bytes"
	"context"
	"time"

	"google.golang.org/protobuf/proto"
)

// The exact role and vault witnessed at the gate. A fresh check
// precedes both the signature and the use of an automatic decision.
type approvalEnclaveActor struct {
	state  *ConfigState
	daemon Id
	member Id
	vault  Id
}

// The current daemon role accompanies only a classifier mode read.
type approvalEnclaveContextKey struct{}

// Only the local classifier knows the live run and the acknowledged
// model. Other callers, including the forwarding leg, cannot use this.
type approvalEnclaveClassifier interface {
	checkEnclaveAuto(ctx context.Context, args *ApprovalAutoArgs, verdict []byte, decision *StoredApprovalDecision) bool
}

// A tagged runner is never an ordinary DeviceMember. Its sole eligible
// approver is the current sponsor, for its own exact tainted request.
func approvalEnclaveFor(states ApprovalStates, daemon Id, request *StoredApprovalRequest, now time.Time) *approvalEnclaveActor {
	current, ok := states.(*ConfigApprovalStates)
	if !ok || current == nil || current.ConfigSpendState == nil || current.Forked() || request == nil || request.Request == nil ||
		request.Action == nil || request.Action.Action == nil {
		return nil
	}
	body := request.Request
	if !bytes.Equal(body.GetRequesterSidecarId(), daemon.Bytes()) || !body.GetTainted() ||
		body.GetNotAfterMillis() <= now.UnixMilli() || len(body.GetApprovers()) != 1 ||
		recordIdOf(body.GetRunId()) == (Id{}) || recordIdOf(body.GetAgentId()) == (Id{}) ||
		request.Action.Action.GetScope() || !approvalAutoKind(SidecarActionKind(request.Action.Action.GetKind())) {
		return nil
	}
	member, vault, ok := recordProgramRunnerVault(newConfigRecordAuth(current.config, now), daemon)
	if !ok || !bytes.Equal(body.GetApprovers()[0], member.Bytes()) || !current.acl.AutoCapable(daemon, member, now.UnixMilli()) {
		return nil
	}
	return &approvalEnclaveActor{state: current.config, daemon: daemon, member: member, vault: vault}
}

// Obtain the evidence outside the ledger lock. A changed role, pin,
// signature or request must fail when the gate next takes that lock.
func (self *ApprovalGate) enclaveSpend(ctx context.Context, action *SidecarAction, approvalId Id) []byte {
	classifier, ok := self.auto.(approvalEnclaveClassifier)
	if !ok {
		return nil
	}
	state, err := self.args.Ledger.State(approvalId)
	if err != nil || state == nil || !approvalFiledIn(state) {
		return nil
	}
	kept, _ := approvalKeptDecisions(state)
	if len(kept) != 1 || !approvalChannelAuto(kept[0].decision) {
		return nil
	}
	states, err := self.args.states()
	if err != nil {
		return nil
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil {
		return nil
	}
	actor := approvalEnclaveFor(states, self.args.SidecarId, request, self.args.Clock.Now())
	if actor == nil {
		return nil
	}
	args := &ApprovalAutoArgs{Action: action, Request: request, MemberId: actor.member, Pin: states.Pin(), enclave: actor}
	verdict := approvalAutoVerdictOf(state)
	if len(verdict) == 0 || !classifier.checkEnclaveAuto(ctx, args, verdict, kept[0].decision) {
		return nil
	}
	return bytes.Clone(kept[0].stored)
}

// A personal approval and an ordinary device keep their existing
// rules. A tagged signer must still hold precisely the same authority.
func approvalEnclaveSpendable(states ApprovalStates, daemon Id, request *StoredApprovalRequest, kept []*approvalKeptDecision, now time.Time, checked []byte) bool {
	current, ok := states.(*ConfigApprovalStates)
	if !ok || !configRowEnclave(current.config.SidecarRow(daemon)) {
		return len(checked) == 0
	}
	for _, item := range kept {
		if approvalChannelAuto(item.decision) {
			return len(kept) == 1 && len(checked) != 0 && bytes.Equal(item.stored, checked) &&
				proto.Equal(item.decision.Decision.GetAuthPin(), current.Pin()) &&
				approvalEnclaveFor(current, daemon, request, now) != nil
		}
	}
	return len(checked) == 0
}
