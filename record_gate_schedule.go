//go:build !ios_extension

// A single-use approval on the runner (§29.10). The local gate finds
// its own unfiled request, validates the signed decision, and keeps the
// pair before any effect. Incoming decisions and server routes never get
// this local evidence. A filed request already belongs to the person.
package sidecar

import (
	"bytes"
	"context"
	"errors"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The private scheduled context is bound by the daemon. No command,
// attachment or tool argument supplies this interface.
type approvalStandingSource interface {
	currentStanding(context.Context, *SidecarAction) (*programStandingDecision, error)
	signStanding(context.Context, *SidecarAction, *StoredApprovalRequest, *bridge.AuthPin) ([]byte, error)
}

// The runner's one-push record route, shared with classifier decisions
// after each channel's own checks. No classifier verdict is manufactured.
type approvalStandingLog interface {
	fileLocalDecision(*StoredApprovalRequest, []byte) (*RecordEntryRef, error)
}

// Bind this one action and all of its selected events, without changing
// the authority, expiry or use count in the request.
func (self *programStandingDecision) body(request *StoredApprovalRequest, pin *bridge.AuthPin) ([]byte, error) {
	if !self.admits(request) || pin == nil || len(pin.GetChain()) != recordHashByteCount {
		return nil, ErrApprovalRefused
	}
	digest := request.Sha256()
	decision := &protocol.ApprovalDecision{
		Version: approvalDecisionVersionStanding, Channel: uint32(ApprovalChannelStanding),
		ApprovalId: bytes.Clone(request.Request.GetApprovalId()), RequestSha256: digest[:], PayloadSha256: self.action[:],
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: 1,
		NotAfterMillis: request.Request.GetNotAfterMillis(), ApproverMemberId: self.member.Bytes(),
		RequesterSidecarId: self.runner.Bytes(), AuthPin: &bridge.AuthPin{Version: pin.GetVersion(), Chain: bytes.Clone(pin.GetChain())},
		Basis: self.basis,
	}
	for i := range request.Action.Action.GetCalendarEvents() {
		decision.Selected = append(decision.Selected, uint32(i))
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(decision)
}

// An absent or changed scope is an ordinary question for the person.
// A failed journal write refuses the effect until the ledger recovers.
func (self *ApprovalGate) standingRequest(ctx context.Context, action *SidecarAction, stored *StoredCanonicalAction, answered func() error) (Id, bool, error) {
	source, ok := ctx.Value(approvalScheduleContextKey{}).(approvalStandingSource)
	if !ok || action.RunId == nil || action.AgentId == nil || action.Uses > 1 || len(action.Template) > 0 ||
		(action.Kind != SidecarActionCalendarWrite && action.Kind != SidecarActionMail) {
		return Id{}, false, nil
	}
	if _, ok := self.args.Approvals.(approvalStandingLog); !ok {
		return Id{}, false, nil
	}
	proof, err := source.currentStanding(ctx, action)
	if err != nil {
		if ctx.Err() == nil {
			self.log.Infof("[approval]a scheduled action of kind %d in run %s goes to the person: %s", action.Kind, *action.RunId, err)
		}
		return Id{}, false, ctx.Err()
	}
	if proof == nil || proof.runner != self.args.SidecarId || proof.action != stored.PayloadSha256() {
		return Id{}, false, ctx.Err()
	}
	request, filed, err := self.router.findOrRecord(ctx, action, stored, false, answered)
	if err != nil || filed || !proof.admits(request) {
		return Id{}, false, err
	}
	id := request.ApprovalId()
	decided, err := self.autoFlights.do(ctx, id, func() (bool, error) {
		state, err := self.args.Ledger.State(id)
		if err != nil {
			return false, err
		}
		if len(state.Decisions) > 0 {
			return true, nil
		}
		if approvalFiledIn(state) || state.Cancel != nil || self.args.Runs.RunTainted(*action.RunId) {
			return false, nil
		}
		states, err := self.args.states()
		if err != nil || states.Forked() {
			return false, nil
		}
		signed, err := source.signStanding(ctx, action, request, states.Pin())
		if err != nil {
			return false, ctx.Err()
		}
		decision, err := ParseStoredApprovalDecision(signed)
		if err != nil {
			return false, nil
		}
		now := self.args.Clock.Now()
		input := &SpendInput{Action: stored, Spender: self.args.SidecarId, Now: now}
		if _, err := spendableLocalSet([]*StoredApprovalDecision{decision}, input, states, 0, request, proof); err != nil {
			return false, nil
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		return self.keepStanding(request, signed)
	})
	return id, decided, err
}

// Recheck the unfiled request under the router and intake locks. Do not
// hold either across a key operation, a log read or a callback.
func (self *ApprovalGate) keepStanding(request *StoredApprovalRequest, signed []byte) (bool, error) {
	id := request.ApprovalId()
	kept, err := func() (bool, error) {
		self.router.fileLock.Lock()
		defer self.router.fileLock.Unlock()
		self.inbox.intakeLock.Lock()
		defer self.inbox.intakeLock.Unlock()
		state, err := self.args.Ledger.State(id)
		if err != nil {
			return false, err
		}
		if !bytes.Equal(state.Request, request.Bytes) || state.Cancel != nil || approvalFiledIn(state) || len(state.Decisions) != 0 {
			return false, nil
		}
		if err := self.args.Ledger.Append(id, &ApprovalDecisionRow{Decision: bytes.Clone(signed)}); err != nil {
			return false, err
		}
		self.inbox.markDecided(id)
		return true, nil
	}()
	if kept {
		self.inbox.notify(id)
	}
	return kept, err
}

// The signed pair may have survived an interruption before the filed
// row. Restore that row only after checking the exact current permission
// and the signature again. The spend flight serializes this for each use.
func (self *ApprovalGate) standingSpend(ctx context.Context, action *SidecarAction, id Id) (*programStandingDecision, error) {
	if ctx.Value(approvalScheduleContextKey{}) == nil || action.Kind != SidecarActionCalendarWrite && action.Kind != SidecarActionMail {
		return nil, nil
	}
	state, err := self.args.Ledger.State(id)
	if err != nil {
		return nil, err
	}
	if state == nil || len(state.Decisions) != 1 {
		return nil, nil
	}
	decision, err := ParseStoredApprovalDecision(state.Decisions[0])
	if err != nil || protocol.ApprovalChannel(decision.Decision.GetChannel()) != ApprovalChannelStanding {
		return nil, nil
	}
	source, ok := ctx.Value(approvalScheduleContextKey{}).(approvalStandingSource)
	if !ok || action.RunId == nil || self.args.Runs.RunTainted(*action.RunId) {
		return nil, ErrApprovalRefused
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil {
		return nil, err
	}
	proof, err := source.currentStanding(ctx, action)
	if err != nil || !proof.binds(request, decision) {
		return nil, errors.Join(ErrApprovalRefused, err)
	}
	if approvalFiledIn(state) {
		return proof, nil
	}
	log, ok := self.args.Approvals.(approvalStandingLog)
	if !ok {
		return nil, ErrApprovalRefused
	}
	states, err := self.args.states()
	if err != nil {
		return nil, err
	}
	input := &SpendInput{Action: request.Action, Spender: self.args.SidecarId, Now: self.args.Clock.Now()}
	if _, err := spendableLocalSet([]*StoredApprovalDecision{decision}, input, states, 0, request, proof); err != nil {
		return nil, err
	}
	ref, err := log.fileLocalDecision(request, state.Decisions[0])
	if err != nil {
		return nil, err
	}
	if ref == nil {
		return nil, ErrApprovalRefused
	}
	if err := self.markLocalFiled(id, ref); err != nil {
		return nil, err
	}
	return source.currentStanding(ctx, action)
}
