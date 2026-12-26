//go:build !ios_extension && !sidecar_http && !js

// The raises a person approved, as this device's own check takes them (DESIGN-COMPUTE §16.3, §16.4).
//
// A raise reaches the broker with its approval (compute_budget_raise.go), and the broker holds every call to the raised
// cap. The device checks its own ledger first, so it has to know the raise too, or it goes on refusing at the old cap.
// It reads the raise where it is kept already: the use's outcome in this device's approval ledger, whose reference is
// the broker's stored answer. Nothing is stored twice, and nothing but the broker's answer for the same action lifts a
// cap: a request, a refusal, a use with no known end, another action's answer and a raise past its expiry lift none.
// The device's check only spares the broker a call: the broker holds the call to its own budgets whatever stands here.
//
// A raise for one run and one for a gateway grant come back device_only, and lift nothing here.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"math"
	"time"
)

// The raises of agentId's day and month budgets in force at now, as the broker answered them; none where the approvals
// don't read, so an unread raise lifts nothing.
func (self *Sidecar) computeBudgetRaises(agentId Id, now time.Time) []*ComputeBudgetRaise {
	gate, err := self.ApprovalGate()
	if err != nil {
		return nil
	}
	return gate.computeBudgetRaises(agentId, now)
}

// See Sidecar.computeBudgetRaises.
func (self *ApprovalGate) computeBudgetRaises(agentId Id, now time.Time) []*ComputeBudgetRaise {
	if self.inbox.ensureLoaded() != nil {
		return nil
	}
	approvalIds := []Id{}
	func() {
		self.inbox.stateLock.Lock()
		defer self.inbox.stateLock.Unlock()
		for approvalId, indexed := range self.inbox.approvalIdRequests {
			action := indexed.request.Action.Action
			if SidecarActionKind(action.GetKind()) == SidecarActionComputeBudgetRaise && bytes.Equal(action.GetBudget().GetAgentId(), agentId.Bytes()) {
				approvalIds = append(approvalIds, approvalId)
			}
		}
	}()
	raises := []*ComputeBudgetRaise{}
	for _, approvalId := range approvalIds {
		state, err := self.args.Ledger.State(approvalId)
		if err != nil {
			continue
		}
		raises = append(raises, computeBudgetRaisesOf(state, agentId, now)...)
	}
	return raises
}

// The raises of agentId's budget that one approval's uses made at the broker, in force at now.
func computeBudgetRaisesOf(state *ApprovalLedgerState, agentId Id, now time.Time) []*ComputeBudgetRaise {
	raises := []*ComputeBudgetRaise{}
	if state == nil || state.Cancel != nil {
		return raises
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil || request.ApprovalId() != state.ApprovalId {
		return raises
	}
	action := request.Action
	budget := action.Action.GetBudget()
	period := ComputeBudgetPeriod(budget.GetPeriod())
	if SidecarActionKind(action.Action.GetKind()) != SidecarActionComputeBudgetRaise || !bytes.Equal(budget.GetAgentId(), agentId.Bytes()) ||
		(period != ComputeBudgetPeriodDay && period != ComputeBudgetPeriodMonth) || budget.GetAmount() <= budget.GetCurrent() || math.MaxInt64 < budget.GetAmount() {
		return raises
	}
	actionId := action.ActionId(state.ApprovalId)
	effectKey := ApprovalEffectKey(state.ApprovalId, actionId)
	payload := sha256.Sum256(action.Bytes)
	reserve, outcome := state.FindReserve(actionId[:]), state.Outcome(actionId[:])
	if reserve == nil || outcome == nil || outcome.State != ApprovalOutcomeDone ||
		!bytes.Equal(reserve.EffectKey, effectKey[:]) || !bytes.Equal(reserve.PayloadSha256, payload[:]) {
		return raises
	}
	answer, err := ParseComputeBudgetRaiseReference(outcome.EffectRef)
	if err != nil || answer.GetDeviceOnly() || !bytes.Equal(answer.GetApprovalId(), state.ApprovalId.Bytes()) || !bytes.Equal(answer.GetSubjectId(), agentId.Bytes()) ||
		answer.GetPeriod() != budget.GetPeriod() || answer.GetAmount() != budget.GetAmount() || answer.GetExpireMs() <= now.UnixMilli() {
		return raises
	}
	return append(raises, &ComputeBudgetRaise{
		Name: ComputeBudgetNameAgent, SubjectId: agentId, Period: period, CapNanoUsd: budget.GetAmount(), NotAfter: time.UnixMilli(answer.GetExpireMs()),
	})
}
