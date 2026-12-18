//go:build !ios_extension && !sidecar_http

// The person's override is only a receipt for the failed check. The
// original outward effect always goes through its own unmodified gate.
package sidecar

import (
	"bytes"
	"context"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A ledger reservation of a person's exact decision is itself the complete
// kind-31 effect. No recipient or service can be reached by this kind.
type harnessReviewEffect struct {
	canonical []byte
}

// Reconstruct the receipt from the durable reservation. Never treat an
// empty key, a different approval or a grant as the person's permission.
func (self *harnessReviewEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || spend.ApprovalId == (Id{}) || len(spend.Decisions) == 0 || !bytes.Equal(spend.Action, self.canonical) {
		return nil, ErrSidecarEffectNotDone
	}
	stored, err := ParseStoredCanonicalAction(self.canonical)
	if err != nil || SidecarActionKind(stored.Action.GetKind()) != SidecarActionDeliveryReview {
		return nil, ErrSidecarEffectNotDone
	}
	key := ApprovalEffectKey(spend.ApprovalId, stored.ActionId(spend.ApprovalId))
	if !bytes.Equal(key[:], effectKey) {
		return nil, ErrSidecarEffectNotDone
	}
	payload := stored.PayloadSha256()
	for _, signed := range spend.Decisions {
		decision, err := ParseStoredApprovalDecision(signed)
		if err != nil || !deliveryReviewPerson(decision) || decision.Decision.GetUses() != 1 ||
			protocol.ApprovalVerdict(decision.Decision.GetDecision()) != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE ||
			!bytes.Equal(decision.Decision.GetApprovalId(), spend.ApprovalId.Bytes()) || !bytes.Equal(decision.Decision.GetPayloadSha256(), payload[:]) {
			return nil, ErrSidecarEffectNotDone
		}
	}
	approval, err := parseDeliveryReviewAction(stored.Action.GetDeviceAction())
	if err != nil {
		return nil, ErrSidecarEffectNotDone
	}
	return bytes.Clone(approval.ActionSha256[:]), nil
}

// The recovery path reconstructs the same receipt. It cannot launch a call
// after restart or reuse the receipt for another approval.
func harnessReviewLookup(ctx context.Context, canonical, effectKey []byte) (*SidecarOutcome, error) {
	effect := &harnessReviewEffect{canonical: canonical}
	ref, err := effect.Run(ctx, effectKey)
	if err != nil {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, err
	}
	return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: ref}, nil
}

// Held by one call and retained across its parked retries. Recheck the
// daemon-built underlying action before presenting the decision and after
// the person responds. A changed target gets no old authority.
type harnessReviewAction struct {
	approval *DeliveryReviewApproval
	stored   *StoredCanonicalAction
}

// Every action in a reviewed batch has its own request and original expiry.
func newHarnessReviewAction(runId Id, request *HarnessAuthorizeRequest, result, preview string, review *HarnessReview, now, deadline time.Time) (*harnessReviewAction, error) {
	if request == nil || request.Action == nil || request.Effect == nil || request.Kind == SidecarActionDeliveryReview ||
		SidecarActionKind(request.Action.Action.GetKind()) != request.Kind || review == nil {
		return nil, ErrHarnessReviewBlocked
	}
	expires := now.Add(DefaultDeliveryReviewSettings().DeliveryReviewTimeout)
	if !deadline.IsZero() && deadline.Before(expires) {
		expires = deadline
	}
	approval := &DeliveryReviewApproval{RunId: runId, CallId: NewId(), CreatedMillis: now.UnixMilli(), ExpiresMillis: expires.UnixMilli(),
		ActionSha256: request.Action.PayloadSha256(), Preview: preview, Result: result, Review: *review}
	if !approval.covers(request.Action, runId, approval.CallId, now) {
		return nil, ErrHarnessReviewBlocked
	}
	stored, err := NewDeliveryReviewAction(approval)
	if err != nil {
		return nil, err
	}
	return &harnessReviewAction{approval: approval, stored: stored}, nil
}

// Only a one-use kind 31 receipt can release the exact underlying action.
func (self *harnessReviewAction) request() *HarnessAuthorizeRequest {
	return &HarnessAuthorizeRequest{Kind: SidecarActionDeliveryReview, Action: self.stored, PolicyRisk: SidecarRiskNormal,
		AgentAskedRisk: SidecarRiskNormal, Uses: 1, Summary: "Independent review didn't pass",
		Effect: &harnessReviewEffect{canonical: bytes.Clone(self.stored.Bytes)}}
}

// A valid receipt still leaves the authority to act to the original gate.
func (self *harnessReviewAction) released(outcome *SidecarOutcome, request *HarnessAuthorizeRequest, runId Id, now time.Time) bool {
	return self != nil && self.approval != nil && request != nil && outcome != nil && outcome.State == ApprovalOutcomeDone &&
		bytes.Equal(outcome.EffectRef, self.approval.ActionSha256[:]) && self.approval.covers(request.Action, runId, self.approval.CallId, now)
}
