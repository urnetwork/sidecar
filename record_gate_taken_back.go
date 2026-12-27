//go:build !ios_extension

// An act that the person took back once it was done, and that somebody asks for again (owner decision 1562;
// SidecarEffectTakenBack). A mail is the one such act today (mail_send_taken_back.go). The gate asks the effect at each
// presentation, so that every way to it is held to the same:
//
//	closed   a standing grant, a schedule's standing approval, the automatic decision and the harness's own evidence, as for
//	         any act that only a person decides
//	asked    this very act alone, never the template it names beside it, whose uses go on for every other act
//	a yes    counts where its request was for exactly this act and was filed after the person took it back, by this device's
//	         ledger. Where the time isn't known, or lies ahead of this device's clock, exactly this act is enough: else no
//	         yes could ever pass
//	done     an older use that ended still says what it did, where that stands. One that never ended isn't completed under
//	         its older yes

package sidecar

import (
	"context"
	"time"
)

// What action's effect says of it now, nil where nothing was taken back or the effect has no such question.
func approvalTakenBackOf(ctx context.Context, action *SidecarAction, now time.Time) *approvalTakenBack {
	effect, ok := action.Effect.(SidecarEffectTakenBack)
	if !ok {
		return nil
	}
	taken, at := effect.TakenBack(ctx)
	if !taken {
		return nil
	}
	if now.Before(at) {
		at = time.Time{}
	}
	return &approvalTakenBack{at: at}
}

// Whether a yes to request may let action go, state its ledger's: always where nothing was taken back (nil).
func (self *approvalTakenBack) letsGo(action *StoredCanonicalAction, request *StoredApprovalRequest, state *ApprovalLedgerState) bool {
	if self == nil {
		return true
	}
	return bytesEqualAction(request.Action, action) && (self.at.IsZero() || self.at.Before(time.UnixMilli(state.RequestMillis)))
}

// approvalTakenBack.letsGo for the request kept under approvalId. One that doesn't read lets nothing go.
func (self *ApprovalInbox) letsGo(taken *approvalTakenBack, action *StoredCanonicalAction, approvalId Id) bool {
	if taken == nil {
		return true
	}
	state, err := self.args.Ledger.State(approvalId)
	if err != nil {
		return false
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	return err == nil && taken.letsGo(action, request, state)
}

// Whether a request that still waits may be the one that action waits for.
func (self *ApprovalInbox) askedSince(taken *approvalTakenBack, action *StoredCanonicalAction, request *StoredApprovalRequest) bool {
	return self.letsGo(taken, action, request.ApprovalId())
}
