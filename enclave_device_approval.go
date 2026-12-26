//go:build !ios_extension && !sidecar_http

// File a personal request on the sponsor's existing approval router.
// A confirmation in the launch or release UI is never itself a grant.
// Execution, reservation and signature checks stay with Authorize.
package sidecar

import (
	"bytes"
	"context"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Asks the person at once for the request that their act on an enclave filed. An error is their no: the request is
// withdrawn on every device and the act ends with it. nil lets the act wait for the request's answer, theirs here or
// another device's.
type EnclaveAsk func(ctx context.Context, approvalId Id, requestSha256 string) error

// The context's key of an EnclaveAsk.
type enclaveAskContextKey struct{}

// Gives ask to a person's act on an enclave, for a screen that asks them itself. The request then lives no longer than
// the act: where ctx ends first it is withdrawn too, so that no later answer is asked for on the act's account.
func WithEnclaveAsk(ctx context.Context, ask EnclaveAsk) context.Context {
	return context.WithValue(ctx, enclaveAskContextKey{}, ask)
}

// One authenticated decision, with no automatic channel or standing
// substitution. The gate rechecks the complete set before spending it.
func (self *Sidecar) enclaveDeviceDecision(ctx context.Context, canonical []byte, runId, agentId *Id) (*bridge.Signed, error) {
	stored, err := ParseStoredCanonicalAction(canonical)
	if err != nil {
		return nil, err
	}
	kind := SidecarActionKind(stored.Action.GetKind())
	risk := SidecarRiskHigh
	switch kind {
	case SidecarActionEnclaveCreate, SidecarActionEnclaveDelete:
		if runId != nil || agentId != nil {
			return nil, ErrSidecarGateDenied
		}
	case SidecarActionTaintedSend:
		if stored.Action.GetTool() != harnessReleaseTool || runId == nil || agentId == nil || !self.RunTainted(*runId) {
			return nil, ErrSidecarGateDenied
		}
		risk = SidecarRiskNormal
	default:
		return nil, ErrSidecarGateDenied
	}
	if err := self.authorizePolicy(kind); err != nil {
		return nil, err
	}
	gate, err := self.ApprovalGate()
	if err != nil {
		return nil, err
	}
	action, err := NewSidecarAction(stored, risk, SidecarRiskNormal, runId, agentId)
	if err != nil {
		return nil, err
	}
	changed := make(chan struct{}, 1)
	remove := gate.inbox.AddUpdateCallback(func(Id) {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	defer remove()
	request, err := gate.router.FindOrFile(ctx, action)
	if err != nil {
		return nil, err
	}
	id := request.ApprovalId()
	enclaveRequestFiled(ctx, id, request.Sha256())
	self.emitEvent(SidecarEvent{Kind: SidecarEventApprovalPending, ApprovalId: &id})
	ask, _ := ctx.Value(enclaveAskContextKey{}).(EnclaveAsk)
	if runId != nil || agentId != nil {
		// an agent's release is no act of a person's that a page shows
		ask = nil
	}
	var asked chan error
	if ask != nil {
		asked = make(chan error, 1)
		go func() {
			asked <- ask(ctx, id, request.Sha256Hex())
		}()
	}
	left := func(err error) error {
		if ask == nil {
			return err
		}
		return errors.Join(err, self.withdrawEnclaveRequest(id))
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, left(err)
		}
		status, err := gate.inbox.freshStatus(ctx, id)
		if err != nil {
			return nil, err
		}
		if current, err := self.ApprovalGate(); err != nil || current != gate {
			return nil, ErrSidecarGateDenied
		}
		switch status.State {
		case ApprovalStatusApproved:
			state, err := gate.args.Ledger.State(id)
			if err != nil || state == nil || !bytes.Equal(state.Request, request.Bytes) || len(state.Reserves) != 0 {
				return nil, ErrSidecarGateDenied
			}
			decisions, denied := approvalKeptDecisions(state)
			if denied || len(decisions) == 0 {
				return nil, ErrSidecarGateDenied
			}
			for _, kept := range decisions {
				if !approvalPersonChannel(protocol.ApprovalChannel(kept.decision.Decision.GetChannel())) {
					return nil, ErrSidecarGateDenied
				}
			}
			return decisions[0].decision.Signed, nil
		case ApprovalStatusPending:
			wait := min(gate.args.Settings.ApprovalPollInterval, status.NotAfter.Sub(gate.args.Clock.Now()))
			if wait <= 0 {
				return nil, ErrSidecarGateDenied
			}
			select {
			case <-ctx.Done():
				return nil, left(ctx.Err())
			case err := <-asked:
				asked = nil
				if err != nil {
					return nil, left(err)
				}
			case <-changed:
			case <-gate.args.Clock.After(wait):
			}
		default:
			return nil, ErrSidecarGateDenied
		}
	}
}

// A release binds the writer's run, distinct from its reviewing device.
func (self *harnessDeviceRelease) DecideRelease(ctx context.Context, canonical []byte, runId Id, agentId Id) (*bridge.Signed, error) {
	return self.owner.enclaveDeviceDecision(ctx, canonical, &runId, &agentId)
}
