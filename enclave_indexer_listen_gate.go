//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The mail enclave's own outward-action gate (§5.4; DESIGN-COMPUTE §11.10, owner decision 1543). A room follows its
// network's config and hosts no approvals, so without this one sidecarGateDeny would refuse its receiver too. It passes
// one action, the listen for the network's mail, for as long as the installed log lets this incarnation have it. It files
// nothing and asks nobody: the designation is the whole yes, and what a requests rule would let another device ask for is
// refused here. Every other kind is refused as with no gate.
package sidecar

import (
	"context"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One host's gate; it holds no state of its own.
type enclaveIndexerListenGate struct {
	host *enclaveIndexerHost
}

var _ SidecarGate = (*enclaveIndexerListenGate)(nil)

// Passes the receiver's own listen under a standing grant alone (the file header).
func (self *enclaveIndexerListenGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	if action == nil || action.Kind != SidecarActionListen {
		return errSidecarGateAbsent
	}
	if action.Effect == nil || decision != nil || action.RunId != nil || action.AgentId != nil || len(action.Template) != 0 {
		return ErrApprovalRefused
	}
	stored, err := ParseStoredCanonicalAction(action.Canonical)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSidecarActionInvalid, err)
	}
	receiver, err := SocketListenGrantDst(aclMailReceiverName, nil)
	if err != nil {
		return err
	}
	if SidecarActionKind(stored.Action.GetKind()) != SidecarActionListen || stored.Action.GetScope() ||
		!slices.Equal(stored.Action.GetGrantDst(), []string{receiver}) ||
		!slices.Equal(stored.Action.GetGrantAllow(), []string{socketListenGrantAllow}) {
		return ErrApprovalRefused
	}
	if _, err := self.host.admission(); err != nil {
		return err
	}
	engine, _ := self.host.running.ConfigFollower().StandingPolicy()
	if engine == nil || !engine.ActiveGrant(stored, self.host.identity.SidecarId, self.host.running.clock.Now()) {
		return ErrApprovalRefused
	}
	// under no approval, as every gate runs what a standing grant covers
	effectRef, runErr := action.Effect.Run(ctx, nil)
	action.Outcome = approvalOutcomeOfRun(effectRef, runErr, false)
	return nil
}
