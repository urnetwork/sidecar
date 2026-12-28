//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Starts of a cloud computer with no approval of their own, and the revocation of one that ended (DESIGN-COMPUTE §11.4,
// §11.7, §11.11; QD-2076; owner decision 1505). A stopped enclave starts again on the terms it ran on, as its person
// presses Start on a device of theirs, or as the device they chose to keep the network's mail indexer finds it lost or
// funded again. Any other start is approved (kind 19), and the broker holds each to the same rules
// (ComputeEnclaveAuthority).
//
// The broker's machine is gone the moment it stops, so a stopped room seldom revokes itself. A device of its sponsor's
// does, before the next incarnation is admitted: two of one enclave never stand.

package sidecar

import (
	"context"
	"crypto/sha256"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var _ EnclaveStartAuthority = (*enclaveBrokerSource)(nil)
var _ enclavePredecessorHost = (*enclaveBrokerSource)(nil)

// See EnclaveStartAuthority. The start is held to the network, member and device of the review, to the exact bootstrap by
// its key, and a keeper's to the settings file that names this device and to the one role a keeper starts.
func (self *enclaveBrokerSource) AuthorizeEnclaveStart(ctx context.Context, target EnclaveLifecycleTarget, review EnclaveLaunchReview, mode uint32, key [sha256.Size]byte) error {
	keeper := mode == EnclaveStartKeeper
	if !keeper && mode != EnclaveStartPerson || keeper && review.Role != "indexer" || key == ([sha256.Size]byte{}) ||
		target.EnclaveId == (Id{}) || target.EnclaveId != review.EnclaveId || target.Incarnation == 0 ||
		review.Incarnation <= target.Incarnation || review.Provider != EnclaveProviderCathedral || review.Label != "" {
		return ErrSidecarGateDenied
	}
	place, err := self.store.place()
	if err != nil {
		return err
	}
	if place.sidecarId != review.DeviceId || place.memberId != review.MemberId || !place.authority.ApprovalCapable(place.sidecarId) {
		return ErrSidecarGateDenied
	}
	read, err := self.store.readAt(ctx, place, review.EnclaveId)
	if err != nil {
		return err
	}
	if read.File == nil || len(read.PassedOver) != 0 || !place.authority.ConfigWriter(read.WriterSidecarId, place.memberId) ||
		keeper && (read.File.Keeper == nil || *read.File.Keeper != place.sidecarId) {
		return ErrSidecarGateDenied
	}
	return ctx.Err()
}

// Revokes target, whose machine the broker says has ended, as lost where the seller lost it, which a later incarnation's
// sessions are held to, and as removed otherwise.
func (self *enclaveBrokerSource) revokeEnded(ctx context.Context, target EnclaveLifecycleTarget) error {
	view, err := self.view(ctx, target.EnclaveId)
	if err != nil {
		return err
	}
	if view.GetIncarnation() < target.Incarnation {
		return ErrEnclaveSettingsConflict
	}
	reason := bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED
	if view.GetIncarnation() == target.Incarnation {
		switch view.GetState() {
		case protocol.EnclaveState_ENCLAVE_STATE_STOPPED, protocol.EnclaveState_ENCLAVE_STATE_DELETED:
		case protocol.EnclaveState_ENCLAVE_STATE_FAILED:
			if view.GetFailure() == EnclaveFailureLost {
				reason = bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST
			}
		default:
			return ErrEnclaveLaunchChanged
		}
	}
	return self.device.revokeEnclave(ctx, target, reason)
}

// See enclavePredecessorHost: before a next incarnation is asked for, the one before it holds no admission any more.
func (self *enclaveBrokerSource) settlePredecessor(ctx context.Context, target EnclaveLifecycleTarget) error {
	return self.revokeEnded(ctx, target)
}
