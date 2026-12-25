// The launch has passed the broker's device, approval and spend checks.
// Bind the immutable bytes that named that effect to this offer again
// before accepting a row, reserving money or contacting a provider.
package computeservice

import (
	"bytes"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The old restart path without a new approval cannot opt into a new
// month. A signed choice never falls back to a keeper or role default.
func (self *EnclaveLaunchRequest) approvedMonth() (bool, error) {
	if self.agentOnly {
		// no action was signed, so none can be shown and no month was agreed to
		if self.Authorization == nil || len(self.ApprovedAction) != 0 || self.ReserveMonth != nil {
			return false, ErrEnclaveInvalid
		}
		return false, nil
	}
	if self.Authorization == nil {
		if len(self.ApprovedAction) != 0 || self.ReserveMonth != nil && *self.ReserveMonth {
			return false, ErrEnclaveInvalid
		}
		return false, nil
	}
	stored, err := sidecar.ParseStoredCanonicalAction(self.ApprovedAction)
	if err != nil || stored.Action.GetKind() != uint32(sidecar.SidecarActionEnclaveCreate) {
		return false, ErrEnclaveInvalid
	}
	approvalId := self.Authorization.ApprovalId
	if self.Authorization.EffectKey != sidecar.ApprovalEffectKey(approvalId, stored.ActionId(approvalId)) {
		return false, ErrEnclaveInvalid
	}
	fields := stored.Action.GetEnclave()
	if fields.GetProvider() != sidecar.EnclaveProviderCathedral || fields.GetLabel() != "" ||
		fields.GetShape() != self.Shape.ShapeId || !bytes.Equal(fields.GetEnclaveId(), self.Spec.EnclaveId.Bytes()) ||
		fields.GetIncarnation() != self.Spec.Incarnation {
		return false, ErrEnclaveInvalid
	}
	mode := bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO
	switch self.Egress {
	case "", sidecar.EnclaveEgressAuto:
	case sidecar.EnclaveEgressExits:
		mode = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS
	case sidecar.EnclaveEgressNone:
		mode = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
	default:
		return false, ErrEnclaveInvalid
	}
	if stored.Action.GetEgressMode() != uint32(mode) {
		return false, ErrEnclaveInvalid
	}
	on, err := sidecar.EnclaveReserveChoice(fields, self.PricePerHourNanoUsd)
	if err != nil || self.ReserveMonth != nil && *self.ReserveMonth != on {
		return false, ErrEnclaveInvalid
	}
	return on, nil
}
