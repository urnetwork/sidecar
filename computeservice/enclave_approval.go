// The launch has passed the broker's device, approval and spend checks.
// Bind the immutable bytes that named that effect to this offer again
// before accepting a row, reserving money or contacting a provider.
package computeservice

import (
	"bytes"
	"crypto/sha256"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The effect a stored kind 19 or a birth's call names for an enclave's
// default egress. False for a mode no launch may ask for.
func enclaveEgressEffect(egress sidecar.EnclaveEgressMode) (uint32, bool) {
	switch egress {
	case "", sidecar.EnclaveEgressAuto:
		return uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO), true
	case sidecar.EnclaveEgressExits:
		return uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS), true
	case sidecar.EnclaveEgressNone:
		return uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE), true
	}
	return 0, false
}

// The action this launch's authorization names, once its effect key is
// the one these exact bytes make: a stored approval, or for a birth or a
// replacement the call of an agent-only network's agent or enclave.
func (self *EnclaveLaunchRequest) authorizedAction() (*protocol.CanonicalAction, error) {
	if self.birthKey != ([sha256.Size]byte{}) {
		return self.birthAction()
	}
	stored, err := sidecar.ParseStoredCanonicalAction(self.ApprovedAction)
	if err != nil {
		return nil, ErrEnclaveInvalid
	}
	approvalId := self.Authorization.ApprovalId
	if self.Authorization.EffectKey != sidecar.ApprovalEffectKey(approvalId, stored.ActionId(approvalId)) {
		return nil, ErrEnclaveInvalid
	}
	return stored.Action, nil
}

// The one launch no person approves (DESIGN-MCP.md §51.6): in an
// agent-only network a birth's agent call, or the running incarnation's
// call for its successor. Its key binds the call, its network, B and these
// bytes. It starts an agents' enclave's first incarnation alone, and never
// takes a month's reserve, which only a signed choice can.
func (self *EnclaveLaunchRequest) birthAction() (*protocol.CanonicalAction, error) {
	call := mcpEnclaveBirthAuthorization(self.NetworkId, self.birthKey, self.Spec.Bootstrap, self.ApprovedAction)
	action := &protocol.CanonicalAction{}
	if *self.Authorization != *call || self.Role != protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS || self.Spec.Incarnation != 1 ||
		self.Kept || proto.Unmarshal(self.ApprovedAction, action) != nil {
		return nil, ErrEnclaveInvalid
	}
	if reserve, err := sidecar.EnclaveReserveChoice(action.GetEnclave(), self.PricePerHourNanoUsd); err != nil || reserve {
		return nil, ErrEnclaveInvalid
	}
	return action, nil
}

// The old restart path without a new approval cannot opt into a new
// month. A signed choice never falls back to a keeper or role default.
func (self *EnclaveLaunchRequest) approvedMonth() (bool, error) {
	if self.Authorization == nil {
		if len(self.ApprovedAction) != 0 || self.ReserveMonth != nil && *self.ReserveMonth {
			return false, ErrEnclaveInvalid
		}
		return false, nil
	}
	action, err := self.authorizedAction()
	if err != nil || action.GetKind() != uint32(sidecar.SidecarActionEnclaveCreate) {
		return false, ErrEnclaveInvalid
	}
	fields := action.GetEnclave()
	if fields.GetProvider() != sidecar.EnclaveProviderCathedral || fields.GetLabel() != "" ||
		fields.GetShape() != self.Shape.ShapeId || !bytes.Equal(fields.GetEnclaveId(), self.Spec.EnclaveId.Bytes()) ||
		fields.GetIncarnation() != self.Spec.Incarnation {
		return false, ErrEnclaveInvalid
	}
	mode, known := enclaveEgressEffect(self.Egress)
	if !known || action.GetEgressMode() != mode {
		return false, ErrEnclaveInvalid
	}
	on, err := sidecar.EnclaveReserveChoice(fields, self.PricePerHourNanoUsd)
	if err != nil || self.ReserveMonth != nil && *self.ReserveMonth != on {
		return false, ErrEnclaveInvalid
	}
	return on, nil
}
