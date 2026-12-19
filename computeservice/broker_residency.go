// QD-2126. The signed projection is the broker's only source of residency
// restrictions. The device keeps private marks and the member's choices.
package computeservice

import (
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/sidecar"
)

// Check every new placement before approval, grants, signing, provisioning
// or charging. Leave settlement, dispute, stop and deletion available.
func computePlacementRefusal(route string, caller *ComputeCaller) *ComputeRefusal {
	switch route {
	case ComputeRouteInferPrepare, ComputeRouteInfer, ComputeRouteInferAuthorize,
		ComputeRouteEnclaveCreate, ComputeRouteEnclaveStart, ComputeRouteEnclaveProvision:
	default:
		return nil
	}
	if caller != nil && caller.Community {
		// D-CACL-9. Community has no projection. Its devices enforce the block.
		return nil
	}
	if caller == nil || caller.Snapshot == nil || caller.Snapshot.Acl == nil {
		return NewComputeRefusal(ComputeRefusalUnavailable)
	}
	rows := caller.Snapshot.Acl.ComputeRows()
	if rows == nil {
		return nil
	}
	// A malformed or retained unknown residency field cannot mean omission.
	for raw := rows.ProtoReflect().GetUnknown(); len(raw) > 0; {
		number, _, size := protowire.ConsumeField(raw)
		if size <= 0 || number == 10 {
			return NewComputeRefusal(ComputeRefusalUnavailable)
		}
		raw = raw[size:]
	}
	rule, err := sidecar.ParseComputeResidencyProjection(rows.GetResidency())
	if err != nil {
		return NewComputeRefusal(ComputeRefusalUnavailable)
	}
	if rule != "" {
		// No broker path here has independent, current custody and place
		// evidence bound to the verified chip. A seller cannot supply it.
		return NewComputeRefusal(ComputeRefusalUpgradeRequired)
	}
	return nil
}
