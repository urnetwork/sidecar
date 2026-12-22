//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"fmt"
)

// Use the same verified settings, admission and applied egress the
// private crossing gate reads. A blocked read never means isolation.
func harnessLiveHold(role harnessCrossingRole, owner *Sidecar) *HarnessHold {
	return &HarnessHold{
		Observe: func(ctx context.Context) (*HarnessHoldView, error) {
			if role == nil || owner == nil {
				return nil, ErrHarnessHoldUnavailable
			}
			current, err := role.crossingView(ctx)
			if err != nil {
				return nil, fmt.Errorf("%w: what this enclave reaches: %w", ErrHarnessHoldUnavailable, err)
			}
			if !current.valid() || current.owner != owner || current.read == nil {
				return nil, fmt.Errorf("%w: what this enclave reaches is not whole", ErrHarnessHoldUnavailable)
			}
			return &HarnessHoldView{SponsorId: current.sponsor, EnclaveId: Id(current.enclave.EnclaveId),
				DeviceId: current.guest, Incarnation: current.enclave.Incarnation, Egress: string(current.mode),
				DialsServices: current.dials, Settings: current.read}, nil
		},
		Repo: func(id Id) HarnessHoldRepo {
			if owner != nil && id != (Id{}) {
				if client := owner.EvsClient(); client != nil {
					return client.Repo(id)
				}
			}
			return nil
		},
	}
}

// Pin a call to one incarnation and one version of the sponsor's
// settings. Each read still rechecks the caller and live service ACL.
func (self *HarnessHoldView) matches(current *HarnessHoldView) bool {
	return self != nil && current != nil && self.Settings != nil && current.Settings != nil &&
		self.DeviceId == current.DeviceId && self.SponsorId == current.SponsorId && self.EnclaveId == current.EnclaveId &&
		self.Incarnation == current.Incarnation && self.Egress == current.Egress && self.DialsServices == current.DialsServices &&
		self.Settings.Version == current.Settings.Version && self.Settings.WriterSidecarId == current.Settings.WriterSidecarId
}
