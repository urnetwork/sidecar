//go:build sidecar_http && !ios_extension

package sidecar

import (
	"context"
)

// The read-only HTTP leg is no member device and registers no presence key: its own requests stay unavailable.
func (self *PageApprovalChannel) EnablePresence(store SidecarStore) error {
	return ErrSidecarApprovalNotEligible
}

// Nor does it hold a key that could unlock anything.
func (self *PageApprovalChannel) unlockBy(check SidecarPresenceCheck) error {
	return ErrSidecarActPresence
}

// Nor does it read what a device says of itself.
func (self *PageApprovalChannel) recoveryClaims(ctx context.Context, pending []*SidecarApprovalItem) *pageRecoveryClaims {
	return &pageRecoveryClaims{email: func(memberId Id) string { return "" }}
}
