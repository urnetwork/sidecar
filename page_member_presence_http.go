//go:build sidecar_http && !ios_extension

package sidecar

// The read-only HTTP leg is no member device and registers no presence key: its own requests stay unavailable.
func (self *PageApprovalChannel) EnablePresence(store SidecarStore) error {
	return ErrSidecarApprovalNotEligible
}
