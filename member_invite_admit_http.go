//go:build sidecar_http && !ios_extension

package sidecar

import "context"

// A page Worker looks for no waiting device and issues no invite, so it holds no item an invite opened and admits
// nobody by one (member_invite_admit.go).
func (self *Sidecar) admitInvitedDevice(ctx context.Context, request *SidecarAdmissionRequest, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	return ErrSidecarApprovalAuthority
}
