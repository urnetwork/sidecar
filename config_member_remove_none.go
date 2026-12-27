//go:build ios_extension || sidecar_http

package sidecar

import "context"

// A process that asks nobody signs no change of the Team: neither the iPhone's extension nor the page's small part has
// a person at hand. See identity_role_change.go for the others.
func (self *sidecarAct) confirmTeam(ctx context.Context, check SidecarPresenceCheck) error {
	return ErrSidecarActPresence
}
