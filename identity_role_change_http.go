//go:build sidecar_http || ios_extension

package sidecar

import "context"

// These builds have no presence key to ask, so an act that needs one is refused.
func (self *Sidecar) confirmTeamAct(ctx context.Context, countersigned []byte) error {
	return ErrSidecarActPresence
}
