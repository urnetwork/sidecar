//go:build !ios_extension && sidecar_http

package sidecar

import "context"

// This build has no presence key to ask, so an act that needs one is refused.
func (self *Sidecar) confirmTeamAct(ctx context.Context, countersigned []byte) error {
	return ErrSidecarActPresence
}
