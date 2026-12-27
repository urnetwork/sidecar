//go:build sidecar_http && !ios_extension

package sidecar

import "context"

// This leg builds no git (evs_git_write_at_tip_http.go), so a git branch is bound by the next push on it.
func (self *EvsRepo) pinPushBundled(ctx context.Context, refId Id, refName []byte) (*EvsPinPushResult, error) {
	return nil, ErrEvsPinPushNoMount
}
