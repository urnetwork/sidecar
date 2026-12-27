//go:build (js || ios || android || sdk_mobile_bind) && !ios_extension && !sidecar_http

package sidecar

import "context"

// No mount here: the bundled git sets the branch back (evs_git_reset.go).
func (self *EvsRepo) resetOnMount(ctx context.Context, refName []byte) (bool, *EvsGitResetResult, error) {
	return false, nil, nil
}
