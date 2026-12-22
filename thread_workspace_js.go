//go:build !ios_extension && !sidecar_http && js

package sidecar

import "context"

// This device has no bundled Git tool or authenticated workspace client to publish a member branch.
func (self *harnessThreads) memberAccess(ctx context.Context, v *ThreadVersion) (*GitEvsArgs, Id, error) {
	return nil, Id{}, ErrSidecarApprovalAuthority
}
