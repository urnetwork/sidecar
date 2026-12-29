//go:build !ios_extension && !sidecar_http && js

package sidecar

import "context"

// This device has no bundled Git tool or authenticated workspace client to publish a member branch.
func (self *harnessThreads) memberAccess(ctx context.Context, v *ThreadVersion) (*GitEvsArgs, Id, error) {
	return nil, Id{}, ErrSidecarApprovalAuthority
}

// See memberAccess: a page merges no branch of an enclave either.
func (self *harnessThreads) containerAccess(ctx context.Context, holder Id, address string) (*GitEvsArgs, Id, error) {
	return nil, Id{}, ErrSidecarApprovalAuthority
}

// See memberAccess: nor one in an agent's workspace, which has no folder.
func (self *harnessThreads) folderAccess(ctx context.Context, remote *GitRemoteUrl) (*GitEvsArgs, Id, error) {
	return nil, Id{}, ErrSidecarApprovalAuthority
}
