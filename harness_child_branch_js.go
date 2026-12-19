//go:build !ios_extension && !sidecar_http && js

// A page worktree lives in memory. Native child checkouts and their
// automatic publication require the host workspace.

package sidecar

import "context"

// A browser does not copy a host checkout into a writer's workspace.
func (self *harnessAgent) copyParentBranches(ctx context.Context, parent *harnessAgent) error {
	return nil
}

// No child branch was assigned for automatic publication.
func (self *harnessAgent) publishBranches(ctx context.Context) []harnessChildReport {
	return nil
}

// A page cannot own an automatically published child checkout. If an
// inconsistent tip reaches the outcome job, never consult another tree.
func (self *harnessAgent) openChildMergeSource(_ string) (GitFileSystem, func() error, error) {
	return nil, nil, ErrHarnessToolOff
}
