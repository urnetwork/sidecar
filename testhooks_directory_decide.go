//go:build sidecar_testhooks && !ios_extension

package sidecar

import (
	"context"
)

// Whether each of a person's asks syncs the directory first, as it does over the composition of a host that runs no sync
// loop: a test of a caller then sees, in what it bound as the directory's evs, the context of the ask.
func (self *DirectoryClient) SetSyncOnAskForTest(on bool) {
	self.setSyncOnAsk(on)
}

// The presence check the statements of the decision ctx belongs to are signed under, nil for none.
func DirectoryDecideCheckForTest(ctx context.Context) SidecarPresenceCheck {
	return directoryDecideCheckOf(ctx)
}
