//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"net/http"
)

// The test transport carries the remote holder's identity as an evs/store stream would.
type evsQueuedGitTestHolder struct {
	http.RoundTripper
	holderId Id
	genesis  [32]byte
}

func (self *evsQueuedGitTestHolder) HintHolderId() Id {
	return self.holderId
}

func (self *evsQueuedGitTestHolder) StorageGenesisSha256() [32]byte {
	return self.genesis
}

// Cache reads refer to the same store as queued writes.
func (self *evsQueuedGitTestHolder) HintStoreGenesis() [32]byte {
	return self.StorageGenesisSha256()
}

func (self *evsQueuedGitTestHolder) FeedHints(context.Context, *PushHolderLane, func()) (func(), error) {
	return func() {}, nil
}
