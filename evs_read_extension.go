//go:build ios_extension

// The forwarding role reads the config repo. It keeps no search observations and never plans an EVS write.

package sidecar

import (
	"context"
	"io"

	"github.com/urnetwork/sidecar/protocol"
)

// The forwarding client leaves its segment cache pointer nil. Reading the
// config repo needs no segment retention or eviction.
type evsClientSegmentCache struct{}

// The extension never opens mailbox content.
func (self *EvsRepo) checkMailRead(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath, content *Blob) error {
	return nil
}

// A config read retains no file names for local search.
func (self *EvsRepo) searchReadObserver(args *EvsReadArgs) func(*EvsFileInfo) {
	return nil
}

// The forwarding role shows no search hit, so none of its reads opens one.
func (self *EvsRepo) searchOpenedReader(refId Id, args *EvsReadArgs, out io.Writer) (io.Writer, func(*EvsFileInfo)) {
	return out, nil
}

// The forwarding role reads no erasure ref and cannot authorize a checkpoint over a destroyed key.
func (self *EvsRepo) erasedBaseFields(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath) (*protocol.EvsSealedFields, error) {
	return nil, ErrEvsErased
}
