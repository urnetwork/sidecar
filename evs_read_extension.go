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

// The forwarding role shows a person nothing, so its client answers no look (evs_look.go).
type evsLooks struct{}

// The extension's client holds no looks.
func newEvsLooks(client *EvsClient) *evsLooks {
	return nil
}

// No look runs here, so there is nothing to end.
func (self *evsLooks) end() {}

// The extension reads no erasures.
type evsReadErasures func()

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

// Nor over a version a re-seed brought back without its content.
func (self *EvsRepo) lackingBaseFields(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath, fresh *protocol.EvsSealedFields) (*protocol.EvsSealedFields, error) {
	return nil, ErrEvsContentLost
}

// The forwarding role moves no repo.
func (self *EvsRepo) takeMovedLosses(ctx context.Context, entry *EvsMovedFiled, reply *protocol.EvsPushReply) error {
	return nil
}
