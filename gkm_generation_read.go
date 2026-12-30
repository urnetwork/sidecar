//go:build !ios_extension

// A whole read of a repo's generations at gkm (DESIGN-DETAILS 12.2.3's writer's half, QD-761), for the one caller that
// concludes something from a generation gkm does not name: the bridge ledger's fold, which freezes void a body sealed
// above every generation the config repo's group formed. A sync alone does not say so much. It ends at its page
// maximum, goes on in the group this device pinned where a re-formed one does not check, and answers nil for a repo it
// holds nothing of. So the read counts as whole only where, after a sync without a failure,
//
//	group     the repo's newest GroupForm at gkm names the group this device's pins name
//	end       gkm lists nothing past the newest generation this device's keychain holds
//	pin       that generation is the one the generation pin names
//
// and whatever cannot be shown leaves the read short, which voids nothing: the fold waits for a later plan's.

package sidecar

import (
	"bytes"
	"context"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A key client that reads a repo's generation listing at gkm to its end: GkmGroupClient, and a host's key client over
// one. A config follower whose key client is none folds no body void as unformed.
type GkmGenerationReader interface {
	// One read of repoId's listing, asked of gkm now and never answered from an earlier one. It syncs the repo, so it
	// takes the group's flow and must not be called with a lock a flow waits on, the config log's among them.
	ReadGenerations(ctx context.Context, repoId Id) *BridgeGenerationRead
}

var _ GkmGenerationReader = (*GkmGroupClient)(nil)

// See GkmGenerationReader and the file header.
func (self *GkmGroupClient) ReadGenerations(ctx context.Context, repoId Id) *BridgeGenerationRead {
	if err := self.SyncRepo(ctx, repoId); err != nil {
		return &BridgeGenerationRead{Err: err}
	}
	read, err := self.readGenerationsEnd(ctx, repoId)
	if err != nil {
		return &BridgeGenerationRead{Err: err}
	}
	return read
}

// What the listing's end and the pins say after a sync.
func (self *GkmGroupClient) readGenerationsEnd(ctx context.Context, repoId Id) (*BridgeGenerationRead, error) {
	pins, err := self.repoPins(repoId)
	if err != nil {
		return nil, err
	}
	top, err := self.newestHeldGeneration(repoId)
	if err != nil {
		return nil, err
	}
	record, err := self.syncRecord(repoId)
	if err != nil {
		return nil, err
	}
	newest := top.generation.Rotate.GetGeneration()
	read := &BridgeGenerationRead{Newest: newest, Forked: record.generationFork}
	if pins.generation != newest {
		// a generation held that the pin does not name yet, or the other way: a flow between the two writes
		return read, nil
	}
	signedForm, err := self.serviceForm(ctx, repoId, Id{})
	if err != nil {
		return nil, err
	}
	form := &protocol.GroupForm{}
	if err := proto.Unmarshal(signedForm.GetBody(), form); err != nil {
		return nil, fmt.Errorf("%w: a GroupForm", ErrGkmReplyInvalid)
	}
	if !bytes.Equal(form.GetGroupId(), pins.groupId.Bytes()) {
		// a re-formed group this device has not followed, whose ladder may hold more than the one it left
		return read, nil
	}
	page, err := self.generationPage(ctx, repoId, pins.groupId, newest)
	if err != nil {
		return nil, err
	}
	read.Whole = len(page.GetGenerations()) == 0
	return read, nil
}
