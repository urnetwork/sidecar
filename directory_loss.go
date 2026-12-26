// The directory's copy past a loss (§11.13's re-seed row, §11.13.1's older row; RECORD.md section 5.5's cut row): a
// directory whose store came back shorter than this copy read it, after a site loss or the import of an older export.
//
//	taken   a loss of any of the directory's refs that its evs binding took under a statement a repo admin signed
//	        (DirectoryLossCards), and that this copy has not gone on from, by its ref and incident: the copy is deleted,
//	        the cards ref's files and the reader's pins included, and the directory is read again from its start, so what
//	        is lost shows no more. A directory is small, and such a loss rare
//	once    the copy keeps the losses it went on from in its state, written once it is empty, so a stop between the two
//	        finds an empty copy, which any loss leaves as it is
//	asked   before a sync reads, once the cards ref is read, which settles an import of the whole directory, after a sync
//	        that failed, and before a stream listed below what the copy holds alarms: the binding then looks at that
//	        stream's head first, which takes a re-seed of that ref alone. With no loss it alarms as ever, and so it does
//	        where evs refuses the look, which explains nothing. A look evs could not answer for now fails the sync, and
//	        alarms where the next sync's fails too, so no stream wound back stays unsaid for as long as evs answers so.
//	        A sync that alarmed over a failed look goes on with the other streams, and the next looks again
//	reader  the directory's reader has the losses the copy went on from, and the binding's word on any other, for the
//	        gaps they left in its writers' chains (record_reader_loss.go)
//	view    a phone's view reads a copy of its own from the start each time it opens, by its phone's binding. While it is
//	        open it goes on past a loss, looks at a stream listed below what it holds, and alarms, as a sync does

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// DirectoryCards that say what the directory's refs lost. Optional: over a binding without it a stream below what the
// copy holds is one wound back, whatever evs says of it.
type DirectoryLossCards interface {
	RecordLosses
	// Looks at the head of each writer's stream, which takes a loss evs has a statement of; no error for a head below
	// this device's pin that none explains, which evs's reader alarms.
	LookStreams(ctx context.Context, repoId Id, writerSidecarIds []Id) error
}

// The sync stopped part way, its copy emptied: the directory is to be read again from its start.
var errDirectoryLossTaken = errors.New("directory: it came back shorter under a signed statement")

// syncFrom, and once more from the start where the directory came back shorter than the copy holds.
func (self *DirectoryClient) syncPastLosses(ctx context.Context, cards DirectoryCards, directoryId Id) error {
	if _, err := self.takeLosses(ctx, cards, directoryId); err != nil {
		return err
	}
	err := self.syncFrom(ctx, cards, directoryId)
	if err == nil {
		return nil
	}
	if !errors.Is(err, errDirectoryLossTaken) {
		if taken, lossErr := self.takeLosses(ctx, cards, directoryId); lossErr != nil || !taken {
			return err
		}
	}
	return self.syncFrom(ctx, cards, directoryId)
}

// Whether evs answered a look with a refusal of it, rather than with a wait, with something else or not at all.
func directoryLookRefused(err error) bool {
	code, ok := RecordStreamRefusalCode(err)
	return ok && (!EvsRefusalRefusesNothing(code) || code == protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
}

// Looks at the streams of woundIds, each listed below what the copy holds, for a loss that explains it (the file header's
// asked row). False where a look failed and is to be made again at the next sync, the streams no loss explains alarming
// meanwhile; an error where the sync ends instead. The caller holds syncLock.
func (self *DirectoryClient) lookAtWound(ctx context.Context, cards DirectoryCards, directoryId Id, woundIds []Id) (bool, error) {
	failedBefore := self.lookFailed
	self.lookFailed = false
	binding, ok := cards.(DirectoryLossCards)
	if !ok {
		return true, nil
	}
	looked := true
	for _, writerId := range woundIds {
		err := binding.LookStreams(ctx, directoryId, []Id{writerId})
		if err == nil {
			continue
		}
		if ctx.Err() != nil {
			self.lookFailed = failedBefore
			return false, err
		}
		if !directoryLookRefused(err) {
			self.lookFailed = true
			if !failedBefore {
				return false, err
			}
		}
		looked = false
		self.log.Warningf("[directory]%s lists less of a stream than this device had read, and gave no look at it: %v", recordChainIdText(directoryId), err)
	}
	return looked, nil
}

// The losses this copy went on from and those cards names now, and whether one of these is new to it.
func (self *DirectoryClient) lossesNow(ctx context.Context, cards DirectoryCards, directoryId Id) ([]*DirectoryStoreLoss, bool, error) {
	binding, ok := cards.(DirectoryLossCards)
	if !ok {
		return nil, false, nil
	}
	losses, err := binding.StreamLosses(ctx, directoryId)
	if err != nil {
		return nil, false, err
	}
	held := self.store.State().Losses
	heldCount := len(held)
	for _, loss := range losses {
		if !slices.ContainsFunc(held, func(one *DirectoryStoreLoss) bool {
			return one.RefId == loss.RefId && bytes.Equal(one.IncidentId, loss.IncidentId)
		}) {
			held = append(held, &DirectoryStoreLoss{RefId: loss.RefId, IncidentId: bytes.Clone(loss.IncidentId), Version: loss.Version})
		}
	}
	return held, heldCount < len(held), nil
}

// Takes what cards says the directory lost since this copy last asked. True where the copy held anything, which is then
// deleted. The caller holds syncLock.
func (self *DirectoryClient) takeLosses(ctx context.Context, cards DirectoryCards, directoryId Id) (bool, error) {
	held, lost, err := self.lossesNow(ctx, cards, directoryId)
	if err != nil || !lost {
		return false, err
	}
	state := self.store.State()
	empty := state.CardsVersion == 0 && state.ErasureVersion == 0 && len(state.StreamVersions) == 0
	if !empty {
		if err := self.dropCopy(); err != nil {
			return false, err
		}
		if err := self.store.Load(directoryId); err != nil {
			return false, err
		}
	}
	if err := self.store.NoteLosses(held); err != nil {
		return false, err
	}
	if empty {
		return false, nil
	}
	self.log.Warningf("[directory]%s came back shorter than this device had read it, under a statement its admin signed, and is read again", recordChainIdText(directoryId))
	return true, nil
}

// The binding the reader asks of a gap: this client's, or a view's phone's.
func (self *DirectoryClient) readerLossCards() DirectoryCards {
	if self.lossCards != nil {
		return self.lossCards()
	}
	return self.boundCards()
}

// The reader's losses: those this copy went on from.
func (self directoryReaderStreams) StreamLosses(ctx context.Context, repoId Id) ([]*RecordStreamLoss, error) {
	losses := []*RecordStreamLoss{}
	for _, loss := range self.store.State().Losses {
		losses = append(losses, &RecordStreamLoss{RefId: loss.RefId, IncidentId: loss.IncidentId, Version: loss.Version})
	}
	return losses, nil
}

// The binding's word, for a copy whose streams state no ref.
func (self directoryReaderStreams) StreamRefId(ctx context.Context, repoId Id, streamId Id) (Id, bool, error) {
	if binding, ok := self.client.readerLossCards().(DirectoryLossCards); ok {
		return binding.StreamRefId(ctx, repoId, streamId)
	}
	return Id{}, false, nil
}

// The binding's word.
func (self directoryReaderStreams) StreamCuts(ctx context.Context, repoId Id, refIds []Id) ([]*RecordStreamLoss, error) {
	if binding, ok := self.client.readerLossCards().(DirectoryLossCards); ok {
		return binding.StreamCuts(ctx, repoId, refIds)
	}
	return nil, nil
}
