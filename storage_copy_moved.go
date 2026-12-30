//go:build !sidecar_http && !ios_extension

// A full copy after the network's storage went to our servers: nobody names it there, no pass brings it on, and nothing takes
// it over, so it would lie on its disk for good. It goes once two things say that all of it went along:
//
//	log      the network's log, which moved with the storage, holds the copy's end, and the copy was not ahead of its holder
//	holder   at that end and from it on the log names no other device for the storage than the one the copy is of. One that was
//	         named and stands behind the holder at that end counts too, since the end of the holder's own word alone gives it the
//	         storage. So what moved is the storage the copy is of, later than the copy, and the move held each of its objects to a
//	         proof before it counted
//
// Where another device had it, or this device no longer has the entries that would say so, or the copy's log doesn't read, the
// copy stays, and the page of the copies has its row (StorageCopyAhead). An island in use says nothing of the network's storage:
// this device may be one that was taken out of the network by mistake.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"google.golang.org/protobuf/proto"
)

// Whether the network's storage is on our servers, by the store this device uses for certain.
func (self *Sidecar) storageCopiesHosted() bool {
	inUse, initialized, provisional := self.storageJoinTracked()
	return initialized && !provisional && inUse.Mode == StorageModeHosted
}

// The keeper's look while the storage in use is no device's. Answers the wait before the next.
func (self *Sidecar) leaveMovedStorageCopy(ctx context.Context, state *ConfigState, record *storageCopiesRecord) time.Duration {
	copies, now := self.storageCopies(), self.clock.Now()
	settings := copies.settings
	if record.Own == nil || record.Take != nil && record.Take.Stage != storageTakeRefused || !self.storageCopiesHosted() {
		return settings.LookInterval
	}
	copies.stateLock.Lock()
	known := copies.own != nil
	copies.stateLock.Unlock()
	if known && now.Before(copies.dueTime()) {
		return min(copies.dueTime().Sub(now), settings.LookInterval)
	}
	copies.setDue(now.Add(settings.PassInterval), 0)
	answer, err := self.storageMovedWithCopy(ctx, state, record.Own)
	if err != nil {
		self.log.Infof("[storage]the full copy of the storage that moved waits: %s", err)
		return settings.LookInterval
	}
	if answer != nil {
		copies.setOwn(answer)
		self.StorageChanged()
		return settings.LookInterval
	}
	// the directory first: a kill part way leaves a copy whose record still says the same, or none
	if err := self.removeMovedStorageCopy(ctx, record.Own); err != nil {
		self.log.Infof("[storage]the full copy of the storage that moved is deleted later: %s", err)
		return settings.LookInterval
	}
	if err := self.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		if record.Take == nil || record.Take.Stage == storageTakeRefused {
			record.Own = nil
		}
		return nil
	}); err != nil {
		return settings.LookInterval
	}
	copies.setOwn(nil)
	self.StorageChanged()
	return settings.LookInterval
}

// Deletes this device's full copy of a storage that moved to our servers.
func (self *Sidecar) removeMovedStorageCopy(ctx context.Context, own *storageCopyOwn) error {
	component, identity := self.storageComponent(), self.currentIdentity()
	if component == nil || !component.holdsStores() || identity == nil {
		return errStorageNoEngines
	}
	storageFs, err := component.storesFs()
	if err != nil {
		return err
	}
	return removeStorageCopy(ctx, storageFs, StorageStoreDirectoryName(identity.NetworkId, own.Directory))
}

// nil where everything of own's copy went to our servers with the storage it is of (the file header), else what the page says of
// the copy.
func (self *Sidecar) storageMovedWithCopy(ctx context.Context, state *ConfigState, own *storageCopyOwn) (_ *storageCopyAnswer, movedErr error) {
	copied, err := self.openOwnStorageCopy(ctx, own)
	if err != nil {
		return nil, err
	}
	defer func() { movedErr = errors.Join(movedErr, copied.Close()) }()
	last, err := copied.state(ctx)
	answer, answerErr := self.readOwnStorageCopy(ctx, copied)
	if err = errors.Join(err, answerErr); err != nil {
		return nil, err
	}
	if last == nil {
		// never finished, so there was nothing here that anybody could have used
		return nil, nil
	}
	answer.State = StorageCopyAhead
	if last.Ahead || own.HolderId == nil || !storageJoinStateOf(state, StorageStoreRef{GenesisSha256: last.GenesisSha256}) || !state.OnChain(last.pin()) {
		return answer, nil
	}
	follower, identity := self.ConfigFollower(), self.currentIdentity()
	if follower == nil || follower.Client() == nil || identity == nil {
		return nil, ErrSidecarActNoAuthority
	}
	upload, err := follower.Client().ReseedUpload(identity.SidecarId, nil)
	if err != nil {
		return nil, err
	}
	entries, _, err := storageTakeEntries(state.NetworkId(), last.Tip.Version, upload.Entries)
	if err != nil {
		return nil, err
	}
	if uint64(len(entries)) < state.Pin().GetVersion()-last.Tip.Version ||
		slices.ContainsFunc(entries, func(body []byte) bool { return storageEntryNamesAnother(body, *own.HolderId) }) {
		return answer, nil
	}
	// another device can have been named before the copy's end already, where the copy's last pass read the log that names it
	holderId, err := storageEntriesHolder(state, upload.Entries, last.Tip.Version)
	if err != nil {
		return nil, err
	}
	if holderId == nil || storageHolderNow(state, *holderId) != storageHolderNow(state, *own.HolderId) {
		return answer, nil
	}
	another, err := copied.endNamesAnother(ctx, last, state, *own.HolderId)
	if err != nil {
		return nil, err
	}
	if another {
		return answer, nil
	}
	return nil, nil
}

// Whether the copy's own log, at the end that last has for it, names another device than holderId for the network's storage, be it
// behind holderId (ConfigState.otherStoreDesignations). state says which start of an enclave is the same holder. True also for a
// log that doesn't read as far as that end: it says nothing for the copy, which may hold what no store has any more.
func (self *storageCopy) endNamesAnother(ctx context.Context, last *storageCopyState, state *ConfigState, holderId Id) (bool, error) {
	cluster, err := self.backend.BlobStore().FirstCluster()
	if err != nil {
		return false, err
	}
	_, held, err := storageExportLog(ctx, last.NetworkId, cluster)
	if errors.Is(err, ErrStorageExportInvalid) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	// a taking over that was cut off may have left entries after that end
	end, err := held.StateAt(last.pin())
	if err != nil {
		return true, nil
	}
	return slices.ContainsFunc(end.otherStoreDesignations(holderId), func(named ConfigIndexer) bool {
		return storageHolderNow(state, named.SidecarId) != storageHolderNow(state, holderId)
	}), nil
}

// The device that had the network's storage at position through of the log of state, whose entries this device keeps are
// entries, in order, and none of which names another for it later on: the one that was named last until then, else the one
// that the storage's move to our servers names as its source. Nil where nothing kept here says it any more.
func storageEntriesHolder(state *ConfigState, entries [][]byte, through uint64) (*Id, error) {
	var named, source *Id
	for _, body := range entries {
		entry, err := parseConfigSequencerEntry(state.NetworkId(), body)
		if err != nil {
			return nil, err
		}
		designation, err := storageEntryDesignation(body)
		if err != nil {
			return nil, err
		}
		// the zero id, nobody's, for one that names no device
		subjectId, _ := IdFromBytes(designation.GetSidecarId())
		switch {
		case designation.GetStore():
			if entry.pin.GetVersion() <= through {
				named = &subjectId
			}
		case source == nil && designation.GetScope() == protocol.IndexerScope_INDEXER_SCOPE_HOSTED && designation.GetMerge() == nil:
			// the first: a later one's device brings a store of its own (config_indexer.go)
			source = &subjectId
		}
	}
	if named == nil && source == nil {
		if standing, stands := state.HostedStorageSource(); stands {
			source = &standing.SidecarId
		}
	}
	return cmp.Or(named, source), nil
}

// Whether body, one entry of a network's log, names another device than holderId for the network's storage.
func storageEntryNamesAnother(body []byte, holderId Id) bool {
	designation, err := storageEntryDesignation(body)
	return err != nil || designation.GetStore() && !bytes.Equal(designation.GetSidecarId(), holderId[:])
}

// The designation that body, one entry of a network's log, makes, nil for an entry that makes none or ends one.
func storageEntryDesignation(body []byte) (*protocol.IndexerSet, error) {
	entry, signed, designation := &bridge.AuthEntry{}, &bridge.Signed{}, &protocol.IndexerSet{}
	if err := proto.Unmarshal(body, entry); err != nil {
		return nil, err
	}
	if entry.GetKind() != bridge.AuthEntryKindStatement {
		return nil, nil
	}
	if err := proto.Unmarshal(entry.GetBody(), signed); err != nil {
		return nil, err
	}
	if bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_INDEXER_SET {
		return nil, nil
	}
	if err := proto.Unmarshal(signed.GetBody(), designation); err != nil {
		return nil, err
	}
	if designation.GetRetire() {
		return nil, nil
	}
	return designation, nil
}

// What this device says of its copy of a storage that is on our servers now, nil for none that stays.
func (self *Sidecar) movedStorageCopy() *storageCopyAnswer {
	if !self.storageCopiesHosted() {
		return nil
	}
	copies := self.storageCopies()
	copies.stateLock.Lock()
	defer copies.stateLock.Unlock()
	if copies.own == nil || copies.own.State != StorageCopyAhead {
		return nil
	}
	return copies.own
}

// Whether what moved to our servers says enough that this device's copy may be deleted.
func (self *Sidecar) mayDeleteMovedStorageCopy(thisId Id) bool {
	record, err := self.storageCopiesRecord()
	return err == nil && self.mayDeleteStorageCopy(record, thisId)
}

// The page's one row while the network's storage is on our servers: the copy that stays on this device.
func (self *Sidecar) fillMovedStorageCopy(page *StorageCopies, thisId Id) {
	answer := self.movedStorageCopy()
	if answer == nil {
		return
	}
	name := self.storageHolderName(thisId)
	page.Offered, page.HolderKind, page.HolderName = true, StorageHolderHosted, "URnetwork"
	page.Copies = append(page.Copies, &StorageCopy{
		SidecarId: thisId, Name: name, ThisDevice: true, Kind: StorageHolderDevice, State: answer.State,
		ByteCount: answer.ByteCount, DoneByteCount: answer.DoneByteCount, RepoCount: answer.RepoCount,
		CurrentAtMs: answer.CurrentAtMs, CheckedAtMs: answer.CheckedAtMs, HeardAtMs: self.clock.Now().UnixMilli(),
		CanDelete: self.mayDeleteMovedStorageCopy(thisId),
	})
}
