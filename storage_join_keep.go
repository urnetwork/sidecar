//go:build !sidecar_http && !ios_extension

// A device stays with its own store while what it holds can't follow it into its network's (decision 1460), and goes on
// showing everything that was saved on it:
//
//	holds   anything that was ever saved in the island: a ref in any of its repos, an entry of this device's record or
//	        a push that still waits. A device that was only set up holds nothing, and joins. What can't be read counts
//	        as held
//	asked   at each list that verified a store, and once more when the join has retired this device's clients: a last
//	        write that landed meanwhile takes them back to the island (storage_join_transition.go)
//	ends    where the migration engine has a merge to give (StorageMigrationEngineArgs.MergeAccess): the join then
//	        records the island's move as storage_migrate_designate.go says
//
// How the device came to be let in makes no difference: neither a pairing nor a compared number brings its files over.
//
// The storage's status says so (SidecarStorageState.Apart), as it does of a device that would have to compare a number
// first, and of one whose storage isn't in the hosted store that its network uses (storage_upgrade_second.go).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
)

// What this device stores can't follow it into the store that it was joining.
var errStorageJoinKeepsOwn = errors.New("storage join: what this device stores can't follow it")

// Whether an island's content can be brought into a store with a log of its own.
func (self *StorageMigrationEngine) bringsIslands() bool {
	return self != nil && self.args.MergeAccess != nil
}

// This device's island in use, by its Genesis; nil where it uses none, or where nobody began a log in it. An error where
// it holds one that can't be read now.
func (self *Sidecar) storageJoinOwnSource(ctx context.Context) (*StorageStoreRef, error) {
	if self.currentIdentity() == nil || !self.storageJoinHoldsIsland() {
		return nil, nil
	}
	inUse, initialized := self.storageJoinInUse()
	if !initialized {
		inUse = self.currentStoreRef()
	}
	source := inUse.clone()
	if genesis, state := self.storageJoinOwnStore(); state != nil {
		source.GenesisSha256 = genesis
		return &source, nil
	}
	component := self.storageComponent()
	if component == nil || !component.holdsStores() {
		// a program without the storage engines never kept an island
		return nil, nil
	}
	service := component.held()
	if service == nil {
		return nil, ErrStorageStoreUnreachable
	}
	genesis, _, begun, err := storageOwnGenesis(ctx, service)
	if err != nil {
		return nil, err
	}
	if !begun {
		return nil, nil
	}
	source.GenesisSha256 = genesis[:]
	return &source, nil
}

// Whether this device stays with its own store rather than join one of genesisSha256, for one list. What the island holds
// is read once, and only for a store of another Genesis: its own log's holds all of it already.
func (self *Sidecar) storageJoinKeepsOwn(ctx context.Context) func(genesisSha256 []byte) bool {
	source := sync.OnceValues(func() (*StorageStoreRef, error) { return self.storageJoinOwnSource(ctx) })
	holds := sync.OnceValue(func() bool {
		island, err := source()
		identity := self.currentIdentity()
		return err != nil || island != nil && identity != nil && self.islandHoldsSomething(ctx, *island, identity.SidecarId)
	})
	return func(genesisSha256 []byte) bool {
		if self.StorageMigrations().bringsIslands() {
			return false
		}
		island, err := source()
		if err == nil && (island == nil || bytes.Equal(island.GenesisSha256, genesisSha256)) {
			return false
		}
		return holds()
	}
}

// Whether anything was saved in the island source, or still waits to be. One that doesn't answer may hold something.
func (self *Sidecar) islandHoldsSomething(ctx context.Context, source StorageStoreRef, sidecarId Id) bool {
	if 0 < self.StorageStatus().Queued {
		return true
	}
	read := self.storageJoin().islandRepos
	if read == nil {
		read = self.closedIslandRepos
	}
	repos, empty, err := read(ctx, source, sidecarId)
	if err != nil {
		if ctx.Err() == nil {
			self.log.Infof("[storage]this device's own store did not say what it holds: %s", err)
		}
		return true
	}
	return !empty || self.recordWroteTo(repos)
}

// What this device's join asks once its clients are retired: its island, where that can't follow; nil where it holds none
// or is of the joined store's own log. An error until the store in use is kept with that island's Genesis, which its
// follower does as it stands: without it the clients couldn't go back.
func (self *Sidecar) storageJoinLeaves(ctx context.Context, genesisSha256 []byte) (*StorageMigrationProposal, error) {
	source, err := self.storageJoinOwnSource(ctx)
	if err != nil || source == nil || bytes.Equal(source.GenesisSha256, genesisSha256) {
		return nil, err
	}
	if inUse, initialized := self.storageJoinInUse(); !initialized || !inUse.Equal(*source) {
		return nil, fmt.Errorf("%w: this device's own log doesn't stand yet", ErrStorageStoreUnreachable)
	}
	return &StorageMigrationProposal{Source: *source}, nil
}

// Why this device goes on with its own store beside its network's, or with what it has of a lost holder's
// (SidecarStorageState.Apart).
func (self *Sidecar) storageApart() string {
	if inUse, network := self.storageCopiesOf(); network {
		copies, identity := self.storageCopies(), self.currentIdentity()
		if identity != nil && *inUse.HolderId == identity.SidecarId && self.out() {
			return StorageApartSignedOut
		}
		copies.stateLock.Lock()
		further := copies.further
		copies.stateLock.Unlock()
		if _, silentFor := self.silentNetworkStore(); further && silentFor != nil {
			return StorageApartFurther
		}
	}
	if component := self.storageComponent(); component != nil && component.merge.apart.Load() && self.StorageMode() == StorageModeHosted {
		return StorageApartKeeps
	}
	join := self.storageJoin()
	join.stateLock.Lock()
	defer join.stateLock.Unlock()
	if join.joined != nil || join.tier != storageTierCommunity {
		return ""
	}
	apart := ""
	for _, candidate := range join.candidates {
		switch {
		case !candidate.Verified || candidate.Declined:
		case candidate.KeepsOwn:
			return StorageApartKeeps
		case !candidate.Confirmed:
			apart = StorageApartOutside
		}
	}
	return apart
}

// Raises the storage's event where Apart is another than it told last.
func (self *Sidecar) tellStorageApart() {
	apart := self.storageApart()
	join := self.storageJoin()
	told := func() bool {
		join.stateLock.Lock()
		defer join.stateLock.Unlock()
		same := join.apartTold == apart
		join.apartTold = apart
		return same
	}()
	if !told {
		self.StorageChanged()
	}
}
