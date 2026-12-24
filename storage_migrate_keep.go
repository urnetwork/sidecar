//go:build !ios_extension && !sidecar_http

// The network's store back into one device's island (§11.13.1's move row; owner decision 816; QD-1682): the store
// indexer's removal, which the person asks for on the computer that will keep the store.
//
//	propose  ProposeStoreRemoval records it on that computer, pending, so nothing is signed or moved before the person
//	         read what moves, what each other device keeps and loses, and what stays readable (StoreRemovalNotice)
//	move     its start has the network's log name this device the store indexer, where it names another, and then the
//	         store comes here whole as any store does (storage_migrate_whole_across.go), nothing at the old holder freed
//	         before this device checked every object. Where this device holds it already nothing moves
//	keep     the last step, this device's own once it holds everything: it leaves every other device on an island of its
//	         own (SidecarRevoke, reason unpaired), whose keys rotate as any removed device's do, and only then retires
//	         its designation, and its clients use the store as its island. So at every instant before, the log names one
//	         store that every device can reach, and no device is left with a store it can't write and can't leave
//	others   each other device, once it verified the revocation, begins an island of its own (storage_leave.go)
//	give up  a store indexer's designation made since the proposal, by any device that may, takes the removal back:
//	         before the log came here the move is as it was before its start, after it the store stays here as the
//	         network's, an ordinary move that goes on
//	refused  before anything is recorded: on an app or browser, under a plan, by a device that is no Owner's own, while
//	         a server or an agent's enclave stands, which can have no island, and where the network's rules want more
//	         than this device's signature to remove another
//
// The device's own part, what each step signs and judges, is storage_migrate_keep_access.go's.

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// What a store removal needs beside the whole move.
type StorageMigrationRemoval struct {
	// Has the network's log name destination's holder, this device, its store indexer, once, and answers the position of
	// that designation: namedAt again while it stands, 0 for one not named by this removal yet.
	// errStorageRemovalGivenUp where a person named this device again since.
	Name func(ctx context.Context, destination StorageStoreRef, namedAt uint64) (uint64, error)
	// Leaves every other device, retires the designation and has this device's clients use the store as its island, from
	// any point it stopped at. errStorageRemovalGivenUp where another designation than namedAt's stands.
	Keep func(ctx context.Context, destination StorageStoreRef, namedAt uint64) error
}

// A store indexer was designated since the removal's own designation: the store stays the network's.
var errStorageRemovalGivenUp = errors.New("storage: the network names a device to hold its storage again")

// A copy.
func cloneStorageMigrationLeaves(leaves []*SidecarMigrationLeave) []*SidecarMigrationLeave {
	var copied []*SidecarMigrationLeave
	for _, leave := range leaves {
		one := *leave
		copied = append(copied, &one)
	}
	return copied
}

// Whether migration takes the network's store back into one device's island.
func (self *SidecarMigration) removesStore() bool {
	return self.Whole && self.Reason == SidecarMigrationStoreRemoved
}

// Whether that device holds the network's store already, so the removal moves nothing.
func (self *SidecarMigration) removesStoreHere() bool {
	return self.removesStore() && len(self.Destinations) == 1 && self.Source.Mode == StorageModeNetwork &&
		storageMigrateHolder(self.Source) != (Id{}) && storageMigrateHolder(self.Source) == storageMigrateHolder(self.Destinations[0])
}

// The store a whole move arrives as: a removal's stands at its device as the network's until the last step.
func (self *SidecarMigration) removalArrival(destination StorageStoreRef) StorageStoreRef {
	arrival := destination.clone()
	if self.removesStore() && arrival.Mode == StorageModeIsland {
		arrival.Mode = StorageModeNetwork
	}
	return arrival
}

// Has the log name this device before anything moves, and keeps where it did. A removal given up meanwhile goes on as the
// move it became.
func (self *StorageMigrationEngine) nameRemoval(ctx context.Context, migration *SidecarMigration) error {
	if self.args.Removal == nil {
		return errStorageMigrateWholeIncomplete
	}
	namedAt, err := self.args.Removal.Name(ctx, *migration.Destination, migration.StoreNamedAt)
	if errors.Is(err, errStorageRemovalGivenUp) {
		migration.becomeMove()
		return self.save(migration)
	}
	if err != nil || namedAt == migration.StoreNamedAt {
		return err
	}
	migration.StoreNamedAt = namedAt
	return self.save(migration)
}

// The removal's last step. One given up once the store stands here ends as the move it became.
func (self *storageMigrationRun) keepRemoval(ctx context.Context) error {
	migration := self.migration
	if self.engine.args.Removal == nil {
		return errStorageMigrateWholeIncomplete
	}
	if err := self.barrier(ctx, StorageMigrateBarrierKeep, Id{}); err != nil {
		return err
	}
	err := self.engine.args.Removal.Keep(ctx, *migration.Destination, migration.StoreNamedAt)
	if errors.Is(err, errStorageRemovalGivenUp) {
		migration.becomeMove()
		return nil
	}
	if err != nil && ctx.Err() == nil {
		// nothing is undone: every device left has a store of its own, every other still has this one
		return errors.Join(errStorageMigrateRetryPending, err)
	}
	return err
}

// Whether a person named the device this removal keeps the store at again, at that place in the log, since the removal
// named it itself.
func (self *SidecarMigration) namedAgain(at uint64) bool {
	return self.removesStore() && self.StoreNamedAt != 0 && self.StoreNamedAt != at
}

// The removal given up: the network's store stays the network's at the device it came to.
func (self *SidecarMigration) becomeMove() {
	self.Reason = SidecarMigrationStoreMoved
	for i := range self.Destinations {
		self.Destinations[i].Mode = StorageModeNetwork
	}
	self.Leaves, self.StoreProposedAt, self.StoreNamedAt = nil, 0, 0
}

// What a store removal does, in the words every surface shows before its start (DESIGN-UI ST15): what moves and where,
// what each other device keeps and loses, and what stays readable. Nil for any other migration, and for one that ended.
func StoreRemovalNotice(migration *SidecarMigration) []string {
	if migration == nil || !migration.removesStore() || migration.State == SidecarMigrationDone || len(migration.Destinations) != 1 {
		return nil
	}
	keeper := storageRemovalName(migration.Destinations[0].Name, "this device")
	lines := []string{}
	if migration.removesStoreHere() {
		lines = append(lines, fmt.Sprintf("The network's storage stays on %s and becomes that device's own: nothing moves.", keeper))
	} else {
		lines = append(lines, fmt.Sprintf("The network's storage moves from %s to %s and becomes that device's own. The old store stays until %s has checked every object.",
			storageRemovalName(migration.Source.Name, "the device that holds it"), keeper, keeper))
	}
	for _, leave := range migration.Leaves {
		lines = append(lines, fmt.Sprintf("%s keeps its own storage again: it keeps the files in its folders and starts from the changes it holds waiting, git commits among them. "+
			"Mail and record entries it could not send by then stay on it alone, to read and to export. "+
			"It no longer reads or writes what %s holds, until both sides compare the numbers and pair again.",
			storageRemovalName(leave.Name, "A device with no name"), keeper))
	}
	return append(lines, fmt.Sprintf("Everything stored so far stays readable on %s. Until the move is finished every device goes on with the storage it has.", keeper))
}

// A device's name, or how the notice says it without one.
func storageRemovalName(name string, unnamed string) string {
	if name == "" {
		return unnamed
	}
	return name
}
