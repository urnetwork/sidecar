//go:build !sidecar_http && !sidecar_page && !ios_extension

// The move down of a network whose plan no longer keeps a hosted store (§7.9's downgrade row; §11.13.1's downgrade
// row; D-EVS-80), proposed so the bar shows it on the device that can run it:
//
//	propose   at each limits answer: the tier names the store this device holds, its own island or the network's where
//	          the log designates it, its clients still use the hosted store, and it is an Owner's device that can hold
//	          a store. Nothing moves until the person starts it, on the device whose store the network's becomes
//	reason    lapse where api names a lapse's grace, downgrade for a chosen end, a change to a plan that keeps its
//	          store local, and hosted copies kept on credits
//	withdraw  a tier that names the hosted store again takes the pending proposal back
//
// With no store indexer each of the Owner's devices proposes its own island, and the one the person starts on becomes
// the holder: the move's claim on the config repo stops the others (storage_migrate_whole_down.go).

package sidecar

import (
	"bytes"
	"context"
)

// Records the move down where one is due (the file header). Nil with no error for none.
func (self *Sidecar) proposeStoreDowngrade(ctx context.Context, engine *StorageMigrationEngine, identity *SidecarIdentity, current StorageStoreRef, inUse StorageStoreRef, initialized bool, state *ConfigState) (*SidecarMigration, error) {
	component := self.storageComponent()
	if component == nil || !component.holdsStores() || !self.storageGraceOwnerDevice() {
		return nil, nil
	}
	proposal := storageMoveDowngradeProposal(identity.SidecarId, current, inUse, initialized, state)
	if proposal == nil || self.storageMovesDownTo(current) != nil {
		return nil, nil
	}
	if limits, ok := self.StorageLimits(); ok && limits != nil && limits.GraceKind == StorageGraceKindLapse {
		proposal.Reason = SidecarMigrationLapse
	}
	recorded, err := engine.List()
	if err != nil {
		return nil, err
	}
	for _, migration := range recorded {
		// a grace's kind can change while the same move waits or runs
		if migration.Whole && migration.State != SidecarMigrationDone && storageMoveSameRef(migration.Source, proposal.Source) &&
			(migration.Reason == SidecarMigrationDowngrade || migration.Reason == SidecarMigrationLapse) {
			return migration, nil
		}
	}
	repos, err := storageMigrationWholeReposFrom(state, identity.SidecarId, self.clock.Now())
	if err != nil {
		return nil, err
	}
	proposal.Repos, proposal.Count = repos, self.EvsClient() != nil
	return storageMoveProposeOnce(ctx, engine, proposal, true)
}

// The move down's proposal: the hosted store this device's clients use, whose verified log state is, whole into
// current, the store thisId holds. Nil where it does not hold.
func storageMoveDowngradeProposal(thisId Id, current StorageStoreRef, inUse StorageStoreRef, initialized bool, state *ConfigState) *StorageMigrationProposal {
	if state == nil || !initialized || !storageRefHosted(inUse) || storageRefHosted(current) || current.HolderId == nil ||
		*current.HolderId != thisId || !storageJoinStateOf(state, inUse) {
		return nil
	}
	destination := current.clone()
	destination.GenesisSha256 = bytes.Clone(state.genesisChain[:])
	return &StorageMigrationProposal{
		Reason:       SidecarMigrationDowngrade,
		Source:       StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: bytes.Clone(state.genesisChain[:])},
		Destinations: []StorageStoreRef{destination},
	}
}
