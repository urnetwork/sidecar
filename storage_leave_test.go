//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// The island a device begins once a store left it (storage_leave.go).

import (
	"bytes"
	"net/http"
	"testing"
)

// What a device had not merged into the store that left it goes into the island it begins, from the start and asked
// again: every repo its old island still has, one the person left there and one half copied included, and none that is
// in the store left. A merge that is over, one into another store and a whole move stay as they are.
func TestAnUnfinishedMergeGoesIntoTheIslandOfALeftDevice(t *testing.T) {
	engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{Store: newTestMemoryStore(), Client: storageMergeTestNoClient})
	if err != nil {
		t.Fatal(err)
	}
	phoneId, laptopId := NewId(), NewId()
	oldGenesis, leftGenesis := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	otherGenesis, ownGenesis := bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	island := StorageStoreRef{Mode: StorageModeIsland, HolderId: &phoneId, GenesisSha256: ownGenesis}
	record := func(genesis []byte, state SidecarMigrationState, steps ...SidecarMigrationStep) *SidecarMigration {
		t.Helper()
		proposal := &StorageMigrationProposal{
			MigrationId: NewId(), Reason: SidecarMigrationDesignated,
			Source:       StorageStoreRef{Mode: StorageModeIsland, HolderId: &phoneId, GenesisSha256: oldGenesis},
			Destinations: []StorageStoreRef{{Mode: StorageModeNetwork, HolderId: &laptopId, GenesisSha256: genesis}},
		}
		for range steps {
			proposal.Repos = append(proposal.Repos, &SidecarMigrationRepo{RepoId: NewId(), Admin: true, ByteCount: 5})
		}
		migration, err := engine.Propose(t.Context(), proposal)
		if err != nil {
			t.Fatal(err)
		}
		destination := migration.Destinations[0].clone()
		clashId := NewId()
		migration.State, migration.Destination, migration.Detected = state, &destination, true
		migration.Clashes = []*SidecarMigrationClash{{ClashId: &clashId, RepoId: migration.Repos[0].RepoId, Reason: SidecarMigrationClashName, Choice: SidecarMigrationSkip}}
		for i, step := range steps {
			migration.Repos[i].Step = step
		}
		if err := engine.save(migration); err != nil {
			t.Fatal(err)
		}
		return migration
	}
	open := record(leftGenesis, SidecarMigrationPaused, SidecarMigrationStepSkipped, SidecarMigrationStepCopied, SidecarMigrationStepNone,
		SidecarMigrationStepFreed, SidecarMigrationStepFreeing)
	ended := record(leftGenesis, SidecarMigrationDone, SidecarMigrationStepFreed)
	elsewhere := record(otherGenesis, SidecarMigrationPaused, SidecarMigrationStepNone)
	for range 2 {
		// again after a stop, which changes nothing more
		if err := engine.carryMerges(leftGenesis, island); err != nil {
			t.Fatal(err)
		}
	}
	carried, err := engine.Get(open.MigrationId)
	if err != nil {
		t.Fatal(err)
	}
	if carried.State != SidecarMigrationPending || carried.Destination != nil || len(carried.Destinations) != 1 || !carried.Destinations[0].Equal(island) ||
		0 < len(carried.Clashes) || carried.Detected || len(carried.Repos) != 3 || carried.ByteCount != 15 {
		t.Fatalf("the merge is %+v", carried)
	}
	for i, repo := range carried.Repos {
		if repo.RepoId != open.Repos[i].RepoId || repo.Step != SidecarMigrationStepNone {
			t.Errorf("repo %d is %+v", i, repo)
		}
	}
	for _, kept := range []*SidecarMigration{ended, elsewhere} {
		migration, err := engine.Get(kept.MigrationId)
		if err != nil || migration.State != kept.State || !storageMoveSameRef(migration.Destinations[0], kept.Destinations[0]) {
			t.Errorf("a merge that does not go along is %+v, %v", migration, err)
		}
	}
}

// A device that left the network's store starts again on the island it began, with its Genesis and so its directory: at
// once, before api answers, and after the answer, whether or not the last mode kept is the store's it left.
func TestADeviceThatLeftStartsAgainOnItsOwnIsland(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	phoneId, laptopId := NewId(), NewId()
	first := newTestStorageSidecar(t, instance, phoneId)
	community := newTestSidecarApi(t, answerWith(http.StatusOK, "{\"tier\":\"free\",\"limits\":{}}"))
	left := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &laptopId, GenesisSha256: storageCurrentTestGenesis("the store that left it")}
	kept := storageStateStoreRef(left)
	if err := first.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId, record.StoreInUse = string(StorageModeNetwork), &laptopId, &kept
	}); err != nil {
		t.Fatal(err)
	}
	if _, inUse := first.StorageStoreRefs(); !inUse.Equal(left) {
		t.Fatalf("the store it uses first: %+v", inUse)
	}
	if err := first.selectNewIsland(phoneId, nil); err != nil {
		t.Fatal(err)
	}
	own := first.SetCurrentStoreGenesis(storageCurrentTestGenesis("its own island"))
	if !storageCurrentTestIs(own, StorageModeIsland, &phoneId) || len(own.GenesisSha256) == 0 {
		t.Fatalf("the island it began: %+v", own)
	}
	record, err := first.storageStateRecord()
	if err != nil || record.LastMode != string(StorageModeIsland) || record.LastHolderId == nil || *record.LastHolderId != phoneId {
		t.Fatalf("the last mode kept: %+v, %v", record, err)
	}
	directory := record.storeDirectoryGenesis(own.GenesisSha256)
	if len(directory) == 0 {
		t.Fatal("the island has no directory of its own")
	}
	for _, stale := range []bool{false, true} {
		if stale {
			// as a device kept it that left before the last mode went along
			if err := first.updateStorageStateRecord(func(record *StorageStateRecord) {
				record.LastMode, record.LastHolderId = string(StorageModeNetwork), &laptopId
			}); err != nil {
				t.Fatal(err)
			}
		}
		again := newTestStorageSidecar(t, instance, phoneId)
		if _, inUse := again.StorageStoreRefs(); !inUse.Equal(own) {
			t.Fatalf("started again with no answer, stale %t: %+v", stale, inUse)
		}
		if err := again.refreshStorageLimits(t.Context(), community); err != nil {
			t.Fatal(err)
		}
		current, inUse := again.StorageStoreRefs()
		if !inUse.Equal(own) || !current.Equal(own) {
			t.Fatalf("started again and answered, stale %t: Current %+v, InUse %+v", stale, current, inUse)
		}
		if record, err := again.storageStateRecord(); err != nil || !bytes.Equal(record.storeDirectoryGenesis(inUse.GenesisSha256), directory) {
			t.Fatalf("its directory, stale %t: %+v, %v", stale, record, err)
		}
	}
}
