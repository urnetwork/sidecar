//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

// The removal's own steps as a test sets their ends.
type storageRemovalTestSteps struct {
	kept    []uint64
	keepErr error
	nameErr error
}

func (self *storageRemovalTestSteps) Name(_ context.Context, _ StorageStoreRef, namedAt uint64) (uint64, error) {
	return max(namedAt, 7), self.nameErr
}

func (self *storageRemovalTestSteps) Keep(_ context.Context, _ StorageStoreRef, namedAt uint64) error {
	self.kept = append(self.kept, namedAt)
	return self.keepErr
}

// A removal the nas keeps the store of, which holder holds.
func newStorageRemovalTest(holder Id, keeper Id) *SidecarMigration {
	return &SidecarMigration{
		MigrationId: testConfigId("removal"), Whole: true, Reason: SidecarMigrationStoreRemoved, State: SidecarMigrationPending,
		Source:       StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holder, Name: "laptop"},
		Destinations: []StorageStoreRef{{Mode: StorageModeIsland, HolderId: &keeper, Name: "nas"}},
		Destination:  &StorageStoreRef{Mode: StorageModeNetwork, HolderId: &keeper},
		StoreNamedAt: 7,
		Leaves: []*SidecarMigrationLeave{
			{SidecarId: testConfigId("phone"), Name: "phone"}, {SidecarId: testConfigId("tablet")},
		},
	}
}

// The review names what moves and what stays put, a line for each device that is left, and where everything opens; it
// goes with the move's end, and any other move has none.
func TestStoreRemovalNoticeNamesEachDevice(t *testing.T) {
	laptop, nas := testConfigId("laptop"), testConfigId("nas")
	away, here := newStorageRemovalTest(laptop, nas), newStorageRemovalTest(nas, nas)
	for _, each := range []struct {
		migration *SidecarMigration
		first     string
	}{
		{away, "moves from laptop to nas"},
		{here, "nothing moves"},
	} {
		lines := StoreRemovalNotice(each.migration)
		if len(lines) != 4 || !strings.Contains(lines[0], each.first) || !strings.HasPrefix(lines[1], "phone keeps its own storage again") ||
			!strings.HasPrefix(lines[2], "A device with no name keeps") || !strings.Contains(lines[3], "stays readable on nas") {
			t.Errorf("the review reads %q", lines)
		}
	}
	away.State = SidecarMigrationDone
	here.Reason = SidecarMigrationStoreMoved
	if lines := append(StoreRemovalNotice(away), StoreRemovalNotice(here)...); 0 < len(lines) {
		t.Errorf("a removal that ended, or a move, still says %q", lines)
	}
}

// The store arrives as the network's, so no stop leaves the other devices without one.
func TestStoreRemovalArrivesAsTheNetworksStore(t *testing.T) {
	migration := newStorageRemovalTest(testConfigId("laptop"), testConfigId("nas"))
	island := migration.Destinations[0]
	if arrival := migration.removalArrival(island); arrival.Mode != StorageModeNetwork || *arrival.HolderId != *island.HolderId {
		t.Errorf("the store arrives as %+v", arrival)
	}
	if island.Mode != StorageModeIsland {
		t.Error("the destination itself was changed")
	}
	migration.Reason = SidecarMigrationUpgrade
	if arrival := migration.removalArrival(island); arrival.Mode != StorageModeIsland {
		t.Errorf("another move arrives as %+v", arrival)
	}
}

// The last step ends the removal, is tried again after any other failure, and ends as an ordinary move where another
// device was named meanwhile.
func TestStoreRemovalsLastStepIsTriedAgainOrGivenUp(t *testing.T) {
	steps := &storageRemovalTestSteps{keepErr: errors.New("the disk is full")}
	migration := newStorageRemovalTest(testConfigId("laptop"), testConfigId("nas"))
	run := &storageMigrationRun{engine: &StorageMigrationEngine{args: &StorageMigrationEngineArgs{Removal: &StorageMigrationRemoval{Name: steps.Name, Keep: steps.Keep}}}, migration: migration}
	if err := run.keepRemoval(t.Context()); !errors.Is(err, errStorageMigrateRetryPending) || !migration.removesStore() {
		t.Fatalf("a failure left %+v, %v", migration, err)
	}
	steps.keepErr = nil
	if err := run.keepRemoval(t.Context()); err != nil || !migration.removesStore() {
		t.Fatalf("the last step left %+v, %v", migration, err)
	}
	steps.keepErr = errStorageRemovalGivenUp
	if err := run.keepRemoval(t.Context()); err != nil || migration.Reason != SidecarMigrationStoreMoved ||
		migration.Destinations[0].Mode != StorageModeNetwork || 0 < len(migration.Leaves) || migration.StoreNamedAt != 0 {
		t.Fatalf("a removal given up is %+v, %v", migration, err)
	}
	if len(steps.kept) != 3 || steps.kept[0] != 7 {
		t.Errorf("the last step ran for the namings at %d", steps.kept)
	}
}

// A person who names this device again once its removal began gives the removal up: the next run goes on as an ordinary
// move that lets no device go, and one that moves nothing has no more to do.
func TestStoreRemovalNamedAgainGoesOnAsAMove(t *testing.T) {
	nas := testConfigId("nas")
	for _, holder := range []Id{testConfigId("laptop"), nas} {
		migration := newStorageRemovalTest(holder, nas)
		migration.Source.GenesisSha256 = bytes.Repeat([]byte{1}, 32)
		migration.Destination.GenesisSha256 = migration.Source.GenesisSha256
		steps := &storageRemovalTestSteps{nameErr: errStorageRemovalGivenUp}
		opened := 0
		engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{Store: newTestMemoryStore(), Client: storageMergeTestNoClient,
			Removal: &StorageMigrationRemoval{Name: steps.Name, Keep: steps.Keep},
			WholeAccess: func(context.Context, StorageStoreRef, StorageStoreRef, bool) (*StorageMigrationWholeAccess, error) {
				opened += 1
				return nil, errStorageMigrateWholeIncomplete
			}})
		if err != nil {
			t.Fatal(err)
		}
		run, err := engine.newWholeRun(t.Context(), migration)
		if holder == nas && (err != nil || run == nil || opened != 0) || holder != nas && opened != 1 {
			t.Fatalf("a removal from %s given up opens %d stores, %v", holder, opened, err)
		}
		kept, err := engine.Get(migration.MigrationId)
		if err != nil || kept.removesStore() || kept.Reason != SidecarMigrationStoreMoved || 0 < len(kept.Leaves) || kept.StoreNamedAt != 0 {
			t.Fatalf("a removal from %s given up is kept as %+v, %v", holder, kept, err)
		}
		if len(steps.kept) != 0 {
			t.Error("a removal given up lets devices go")
		}
	}
}

// A daemon that starts again counts the devices a removal leaves before it can read their names: each keeps the name the
// review had, a new name replaces it, and a device that joined since is named once its name is read.
func TestStoreRemovalKeepsTheNamesItsReviewHad(t *testing.T) {
	phoneId, tabletId, newId := testConfigId("phone"), testConfigId("tablet"), testConfigId("new")
	recorded := []*SidecarMigrationLeave{{SidecarId: phoneId, Name: "phone"}, {SidecarId: tabletId, Name: "tablet"}}
	leaves := storageRemovalNamed([]*SidecarMigrationLeave{{SidecarId: phoneId}, {SidecarId: tabletId, Name: "kitchen"}, {SidecarId: newId}}, recorded)
	want := []SidecarMigrationLeave{{SidecarId: phoneId, Name: "phone"}, {SidecarId: tabletId, Name: "kitchen"}, {SidecarId: newId}}
	if len(leaves) != len(want) {
		t.Fatalf("%d devices, not %d", len(leaves), len(want))
	}
	for i, leave := range leaves {
		if *leave != want[i] {
			t.Errorf("device %d is %+v, not %+v", i, *leave, want[i])
		}
	}
}
