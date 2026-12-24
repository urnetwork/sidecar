//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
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
		{migration: away, first: "moves from laptop to nas"},
		{migration: here, first: "nothing moves"},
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

// A removal whose start did not take is as it was, but for where it named this device: a person who names the device again
// gives it up all the same, and what waits then is an ordinary move that lets no device go.
func TestStoreRemovalReturnedToPendingIsGivenUp(t *testing.T) {
	nas := testConfigId("nas")
	migration := newStorageRemovalTest(testConfigId("laptop"), nas)
	engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{Store: newTestMemoryStore(), Client: storageMergeTestNoClient})
	if err != nil {
		t.Fatal(err)
	}
	migration.State = SidecarMigrationRunning
	run := &storageMigrationRun{engine: engine, migration: migration}
	if err := run.returnToPending(errStorageMigrateWholeIncomplete); err != nil {
		t.Fatal(err)
	}
	waits, err := engine.Get(migration.MigrationId)
	if err != nil || waits.State != SidecarMigrationPending || waits.Destination != nil || !waits.removesStore() {
		t.Fatalf("a removal whose start did not take is %+v, %v", waits, err)
	}
	if waits.namedAgain(7) || !waits.namedAgain(8) {
		t.Fatalf("a removal that named its device at 7 keeps %d", waits.StoreNamedAt)
	}
	if err := engine.giveUpRemoval(migration.MigrationId); err != nil {
		t.Fatal(err)
	}
	moves, err := engine.Get(migration.MigrationId)
	if err != nil || moves.State != SidecarMigrationPending || moves.removesStore() || moves.Reason != SidecarMigrationStoreMoved ||
		moves.Destinations[0].Mode != StorageModeNetwork || 0 < len(moves.Leaves) || moves.namedAgain(9) {
		t.Errorf("given up it waits as %+v, %v", moves, err)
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

// Before a removal's last step this device sends what it signed while the log was stopped for the move: a naming of a
// store indexer that the log does not take yet holds the step up, since it may give the removal up, and nothing else
// that waits does.
func TestStoreRemovalWaitsForANamingNotSentYet(t *testing.T) {
	for _, named := range []bool{true, false} {
		sidecar, _, deltaApi := newActTestSidecar(t)
		act, err := sidecar.newAct(SidecarActConfirmed)
		if err != nil {
			t.Fatal(err)
		}
		if named {
			err = act.Add(bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
				SidecarId: act.identity.SidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true})
		} else {
			err = act.Add(bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{RepoId: NewId().Bytes()})
		}
		if err != nil {
			t.Fatal(err)
		}
		deltaApi.stateLock.Lock()
		deltaApi.answers = []string{"lost", "lost"}
		deltaApi.stateLock.Unlock()
		if _, err := act.Run(t.Context(), nil); !errors.Is(err, ErrSidecarActPending) {
			t.Fatalf("a statement whose post was lost: %v", err)
		}
		if err := sidecar.settleStoreNaming(t.Context()); (err != nil) != named {
			t.Errorf("a statement that waits, a naming %v: %v", named, err)
		}
		if err := sidecar.settleStoreNaming(t.Context()); err != nil {
			t.Errorf("once the log takes it: %v", err)
		}
		if pendings, err := sidecar.pendingStatements(); err != nil || len(pendings) != 0 || len(deltaApi.postsSoFar()) != 3 {
			t.Errorf("%d statements wait after %d posts, %v", len(pendings), len(deltaApi.postsSoFar()), err)
		}
	}
}
