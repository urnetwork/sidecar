//go:build !ios_extension && !sidecar_http

package sidecartest

import (
	"errors"
	"fmt"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A move of the storage into an enclave (owner decision 1620) over two real evs engines. The device that has the storage
// makes it. The enclave's own part, its log and its restart, is counted in place of a machine.
type enclaveWorld struct {
	*wholeWorld
	// the start that the network's log named, and the one after its restart
	firstId, startId sidecar.Id
	restarted        int
}

func newEnclaveWorld(t *testing.T) *enclaveWorld {
	t.Helper()
	world := &enclaveWorld{wholeWorld: newWholeWorld(t), firstId: sidecar.NewId(), startId: sidecar.NewId()}
	world.restarts = func(enclave *sidecar.SidecarMigrationEnclave) error {
		if enclave.FirstId != world.firstId {
			return errors.New("another start was asked for its restart")
		}
		world.restarted += 1
		startId := world.startId
		enclave.ProvenId = &startId
		return nil
	}
	return world
}

func (self *enclaveWorld) begin(engine *sidecar.StorageMigrationEngine) {
	self.t.Helper()
	holderId, firstId := self.holderId, self.firstId
	store := func(id *sidecar.Id) sidecar.StorageStoreRef {
		return sidecar.StorageStoreRef{Mode: sidecar.StorageModeNetwork, HolderId: id, GenesisSha256: self.log.GenesisSha256()}
	}
	if _, err := engine.ProposeWhole(self.ctx, &sidecar.StorageMigrationProposal{
		MigrationId: self.migrationId, Reason: sidecar.SidecarMigrationStoreMoved, Source: store(&holderId),
		Destinations: []sidecar.StorageStoreRef{store(&firstId)}, Repos: self.proposed,
	}); err != nil {
		self.t.Fatal(err)
	}
	if _, err := engine.BeginIntoEnclave(self.migrationId, self.firstId, sidecar.NewId()); err != nil {
		self.t.Fatal(err)
	}
}

// The device that has the storage has all of it, in use, and its log is its own.
func (self *enclaveWorld) checkUntouched() error {
	if state := self.repoState(self.source); state != protocol.EvsRepoState_EVS_REPO_ACTIVE || self.handed != 0 || self.arrivals != 0 || self.switched != 0 {
		return fmt.Errorf("the source is %s, its log was handed over %d times, %d repos arrived, %d switches", state, self.handed, self.arrivals, self.switched)
	}
	return nil
}

// Nothing leaves the device that has the storage before the enclave has proven its restart. Then every folder opens in
// the enclave while its copy stays here, and none is freed before all of them are open. A move killed at any step goes on
// from its record to that same end.
func TestStorageMoveIntoAnEnclaveGoesOnFromEveryKill(t *testing.T) {
	for _, kill := range []sidecar.StorageMigrateBarrier{
		"",
		sidecar.StorageMigrateBarrierInventory,
		sidecar.StorageMigrateBarrierRestarted,
		sidecar.StorageMigrateBarrierHandedOver,
		sidecar.StorageMigrateBarrierFinal,
		sidecar.StorageMigrateBarrierVerify,
		sidecar.StorageMigrateBarrierActivate,
		sidecar.StorageMigrateBarrierProven,
		sidecar.StorageMigrateBarrierFree,
		sidecar.StorageMigrateBarrierSwitch,
	} {
		func() {
			defer nameTestCase(t, "kill at "+string(kill))()
			world := newEnclaveWorld(t)
			killed, allOpen := false, false
			barrier := func(at sidecar.StorageMigrateBarrier, repoId sidecar.Id) error {
				source, destination := world.repoState(world.source), protocol.EvsRepoState(0)
				if 0 < world.arrivals {
					destination = world.repoState(world.destination)
				}
				switch at {
				case sidecar.StorageMigrateBarrierInventory, sidecar.StorageMigrateBarrierRestarted:
					if world.handed == 0 {
						if err := world.checkUntouched(); err != nil {
							return err
						}
					}
				case sidecar.StorageMigrateBarrierProven:
					allOpen = true
					fallthrough
				case sidecar.StorageMigrateBarrierActivate:
					// open there, and still here: closed, and whole by the oracle of every barrier
					if source != protocol.EvsRepoState_EVS_REPO_MOVING || destination != protocol.EvsRepoState_EVS_REPO_ACTIVE {
						return fmt.Errorf("at %s the source is %s and the enclave's %s", at, source, destination)
					}
				case sidecar.StorageMigrateBarrierFree:
					if !allOpen {
						return errors.New("a copy was freed before every folder was open in the enclave")
					}
				}
				if 0 < world.handed && *world.opened.HolderId != world.startId {
					return errors.New("the log was handed to a start that proved no restart")
				}
				if at == kill && !killed {
					killed = true
					return sidecar.StorageMigrateKill(at)
				}
				return nil
			}
			world.begin(world.wholeEngine(nil))
			var migration *sidecar.SidecarMigration
			err := errors.New("not run")
			// the runner's part: a run ends as the restart is proven, and the next one makes the change-over
			for runs := 0; err != nil; runs++ {
				if runs == 5 {
					t.Fatalf("the move doesn't end: %v", err)
				}
				if world.restarted == 0 {
					if err := world.checkUntouched(); err != nil {
						t.Fatal(err)
					}
				}
				migration, err = world.wholeEngine(barrier).Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
			}
			if killed != (kill != "") {
				t.Fatal("the move never came to that step")
			}
			world.checkMoved(migration, migrateWorldPaths())
			if world.restarted != 1 || world.switched != 1 || !migration.LogHandedOver {
				t.Fatalf("%d restarts, %d switches, the log handed over %t", world.restarted, world.switched, migration.LogHandedOver)
			}
			if storageRef := migration.Destination; storageRef == nil || *storageRef.HolderId != world.startId {
				t.Fatalf("the record says that the storage went to %+v", storageRef)
			}
		}()
	}
}

// An enclave whose restart nobody confirmed gets nothing: the move ends and says so, the storage stays in use where it
// is, and the person's next yes goes on from there.
func TestStorageStaysWhereItIsWhileNobodyConfirmsTheEnclavesRestart(t *testing.T) {
	world := newEnclaveWorld(t)
	restarts := world.restarts
	world.restarts = func(*sidecar.SidecarMigrationEnclave) error { return sidecar.ErrStorageEnclaveUnconfirmed }
	engine := world.wholeEngine(nil)
	world.begin(engine)
	migration, err := engine.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
	if !errors.Is(err, sidecar.ErrStorageEnclaveUnconfirmed) || migration.State != sidecar.SidecarMigrationFailed ||
		sidecar.StorageEnclaveStopped(migration) != sidecar.StorageRefusalEnclaveUnconfirmed || !migration.HomeCancels() {
		t.Fatalf("the move ended with %v, %+v", err, migration)
	}
	if err := world.checkUntouched(); err != nil {
		t.Fatal(err)
	}
	paths := migrateWorldPaths()
	paths["ledger/meanwhile"] = []byte("written while the storage stayed")
	if _, err := world.writer.write("ledger/meanwhile", paths["ledger/meanwhile"]); err != nil {
		t.Fatalf("the storage takes no write any more: %v", err)
	}
	// the oracle keeps what the source has by now
	world.held = nil

	world.restarts = restarts
	for range 3 {
		if migration, err = world.wholeEngine(nil).Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	world.checkMoved(migration, paths)
}
