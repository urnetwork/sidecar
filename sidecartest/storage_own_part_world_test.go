package sidecartest

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// What a member's own device brings after the network's storage (storage_own_part.go), over the two real evs engines of
// storage_whole_world_test.go: the log and everything else have gone there before.
func newPartWorld(t *testing.T, down bool) *wholeWorld {
	t.Helper()
	world := newWholeWorld(t)
	world.down = down
	world.handed = 1
	world.handOver = func() error { return errors.New("a member's part handed the log over") }
	return world
}

func (self *wholeWorld) beginPart(engine *sidecar.StorageMigrationEngine) *sidecar.SidecarMigration {
	self.t.Helper()
	self.holdStores()
	holderId := self.holderId
	source := sidecar.StorageStoreRef{Mode: sidecar.StorageModeNetwork, HolderId: &holderId, GenesisSha256: self.log.GenesisSha256()}
	destination := sidecar.StorageStoreRef{Mode: sidecar.StorageModeHosted, GenesisSha256: self.log.GenesisSha256()}
	if self.down {
		source, destination = destination, source
	}
	part, err := engine.BeginPart(self.migrationId, source, destination, []*sidecar.SidecarMigrationRepo{{RepoId: self.repoId, Admin: true}})
	if err != nil {
		self.t.Fatal(err)
	}
	return part
}

// A part that is killed at each step goes on from its record to the same end, to a device and to our servers: every byte is
// there, and the source never lacked one before the copy was proven to it. It asks nobody and moves no log.
func TestAMembersOwnPartGoesOnFromEveryKill(t *testing.T) {
	for _, down := range []bool{false, true} {
		for _, kill := range []sidecar.StorageMigrateBarrier{
			"",
			sidecar.StorageMigrateBarrierInventory,
			sidecar.StorageMigrateBarrierFinal,
			sidecar.StorageMigrateBarrierVerify,
			sidecar.StorageMigrateBarrierActivate,
			sidecar.StorageMigrateBarrierFree,
			sidecar.StorageMigrateBarrierSwitch,
		} {
			func() {
				defer nameTestCase(t, "kill at "+string(kill))()
				world, killed := newPartWorld(t, down), false
				engine := world.wholeEngine(func(at sidecar.StorageMigrateBarrier, repoId sidecar.Id) error {
					if at == kill && !killed {
						killed = true
						return sidecar.StorageMigrateKill(at)
					}
					return nil
				})
				if part := world.beginPart(engine); part.State != sidecar.SidecarMigrationRunning || !part.Home.Committed {
					t.Fatalf("a part begins as %s", part.State)
				}
				part, err := engine.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
				if kill != "" {
					if err == nil || !killed {
						t.Fatalf("the run passed the kill: %v", err)
					}
					part, err = world.wholeEngine(nil).Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
				}
				if err != nil {
					t.Fatal(err)
				}
				world.checkMoved(part, migrateWorldPaths())
				if world.handed != 1 {
					t.Fatalf("the log was handed over %d times", world.handed-1)
				}
			}()
		}
	}
}

// Another device of the person's goes on with a part whose device never came back, under the same id and from nothing but
// what the stores say.
func TestAnotherDeviceGoesOnWithAMembersPart(t *testing.T) {
	for _, kill := range []sidecar.StorageMigrateBarrier{
		sidecar.StorageMigrateBarrierFinal, sidecar.StorageMigrateBarrierVerify, sidecar.StorageMigrateBarrierActivate, sidecar.StorageMigrateBarrierFree,
	} {
		func() {
			defer nameTestCase(t, "gone at "+string(kill))()
			world, killed := newPartWorld(t, true), false
			engine := world.wholeEngine(func(at sidecar.StorageMigrateBarrier, repoId sidecar.Id) error {
				if at == kill && !killed {
					killed = true
					return sidecar.StorageMigrateKill(at)
				}
				return nil
			})
			world.beginPart(engine)
			if _, err := engine.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed); err == nil || !killed {
				t.Fatalf("the run passed the kill: %v", err)
			}
			if state := world.repoState(world.source); state != protocol.EvsRepoState_EVS_REPO_MOVING {
				t.Fatalf("the source is %s", state)
			}
			world.records = NewFakeStore().Root()
			other := world.wholeEngine(nil)
			world.beginPart(other)
			part, err := other.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
			if err != nil {
				t.Fatal(err)
			}
			world.checkMoved(part, migrateWorldPaths())
		}()
	}
}

// The holder's move goes to its end without what another member keeps, and asks nothing about it: that is in use at its
// source as before, and the record says whose it is.
func TestAMoveHomeLeavesAnotherMembersFolderInUse(t *testing.T) {
	world := newWholeWorld(t)
	world.down = true
	memberId, vaultId := sidecar.NewId(), sidecar.NewId()
	stays := &sidecar.SidecarMigrationRepo{RepoId: vaultId, Kind: protocol.RepoKind_REPO_KIND_VAULT, Stays: &memberId}
	world.proposed = append(world.proposed, stays)
	world.listed = [][]*sidecar.SidecarMigrationRepo{{world.listed[0][0], stays}}
	engine := world.wholeEngine(nil)
	world.proposeWhole(engine)
	migration, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if migration.State != sidecar.SidecarMigrationDone || len(migration.Clashes) != 0 || world.switched != 1 {
		t.Fatalf("the move is %s with %d questions, switched %d times", migration.State, len(migration.Clashes), world.switched)
	}
	left := migration.Repos[len(migration.Repos)-1]
	for _, repo := range migration.Repos {
		if repo.RepoId == vaultId {
			left = repo
		}
	}
	if left.RepoId != vaultId || left.Step != sidecar.SidecarMigrationStepSkipped || left.Stayed != sidecar.StorageStaysOtherMember || left.Stays == nil || *left.Stays != memberId {
		t.Fatalf("the member's vault: %+v", left)
	}
}
