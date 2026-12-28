package sidecartest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
)

// The storage's way home over two real evs engines (storage_home_engine.go): the hosted store of storage_whole_world_test.go
// into the one that this device holds, with something wrong in the copy here.
type homeWorld struct {
	*wholeWorld
	// the ids whose copy the store here freed after it was given up
	freed int
}

func newHomeWorld(t *testing.T) *homeWorld {
	t.Helper()
	world := &homeWorld{wholeWorld: newWholeWorld(t)}
	world.down = true
	return world
}

// The segments that the copy here holds, by key.
func (self *homeWorld) copiedSegment() (sidecar.BlobCluster, string) {
	self.t.Helper()
	cluster, err := self.destination.host.Blobs.SegmentCluster()
	if err != nil {
		self.t.Fatal(err)
	}
	for key := range self.held {
		return cluster, key
	}
	self.t.Fatal("the source held no segment as the move began")
	return nil, ""
}

// Takes a segment out of the copy here, and puts it back with one byte changed where changed.
func (self *homeWorld) damage(changed bool) error {
	cluster, key := self.copiedSegment()
	object, err := cluster.Get(self.ctx, key)
	if err != nil {
		return err
	}
	body, err := readAllAndClose(object)
	if err != nil {
		return err
	}
	if err := cluster.Delete(self.ctx, key); err != nil || !changed {
		return err
	}
	body[len(body)-1] ^= 1
	_, err = cluster.PutIfNoneMatch(self.ctx, key, body, nil)
	return err
}

// The source still has everything and was told of no proof, whatever the copy here is.
func (self *homeWorld) checkSourceKept(engine *sidecar.StorageMigrationEngine) *sidecar.SidecarMigrationRepo {
	t := self.t
	t.Helper()
	repo, _, err := sidecar.ReadEvsRepoObject(self.ctx, self.source.cluster, self.repoId)
	if err != nil {
		t.Fatal(err)
	}
	if repo.GetState() != protocol.EvsRepoState_EVS_REPO_MOVING || repo.GetMoveProof().GetWhole() {
		t.Fatalf("beside a damaged copy the source's repo is %s, proven whole %t", repo.GetState(), repo.GetMoveProof().GetWhole())
	}
	segments := self.sourceSegments()
	for key, sum := range self.held {
		if segments[key] != sum {
			t.Fatalf("the source no longer holds %s as it was", key)
		}
	}
	if state := self.repoState(self.destination); state == protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Fatal("a damaged copy opened")
	}
	if self.switched != 0 {
		t.Fatal("the clients switched to a damaged copy")
	}
	migration, err := engine.Get(self.migrationId)
	if err != nil {
		t.Fatal(err)
	}
	return migration.Repos[0]
}

// Has the store here free the copy that arrived under arrivalId and was given up.
func (self *homeWorld) freeCopy(arrivalId sidecar.Id) {
	t := self.t
	t.Helper()
	// past the requests that began before the copy was given up
	self.clock.Advance(time.Minute)
	outcome, err := evsservice.RunShred(self.ctx, self.destination.host.ServiceHost(), &evsservice.EvsShredDeps{
		// the world's one gkm keeps its groups on this cluster for both stores
		ShredGroup: func(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, final bool) error {
			return nil
		},
	}, evsservice.EvsShredArgs(self.repoId, arrivalId, false))
	if err != nil || outcome != evsservice.EvsShredFirstPassDone {
		t.Fatalf("the given up copy's frees: %v, %v", outcome, err)
	}
	self.freed += 1
}

// Resumes until the copy that the record gives up is gone here and the next one was tried.
func (self *homeWorld) copyAnew(engine *sidecar.StorageMigrationEngine) (*sidecar.SidecarMigration, error) {
	t := self.t
	t.Helper()
	repo := self.checkSourceKept(engine)
	arrivalId := self.migrationId
	if repo.ArrivalId != nil {
		arrivalId = *repo.ArrivalId
	}
	if _, err := engine.Resume(self.ctx, self.migrationId, sidecar.SidecarActConfirmed); err == nil || !strings.Contains(err.Error(), "still deletes the copy of this repo") {
		t.Fatalf("before the store here freed the damaged copy the move answered %v", err)
	}
	if repo = self.checkSourceKept(engine); repo.ArrivalId == nil || *repo.ArrivalId == arrivalId {
		t.Fatalf("the new copy arrives under %v, the one given up under %s", repo.ArrivalId, arrivalId)
	}
	self.freeCopy(arrivalId)
	return engine.Resume(self.ctx, self.migrationId, sidecar.SidecarActConfirmed)
}

// A copy with one byte changed, and one that lacks an object, are proven to nobody and open nowhere: the source keeps
// everything, and the repo is copied anew into a store that holds nothing of the last copy.
func TestStorageHomeCopiesADamagedRepoAnew(t *testing.T) {
	for _, test := range []struct{ changed, restarted bool }{{true, false}, {false, false}, {true, true}, {false, true}} {
		func() {
			defer nameTestCase(t, fmt.Sprintf("%+v", test))()
			world := newHomeWorld(t)
			damaged := false
			engine := world.wholeEngine(func(at sidecar.StorageMigrateBarrier, repoId sidecar.Id) error {
				if at != sidecar.StorageMigrateBarrierFinal || damaged {
					return nil
				}
				damaged = true
				return world.damage(test.changed)
			})
			world.proposeWhole(engine)
			migration, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
			if !errors.Is(err, sidecar.ErrStorageMigrateMismatch) || !damaged {
				t.Fatalf("a damaged copy ended %+v: %v", migration, err)
			}
			if test.restarted {
				engine = world.wholeEngine(nil)
			}
			if migration, err = world.copyAnew(engine); err != nil {
				t.Fatal(err)
			}
			world.checkMoved(migration, migrateWorldPaths())
			if world.switched != 1 {
				t.Fatalf("the clients switched %d times", world.switched)
			}
		}()
	}
}

// A device whose disk damages every copy ends the move after the last one, with everything still at the source. The
// person's next try begins with a new copy, and finds no old count in its way.
func TestStorageHomeEndsAfterItsLastDamagedCopy(t *testing.T) {
	world := newHomeWorld(t)
	damages, copies := true, 0
	engine := world.wholeEngine(func(at sidecar.StorageMigrateBarrier, repoId sidecar.Id) error {
		if at != sidecar.StorageMigrateBarrierFinal {
			return nil
		}
		copies += 1
		if !damages {
			return nil
		}
		return world.damage(true)
	})
	world.proposeWhole(engine)
	migration, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
	for range 3 {
		if !errors.Is(err, sidecar.ErrStorageMigrateMismatch) {
			t.Fatalf("after %d copies the move answered %v", copies, err)
		}
		if held, getErr := engine.Get(world.migrationId); getErr != nil || held.State == sidecar.SidecarMigrationFailed {
			t.Fatalf("the move ended after %d copies: %+v, %v", copies, held, getErr)
		}
		migration, err = world.copyAnew(engine)
	}
	if err == nil || copies != 4 || migration == nil || migration.State != sidecar.SidecarMigrationFailed {
		t.Fatalf("after %d damaged copies the move is %+v: %v", copies, migration, err)
	}
	damages = false
	if migration, err = world.copyAnew(engine); err != nil {
		t.Fatal(err)
	}
	world.checkMoved(migration, migrateWorldPaths())
	if world.freed != 4 || copies != 5 {
		t.Fatalf("%d copies were freed of %d", world.freed, copies)
	}
}
