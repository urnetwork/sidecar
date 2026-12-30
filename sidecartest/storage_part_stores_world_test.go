package sidecartest

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A member's own part that is stopped at each step, and what becomes of its one repo (storage_part_stores.go), over the
// real evs engines of storage_whole_world_test.go.

// Runs a part to its stop at the barrier kill, or as its arrival fails, and answers its record's engine.
func (self *wholeWorld) stoppedPart(kill sidecar.StorageMigrateBarrier) *sidecar.StorageMigrationEngine {
	self.t.Helper()
	killed := false
	engine := self.wholeEngine(func(at sidecar.StorageMigrateBarrier, repoId sidecar.Id) error {
		if at == kill && !killed {
			killed = true
			return sidecar.StorageMigrateKill(at)
		}
		return nil
	})
	self.beginPart(engine)
	if _, err := engine.Resume(self.ctx, self.migrationId, sidecar.SidecarActConfirmed); err == nil || !killed && kill != storagePartKillArrival {
		self.t.Fatalf("the part passed its stop: %v", err)
	}
	return self.wholeEngine(nil)
}

// No barrier: the test has the arrival itself fail, with the repo closed and nothing of it at the other store.
const storagePartKillArrival sidecar.StorageMigrateBarrier = "arrival"

func (self *wholeWorld) partStores(inUse *migrateStore) *sidecar.StoragePartStores {
	client := func(store *migrateStore) *sidecar.EvsClient {
		return self.migrateClient("w", store, NewFakeStore().Root())
	}
	return &sidecar.StoragePartStores{From: client(self.source), To: client(self.destination), InUse: client(inUse)}
}

func (self *wholeWorld) settle(engine *sidecar.StorageMigrationEngine, inUse *migrateStore) error {
	return engine.SettlePart(self.ctx, NewFakeStore().Root(), self.migrationId, self.partStores(inUse), func(sidecar.Id) bool { return true })
}

// The network's storage goes on to a third store while a part's repo is closed. The repo is in use at one place after it: at
// its source for as long as nothing says that the other store opened it, and there once that did. Only then the source's
// copy goes, and a store that it has gone on from has to say that the next one has it open.
func TestAPartWhoseStorageWentOnKeepsTheOnlyCopy(t *testing.T) {
	for _, down := range []bool{false, true} {
		for _, kill := range []sidecar.StorageMigrateBarrier{
			storagePartKillArrival,
			sidecar.StorageMigrateBarrierFinal,
			sidecar.StorageMigrateBarrierVerify,
			sidecar.StorageMigrateBarrierActivate,
		} {
			func() {
				defer nameTestCase(t, "stopped at "+string(kill))()
				world := newPartWorld(t, down)
				if kill == storagePartKillArrival {
					world.arriveError = errors.New("the other store answers nothing")
				}
				engine := world.stoppedPart(kill)
				if state := world.repoState(world.source); state != protocol.EvsRepoState_EVS_REPO_MOVING {
					t.Fatalf("the source is %s", state)
				}
				third := world.destinationStore()
				if err := world.settle(engine, third); err != nil {
					t.Fatal(err)
				}
				want := protocol.EvsRepoState_EVS_REPO_ACTIVE
				if kill == sidecar.StorageMigrateBarrierActivate {
					want = protocol.EvsRepoState_EVS_REPO_MOVED
					if state := world.repoState(world.destination); state != protocol.EvsRepoState_EVS_REPO_ACTIVE {
						t.Fatalf("the source goes, and the other store is %s", state)
					}
				}
				if state := world.repoState(world.source); state != want {
					t.Fatalf("the source is %s, wanted %s", state, want)
				}
				if _, err := engine.Get(world.migrationId); !errors.Is(err, sidecar.ErrStorageMigrationUnknown) {
					t.Fatalf("the part's record: %v", err)
				}
			}()
		}
	}
}

// The person's second device goes on with a repo that the first one had opened at the other store, and its part ends before
// it learns that. Its record says nothing of the proof, and still the repo doesn't open at its source beside the open one.
func TestASecondDevicesPartNeverOpensARepoTwice(t *testing.T) {
	for _, down := range []bool{false, true} {
		func() {
			defer nameTestCase(t, fmt.Sprintf("down %t", down))()
			world := newPartWorld(t, down)
			world.stoppedPart(sidecar.StorageMigrateBarrierActivate)
			world.records, world.arriveError = NewFakeStore().Root(), errors.New("the other store answers nothing")
			second := world.stoppedPart(storagePartKillArrival)
			source, destination := world.repoState(world.source), world.repoState(world.destination)
			if source != protocol.EvsRepoState_EVS_REPO_MOVING || destination != protocol.EvsRepoState_EVS_REPO_ACTIVE {
				t.Fatalf("before the part ends the source is %s and the other store %s", source, destination)
			}
			if err := world.settle(second, world.destinationStore()); err != nil {
				t.Fatal(err)
			}
			source, destination = world.repoState(world.source), world.repoState(world.destination)
			if source != protocol.EvsRepoState_EVS_REPO_MOVED || destination != protocol.EvsRepoState_EVS_REPO_ACTIVE {
				t.Fatalf("after the part the source is %s and the other store %s", source, destination)
			}
		}()
	}
}

// This device had the repo closed and brought nothing yet, and another device of the person's went on with the part under
// its id, opened the repo at the other store and was lost before the source was freed. This one's record says nothing of
// that. It frees the source, as its part goes on and as the network's storage has gone on to a third store.
func TestAPartWhoseRepoAnotherDeviceOpenedFreesItsSource(t *testing.T) {
	for _, down := range []bool{false, true} {
		for _, wentOn := range []bool{false, true} {
			func() {
				defer nameTestCase(t, fmt.Sprintf("down %t, the storage went on %t", down, wentOn))()
				world := newPartWorld(t, down)
				world.arriveError = errors.New("the other store answers nothing")
				engine, records := world.stoppedPart(storagePartKillArrival), world.records
				world.arriveError, world.records = nil, NewFakeStore().Root()
				world.stoppedPart(sidecar.StorageMigrateBarrierActivate)
				if source, other := world.repoState(world.source), world.repoState(world.destination); source != protocol.EvsRepoState_EVS_REPO_MOVING ||
					other != protocol.EvsRepoState_EVS_REPO_ACTIVE {
					t.Fatalf("the source is %s and the other store %s", source, other)
				}
				world.records = records
				if !wentOn {
					part, err := engine.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
					if err != nil {
						t.Fatal(err)
					}
					world.checkMoved(part, migrateWorldPaths())
					return
				}
				if err := world.settle(engine, world.destinationStore()); err != nil {
					t.Fatal(err)
				}
				if source, other := world.repoState(world.source), world.repoState(world.destination); source != protocol.EvsRepoState_EVS_REPO_MOVED ||
					other != protocol.EvsRepoState_EVS_REPO_ACTIVE {
					t.Fatalf("after it the source is %s and the other store %s", source, other)
				}
				if _, err := engine.Get(world.migrationId); !errors.Is(err, sidecar.ErrStorageMigrationUnknown) {
					t.Fatalf("the part's record: %v", err)
				}
			}()
		}
	}
}

// The other store has the repo open without this move having brought it there, and lacks a version that the source has. The
// part that finds that ends, as the storage stays there and as it goes on to a third store, and the source keeps its copy.
func TestAPartNeverFreesWhatTheOpenStoreLacks(t *testing.T) {
	for _, down := range []bool{false, true} {
		for _, wentOn := range []bool{false, true} {
			func() {
				defer nameTestCase(t, fmt.Sprintf("down %t, the storage went on %t", down, wentOn))()
				world := newPartWorld(t, down)
				// an earlier move opened it there, and it is in use at its source again
				engine := world.stoppedPart(sidecar.StorageMigrateBarrierActivate)
				if err := engine.SettlePart(world.ctx, NewFakeStore().Root(), world.migrationId, world.partStores(world.destination),
					func(sidecar.Id) bool { return false }); err != nil {
					t.Fatal(err)
				}
				only := []byte("a version that the source alone has")
				if _, err := world.writer.write("ledger/after", only); err != nil {
					t.Fatal(err)
				}
				world.migrationId, world.records, world.held = sidecar.NewId(), NewFakeStore().Root(), nil
				world.verified = map[sidecar.Id]bool{}
				engine = world.wholeEngine(nil)
				world.beginPart(engine)
				if _, err := engine.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed); err == nil {
					t.Fatal("the part went over to a repo that lacks a version")
				}
				if source, other := world.repoState(world.source), world.repoState(world.destination); source != protocol.EvsRepoState_EVS_REPO_MOVING ||
					other != protocol.EvsRepoState_EVS_REPO_ACTIVE {
					t.Fatalf("before the part ends the source is %s and the other store %s", source, other)
				}
				inUse := world.destination
				if wentOn {
					inUse = world.destinationStore()
				}
				ended := world.settle(engine, inUse)
				if state := world.repoState(world.source); ended != nil || state != protocol.EvsRepoState_EVS_REPO_ACTIVE {
					t.Fatalf("after the part the only whole copy is %s: %v", state, ended)
				}
				if got, _, err := world.device("r", nil).read("ledger/after"); err != nil || string(got) != string(only) {
					t.Fatalf("the version that the source alone has: %q, %v", got, err)
				}
				if _, err := engine.Get(world.migrationId); !errors.Is(err, sidecar.ErrStorageMigrationUnknown) {
					t.Fatalf("the part's record: %v", err)
				}
				// nobody brings it again while the other store has it open
				mine := []*sidecar.SidecarMigrationRepo{{RepoId: world.repoId, Admin: true}}
				takenId, repos, remains, err := sidecar.LookAtStoragePart(world.ctx, world.partStores(world.destination), mine, world.clock.Now().Add(48*time.Hour),
					func(sidecar.Id) bool { return false })
				if err != nil || takenId != nil || len(repos) != 0 || remains {
					t.Fatalf("a later look: %v, %d, %t, %v", takenId, len(repos), remains, err)
				}
			}()
		}
	}
}

// The repo opened at the part's store and has gone on from there, and the answer that it opened was lost. The source keeps
// its copy until the store in use has it open.
func TestAPartAsksTheStoreInUseBeforeItsCopyGoes(t *testing.T) {
	world := newPartWorld(t, false)
	engine := world.stoppedPart(sidecar.StorageMigrateBarrierActivate)
	first, second, partId, records, held := world.source, world.destination, world.migrationId, world.records, world.held
	third, empty := world.destinationStore(), world.destinationStore()

	// the network's storage goes on from the second store to the third
	world.source, world.destination, world.migrationId, world.records, world.held = second, third, sidecar.NewId(), NewFakeStore().Root(), nil
	world.verified = map[sidecar.Id]bool{}
	next := world.wholeEngine(nil)
	world.beginPart(next)
	part, err := next.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	world.checkMoved(part, migrateWorldPaths())

	world.source, world.destination, world.migrationId, world.records, world.held = first, second, partId, records, held
	if err := world.settle(engine, empty); err == nil {
		t.Fatal("no store has the repo open, and the part ended")
	}
	if state := world.repoState(first); state != protocol.EvsRepoState_EVS_REPO_MOVING {
		t.Fatalf("the source is %s while no store has the repo open", state)
	}
	if err := world.settle(engine, third); err != nil {
		t.Fatal(err)
	}
	if state := world.repoState(first); state != protocol.EvsRepoState_EVS_REPO_MOVED {
		t.Fatalf("the source is %s once the store in use has the repo", state)
	}
}

// The other store says "moved" of a repo that was there before and went home. That frees nothing of the part that would
// bring it back.
func TestAnEarlierStayFreesNothing(t *testing.T) {
	world := newPartWorld(t, true)
	engine := world.wholeEngine(nil)
	world.beginPart(engine)
	if _, err := engine.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	world.source, world.destination, world.migrationId, world.held = world.destination, world.source, sidecar.NewId(), nil
	world.records, world.verified, world.down = NewFakeStore().Root(), map[sidecar.Id]bool{}, false
	world.arriveError = errors.New("the other store answers nothing")
	engine = world.stoppedPart(storagePartKillArrival)
	if there := world.repoState(world.destination); there != protocol.EvsRepoState_EVS_REPO_MOVED {
		t.Fatalf("the other store is %s", there)
	}
	if err := world.settle(engine, world.destinationStore()); err != nil {
		t.Fatal(err)
	}
	if state := world.repoState(world.source); state != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Fatalf("the only copy is %s", state)
	}
}

// The part's store never answers again. What it can't have opened is in use at its source again; what it may have opened
// stays closed there, whole, until the store in use has it.
func TestAPartWhoseStoreIsSilentEnds(t *testing.T) {
	for kill, want := range map[sidecar.StorageMigrateBarrier]protocol.EvsRepoState{
		storagePartKillArrival:                protocol.EvsRepoState_EVS_REPO_ACTIVE,
		sidecar.StorageMigrateBarrierFinal:    protocol.EvsRepoState_EVS_REPO_ACTIVE,
		sidecar.StorageMigrateBarrierActivate: protocol.EvsRepoState_EVS_REPO_MOVING,
	} {
		func() {
			defer nameTestCase(t, "stopped at "+string(kill))()
			world := newPartWorld(t, false)
			if kill == storagePartKillArrival {
				world.arriveError = errors.New("the other store answers nothing")
			}
			engine := world.stoppedPart(kill)
			stores := world.partStores(world.destinationStore())
			stores.To = nil
			err := engine.SettlePart(world.ctx, NewFakeStore().Root(), world.migrationId, stores, func(sidecar.Id) bool { return true })
			if ended := want == protocol.EvsRepoState_EVS_REPO_ACTIVE; (err == nil) != ended {
				t.Fatalf("the part's end: %v", err)
			}
			if state := world.repoState(world.source); state != want {
				t.Fatalf("the source is %s, wanted %s", state, want)
			}
		}()
	}
}

// A repo that is deleted while its part has it closed is open at its source after the part, where the store then deletes it.
func TestAPartOpensWhatWasDeletedMeanwhile(t *testing.T) {
	world := newPartWorld(t, false)
	engine := world.stoppedPart(sidecar.StorageMigrateBarrierActivate)
	if err := engine.SettlePart(world.ctx, NewFakeStore().Root(), world.migrationId, world.partStores(world.destinationStore()), func(sidecar.Id) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if state := world.repoState(world.source); state != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Fatalf("the source is %s", state)
	}
}

// Another device of the person's finds the repo that the first one closed, from each step, once a day has gone by, and goes
// on with it under the same id. Before that day it leaves it alone, and one whose record it has itself.
func TestAnotherDeviceFindsAPartFromEveryStep(t *testing.T) {
	for _, kill := range []sidecar.StorageMigrateBarrier{
		storagePartKillArrival, sidecar.StorageMigrateBarrierFinal, sidecar.StorageMigrateBarrierVerify,
	} {
		func() {
			defer nameTestCase(t, "gone at "+string(kill))()
			world := newPartWorld(t, true)
			if kill == storagePartKillArrival {
				world.arriveError = errors.New("the other store answers nothing")
			}
			world.stoppedPart(kill)
			world.arriveError = nil
			stores := world.partStores(world.destination)
			mine := []*sidecar.SidecarMigrationRepo{{RepoId: world.repoId, Admin: true}}
			look := func(after time.Duration, known bool) (*sidecar.Id, int, bool) {
				t.Helper()
				takenId, repos, remains, err := sidecar.LookAtStoragePart(world.ctx, stores, mine, world.clock.Now().Add(after), func(sidecar.Id) bool { return known })
				if err != nil {
					t.Fatal(err)
				}
				return takenId, len(repos), remains
			}
			if takenId, count, remains := look(time.Hour, false); takenId != nil || count != 0 || !remains {
				t.Fatalf("after an hour: %v, %d, %t", takenId, count, remains)
			}
			if takenId, count, remains := look(48*time.Hour, true); takenId != nil || count != 0 || !remains {
				t.Fatalf("its own: %v, %d, %t", takenId, count, remains)
			}
			if takenId, count, _ := look(48*time.Hour, false); takenId == nil || *takenId != world.migrationId || count != 1 {
				t.Fatalf("after two days: %v, %d", takenId, count)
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
