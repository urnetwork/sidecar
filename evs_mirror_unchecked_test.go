//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar_test

import (
	"errors"
	"io"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The indexes of the keys a mirror's copy of the world's slot holds, nil for no copy.
func (self *testErasureJudgedWorld) mirroredKeys(mirror *sidecar.EvsMirror) []uint32 {
	self.t.Helper()
	reader, err := mirror.Store().Open(sidecar.EvsMirrorSlotKey(self.slotId.Bytes()))
	if errors.Is(err, sidecar.ErrSidecarStoreAbsent) {
		return nil
	}
	if err != nil {
		self.t.Fatal(err)
	}
	defer reader.Close()
	slotBytes, err := io.ReadAll(reader)
	if err != nil {
		self.t.Fatal(err)
	}
	slot, err := sidecar.EvsDecodeSlotObject(slotBytes)
	if err != nil {
		self.t.Fatal(err)
	}
	keyIndexes := []uint32{}
	for _, slotKey := range slot.GetKeys() {
		keyIndexes = append(keyIndexes, slotKey.GetKeyIndex())
	}
	return keyIndexes
}

func (self *testErasureJudgedWorld) mirror(client *sidecar.EvsClient) *sidecar.EvsMirror {
	self.t.Helper()
	mirror, err := sidecar.NewEvsMirror(client, self.repoId, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	return mirror
}

// A sync takes erased ERASEs and leaves waiting ones, after which the copy holds the keys at keyIndexes.
func (self *testErasureJudgedWorld) wantMirrored(name string, mirror *sidecar.EvsMirror, erased int, waiting int, keyIndexes ...uint32) {
	self.t.Helper()
	result, err := mirror.Sync(self.t.Context())
	if err != nil {
		self.t.Fatalf("%s: %v", name, err)
	}
	if result.ErasureCount != erased || result.WaitingErasureCount != waiting {
		self.t.Errorf("%s: %d ERASEs taken and %d wait, not %d and %d", name, result.ErasureCount, result.WaitingErasureCount, erased, waiting)
	}
	if held := self.mirroredKeys(mirror); !slices.Equal(held, keyIndexes) {
		self.t.Errorf("%s: the copy holds the keys %v, not %v", name, held, keyIndexes)
	}
}

// The key a removed device's ERASE names stays in a mirror's copy, the last one there is, until a person's own ERASE
// names it or its signer is an admin again; what a good device erases meanwhile goes from the same copy.
func TestEvsMirrorKeepsWhatAnUncheckedEraseNames(t *testing.T) {
	world := newTestErasureJudgedWorld(t)
	store := sidecartest.NewFakeStore().Root()
	mirror := world.mirror(world.newClient(world.ownerId, store))
	world.wantMirrored("before any ERASE", mirror, 0, 0, 0, 1, 2)
	world.erase(world.phoneId, 0)
	world.remove(world.phoneId)
	world.authLog.Retain(world.Pin().GetVersion())
	world.wantMirrored("after the removed phone's ERASE", mirror, 0, 1, 0, 1, 2)
	world.wantMirrored("at the next sync", mirror, 0, 1, 0, 1, 2)
	if _, err := mirror.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	coverage, err := mirror.Coverage(t.Context())
	if err != nil || !coverage.Full || coverage.WaitingErasureCount != 1 {
		t.Fatalf("with an ERASE that waits: %+v %v", coverage, err)
	}
	world.erase(world.ownerId, 1)
	world.wantMirrored("after the owner's ERASE of another key", mirror, 1, 1, 0, 2)
	// a mirror kept from now on holds what evs does, and is whole
	fresh := world.mirror(world.newClient(world.ownerId, sidecartest.NewFakeStore().Root()))
	world.wantMirrored("a mirror begun now", fresh, 1, 1, 2)

	// after a restart it is one of the removed phone's, and an answer that names another version changes nothing
	restarted := world.mirror(world.newClient(world.ownerId, store))
	waiting, err := restarted.WaitingErasures()
	if err != nil || len(waiting) != 1 || waiting[0].EraserSidecarId != world.phoneId {
		t.Fatalf("what waits: %v %v", waiting, err)
	}
	if err := restarted.EraseWaiting(t.Context(), []uint64{waiting[0].Version + 1}); err != nil {
		t.Fatal(err)
	}
	world.wantMirrored("after an answer to another", restarted, 0, 1, 0, 2)
	if err := restarted.EraseWaiting(t.Context(), []uint64{waiting[0].Version}); err != nil {
		t.Fatal(err)
	}
	world.wantMirrored("after the person said to erase it", restarted, 0, 0, 2)
	if waiting, err = restarted.WaitingErasures(); err != nil || len(waiting) != 0 {
		t.Fatalf("what waits after the answer: %v %v", waiting, err)
	}
	world.erase(world.ownerId, 2)
	world.wantMirrored("with every key erased", restarted, 1, 0)
	world.wantMirrored("with every key erased, a mirror begun before", fresh, 1, 1)
	if coverage, err = restarted.Coverage(t.Context()); err != nil || coverage.MissingCount != 0 || coverage.StaleSlotCount != 0 {
		t.Fatalf("with every key erased: %+v %v", coverage, err)
	}
}

// An ERASE that waited is taken once its signer is an admin again.
func TestEvsMirrorTakesAnEraseOnceItsSignerCounts(t *testing.T) {
	world := newTestErasureJudgedWorld(t)
	mirror := world.mirror(world.newClient(world.ownerId, sidecartest.NewFakeStore().Root()))
	world.wantMirrored("before any ERASE", mirror, 0, 0, 0, 1, 2)
	world.erase(world.phoneId, 0)
	world.remove(world.phoneId)
	world.authLog.Retain(world.Pin().GetVersion())
	world.wantMirrored("after the removed phone's ERASE", mirror, 0, 1, 0, 1, 2)
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		delete(world.removedAt, world.phoneId)
	}()
	if err := world.Grant(world.repoId, world.phoneId, sidecartest.RecordStreamsScope{Read: true, Write: true, Admin: true}); err != nil {
		t.Fatal(err)
	}
	world.wantMirrored("with the phone admitted again", mirror, 1, 0, 1, 2)
	world.wantMirrored("at the next sync", mirror, 0, 0, 1, 2)
}

// The copy a storage move keeps of its source follows the same rule, round after round.
func TestStorageMigrationKeepsWhatAnUncheckedEraseNames(t *testing.T) {
	world := newTestErasureJudgedWorld(t)
	migrationId := sidecar.NewId()
	client := world.newClient(world.ownerId, sidecartest.NewFakeStore().Root())
	want := func(name string, erased int, waiting int, keyIndexes ...uint32) {
		t.Helper()
		mirror, result, err := sidecar.SyncEvsMigrationForTest(t.Context(), client, world.repoId, migrationId)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if result.ErasureCount != erased || result.WaitingErasureCount != waiting {
			t.Errorf("%s: %d ERASEs taken and %d wait, not %d and %d", name, result.ErasureCount, result.WaitingErasureCount, erased, waiting)
		}
		if held := world.mirroredKeys(mirror); !slices.Equal(held, keyIndexes) {
			t.Errorf("%s: the copy holds the keys %v, not %v", name, held, keyIndexes)
		}
	}
	want("the first round", 0, 0, 0, 1, 2)
	world.erase(world.phoneId, 0)
	world.remove(world.phoneId)
	world.authLog.Retain(world.Pin().GetVersion())
	want("after the removed phone's ERASE", 0, 1, 0, 1, 2)
	world.erase(world.ownerId, 1)
	want("after the owner's ERASE of another key", 1, 0, 0, 2)
	world.erase(world.ownerId, 2)
	want("after the owner's ERASE of the last key evs held", 1, 0, 0)
}
