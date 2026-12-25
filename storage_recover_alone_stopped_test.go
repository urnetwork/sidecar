//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// A restore that stopped, given up (storage_recover_alone_stopped.go): only what it wrote goes, and only where its mark says
// that it did. The room that a restore needs. Synthetic values only.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

type storageStoppedTest struct {
	t         *testing.T
	sidecar   *Sidecar
	component *storageComponent
	thisId    Id
}

// A device whose island is open and holds nothing.
func newStorageStoppedTest(t *testing.T) *storageStoppedTest {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	sidecar.setIdentity(nil, &SidecarIdentity{SidecarId: thisId, NetworkId: testNetworkId})
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
	}); err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, sidecar, true)
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component}}
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	if component.Service() == nil {
		t.Fatal("the island did not open")
	}
	return &storageStoppedTest{t: t, sidecar: sidecar, component: component, thisId: thisId}
}

// Leaves the store as a restore does that stopped in phase, with objects of bodies and record as its mark, nil for none.
func (self *storageStoppedTest) leave(record *StorageRecoveryRecord, bodies map[string]string) {
	self.t.Helper()
	ctx := self.t.Context()
	if err := self.component.restoreAlone(ctx, testNetworkId, func(backend *StorageBackend) error {
		if record != nil {
			if err := writeStorageRecovery(ctx, backend, record); err != nil {
				return err
			}
		}
		cluster, err := backend.BlobStore().FirstCluster()
		if err != nil {
			return err
		}
		for key, body := range bodies {
			if _, err := cluster.PutIfNoneMatch(ctx, key, []byte(body), nil); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		self.t.Fatal(err)
	}
}

// How many objects the store has, and whether a mark is there.
func (self *storageStoppedTest) left() (objectCount int, marked bool) {
	self.t.Helper()
	ctx := self.t.Context()
	if err := self.component.restoreAlone(ctx, testNetworkId, func(backend *StorageBackend) error {
		objects, _, err := backend.ListObjects(ctx, "", 1000)
		if err != nil {
			return err
		}
		objectCount = len(objects)
		switch _, err := readStorageRecovery(ctx, backend, testNetworkId); {
		case err == nil:
			marked = true
		case !errors.Is(err, ErrStorageRecoveryAbsent):
			return err
		}
		return nil
	}); err != nil {
		self.t.Fatal(err)
	}
	return
}

func (self *storageStoppedTest) record(phase StorageRecoveryPhase, sidecarId Id) *StorageRecoveryRecord {
	return &StorageRecoveryRecord{
		RecoveryId: NewId(), NetworkId: testNetworkId, ExportId: NewId(), GenesisSha256: make([]byte, 32), FloorVersion: 1, FloorChain: make([]byte, 32),
		Phase: phase, Alone: &StorageRecoverAlone{SidecarId: sidecarId, MemberId: NewId(), KeySha256: make([]byte, 32)}, ExportTimeMs: 1_700_000_000_000,
	}
}

func TestStorageRestoreAloneGivesUpWhatStopped(t *testing.T) {
	test := newStorageStoppedTest(t)
	ctx := t.Context()
	bodies := map[string]string{}
	for i := range 2*storageRestoreGiveUpPageCount + 3 {
		bodies["seg/"+NewId().String()] = string(make([]byte, i%7))
	}
	test.leave(test.record(StorageRecoveryRestoring, test.thisId), bodies)
	if test.component.Service() != nil || !test.component.restoreStopped() {
		t.Fatal("a store with a stopped restore opened")
	}
	unfinished, err := test.sidecar.StorageRestoreAloneUnfinished(ctx)
	if err != nil || unfinished.ExportTime.UnixMilli() != 1_700_000_000_000 || unfinished.WrittenByteCount <= 0 {
		t.Fatalf("what stopped: %+v, %v", unfinished, err)
	}
	if err := test.sidecar.StorageRestoreAloneGiveUp(ctx, SidecarActUnconfirmed); err == nil {
		t.Fatal("given up without the person's word")
	}
	if objectCount, marked := test.left(); objectCount != len(bodies) || !marked {
		t.Fatalf("a refused give-up left %d of %d objects, the mark %t", objectCount, len(bodies), marked)
	}
	if err := test.sidecar.StorageRestoreAloneGiveUp(ctx, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if test.component.Service() == nil {
		t.Fatal("the empty store did not open")
	}
	if objectCount, marked := test.left(); objectCount != 0 || marked {
		t.Fatalf("%d objects are left, the mark %t", objectCount, marked)
	}
	if err := test.sidecar.StorageRestoreAloneGiveUp(ctx, SidecarActConfirmed); !errors.Is(err, ErrStorageRecoveryAbsent) {
		t.Fatalf("a second give-up: %v", err)
	}
}

// The person signed out while it was stopped and in again, so its mark names the device this one was before: what stopped is
// shown and given up all the same.
func TestStorageRestoreAloneGivesUpAfterANewSignIn(t *testing.T) {
	test := newStorageStoppedTest(t)
	run := test.run()
	test.leave(test.record(StorageRecoveryRestoring, NewId()), map[string]string{"seg/restored": "restored"})
	standing, err := run.Standing(t.Context())
	if err != nil || standing.Phase != StorageRestoreAloneStopped || standing.Unfinished == nil || standing.Unfinished.WrittenByteCount <= 0 {
		t.Fatalf("where it stands: %+v, %v", standing, err)
	}
	if err := run.GiveUp(t.Context(), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if objectCount, marked := test.left(); objectCount != 0 || marked || test.component.Service() == nil {
		t.Fatalf("%d objects are left, the mark %t", objectCount, marked)
	}
}

// A give-up that is cut leaves a stopped restore with less in it, which the next one finishes.
func TestStorageRestoreAloneGiveUpCutInTheMiddle(t *testing.T) {
	const objectCount, cutCount = 9, 4
	test := newStorageStoppedTest(t)
	bodies := map[string]string{}
	for range objectCount {
		bodies["seg/"+NewId().String()] = "restored"
	}
	test.leave(test.record(StorageRecoveryRestoring, test.thisId), bodies)
	ctx, cut := context.WithCancel(t.Context())
	defer cut()
	removedCount := 0
	ctx = context.WithValue(ctx, workProgressKey{}, func() {
		if removedCount += 1; removedCount == cutCount {
			cut()
		}
	})
	err := test.component.restoreAlone(t.Context(), testNetworkId, func(backend *StorageBackend) error {
		record, err := readStorageRecovery(t.Context(), backend, testNetworkId)
		if err != nil {
			return err
		}
		return removeStoppedRestore(ctx, backend, record)
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("the cut give-up: %v", err)
	}
	if leftCount, marked := test.left(); leftCount != objectCount-cutCount || !marked {
		t.Fatalf("the cut left %d objects, the mark %t", leftCount, marked)
	}
	if test.component.Service() != nil || !test.component.restoreStopped() {
		t.Fatal("a store with a cut give-up opened")
	}
	if err := test.sidecar.StorageRestoreAloneGiveUp(t.Context(), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if leftCount, marked := test.left(); leftCount != 0 || marked || test.component.Service() == nil {
		t.Fatalf("%d objects are left, the mark %t", leftCount, marked)
	}
}

// Nothing goes from a store that isn't a stopped restore: one with objects and no mark, one that is restored, and one that
// another device gave its log.
func TestStorageRestoreAloneGivesUpNothingElse(t *testing.T) {
	for name, mark := range map[string]func(test *storageStoppedTest) *StorageRecoveryRecord{
		"no mark": func(test *storageStoppedTest) *StorageRecoveryRecord { return nil },
		"restored": func(test *storageStoppedTest) *StorageRecoveryRecord {
			return test.record(StorageRecoveryRestored, test.thisId)
		},
		"no device's mark": func(test *storageStoppedTest) *StorageRecoveryRecord {
			record := test.record(StorageRecoveryRestoring, test.thisId)
			record.Alone = nil
			return record
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := newStorageStoppedTest(t)
			record := mark(test)
			test.leave(record, map[string]string{"seg/kept": "kept"})
			if err := test.sidecar.StorageRestoreAloneGiveUp(t.Context(), SidecarActConfirmed); !errors.Is(err, ErrStorageRecoveryAbsent) && !errors.Is(err, ErrStorageRecoveryOther) {
				t.Errorf("the give-up: %v", err)
			}
			if _, err := test.sidecar.StorageRestoreAloneUnfinished(t.Context()); !errors.Is(err, ErrStorageRecoveryAbsent) && !errors.Is(err, ErrStorageRecoveryOther) {
				t.Errorf("what stopped: %v", err)
			}
			if objectCount, marked := test.left(); objectCount != 1 || marked != (record != nil) {
				t.Errorf("%d objects are left, the mark %t", objectCount, marked)
			}
		})
	}
}

// The component's run, as a host has it.
func (self *storageStoppedTest) run() *StorageRestoreAloneRun {
	self.component.restoreRun = newStorageRestoreAloneRun(self.sidecar)
	return self.component.restoreRun
}

const storageRunTestByteCount = 1_000_000

// Stands for an export that was checked whole.
func (self *StorageRestoreAloneRun) offerForTest() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.offer = &StorageImportOffer{Reader: &StorageExportReader{byteCount: storageRunTestByteCount, manifest: &protocol.EvsStoreManifest{ObjectCount: 1}}}
	self.state.Export = &StorageRestoreAloneExport{ByteCount: storageRunTestByteCount, Room: &StorageRestoreAloneRoom{NeedByteCount: 1, FreeByteCount: 1 << 40}}
}

// Begins act with work that lasts until it is ended.
func (self *StorageRestoreAloneRun) beginForTest(t *testing.T, act StorageRestoreAloneAct) {
	t.Helper()
	begun := make(chan struct{})
	if err := self.begin(act, StorageRestoreAloneRunState{Act: act, Export: self.State().Export}, func(ctx context.Context, running *storageRestoreAloneRunning) error {
		close(begun)
		<-ctx.Done()
		return ctx.Err()
	}); err != nil {
		t.Fatal(err)
	}
	<-begun
}

// What runs ends as the store is locked. The checked export stays while the network does, and goes with it.
func TestStorageRestoreAloneRunEndsAtTheLock(t *testing.T) {
	test := newStorageStoppedTest(t)
	run := test.run()
	for _, networkEnded := range []bool{false, true} {
		run.offerForTest()
		run.beginForTest(t, StorageRestoreAloneActRestore)
		if networkEnded {
			test.sidecar.stateLock.Lock()
			test.sidecar.networkId, test.sidecar.identity = nil, nil
			test.sidecar.stateLock.Unlock()
		}
		test.component.Locked()
		if state := run.State(); state.Act != StorageRestoreAloneActNone || state.Err != nil || (state.Export == nil) != networkEnded {
			t.Fatalf("after the lock, the network ended %t: %+v", networkEnded, state)
		}
	}
	if err := run.begin(StorageRestoreAloneActRestore, StorageRestoreAloneRunState{}, nil); !errors.Is(err, ErrStorageRestoreAloneNoExport) {
		t.Fatalf("a restore of an export that went with its network: %v", err)
	}
	run.close()
	if err := run.begin(StorageRestoreAloneActCheck, StorageRestoreAloneRunState{}, nil); !errors.Is(err, ErrSidecarClosed) {
		t.Fatalf("a check after the close: %v", err)
	}
}

// A sign-out that is refused leaves a restore running. One that is agreed to ends it before anything is signed, lets none
// begin, and reads the storage again, since the restore may have finished just before.
func TestASignOutEndsARestoreThatRuns(t *testing.T) {
	test := newStorageStoppedTest(t)
	run := test.run()
	held := &SidecarLogoutStorage{State: SidecarLogoutStorageUnknown}
	setTestLogoutStorage(t, held)
	run.offerForTest()
	run.beginForTest(t, StorageRestoreAloneActRestore)
	if _, _, err := test.sidecar.agreedLogoutStorage(t.Context(), testNetworkId, &SidecarLogoutArgs{}); !errors.Is(err, ErrSidecarLogoutStorageUnknown) {
		t.Fatalf("a sign-out that nobody agreed to: %v", err)
	}
	if run.State().Act != StorageRestoreAloneActRestore {
		t.Fatal("a refused sign-out ended the restore")
	}
	storage, release, err := test.sidecar.agreedLogoutStorage(t.Context(), testNetworkId, testLogoutKeeps)
	if err != nil || storage.State != SidecarLogoutStorageUnknown || run.State().Act != StorageRestoreAloneActNone {
		t.Fatalf("an agreed sign-out: %+v, %v, the run %+v", storage, err, run.State())
	}
	if err := run.begin(StorageRestoreAloneActRestore, StorageRestoreAloneRunState{}, nil); !errors.Is(err, ErrSidecarClosed) {
		t.Fatalf("a restore while the sign-out lands: %v", err)
	}
	release()

	// the sign-out failed, so the person goes on, and this one finishes before the next is agreed to
	readCount := 0
	sidecarLogoutStorage = func(ctx context.Context, sidecar *Sidecar, networkId Id) (*SidecarLogoutStorage, error) {
		if readCount += 1; readCount == 1 {
			return held, nil
		}
		return &SidecarLogoutStorage{State: SidecarLogoutStorageShared}, nil
	}
	run.beginForTest(t, StorageRestoreAloneActRestore)
	if _, _, err := test.sidecar.agreedLogoutStorage(t.Context(), testNetworkId, testLogoutKeeps); !errors.Is(err, ErrSidecarLogoutStorageShared) || readCount != 2 {
		t.Fatalf("a sign-out from a restored store: %v after %d readings", err, readCount)
	}
	run.beginForTest(t, StorageRestoreAloneActRestore)
	run.close()
}

// A checked export stays over a give-up, needs its whole room again, and is no longer refused for what stopped. Nothing is
// given up while a restore waits for its turn.
func TestStorageRestoreAloneRunKeepsTheExportOverAGiveUp(t *testing.T) {
	test := newStorageStoppedTest(t)
	run := test.run()
	run.offerForTest()
	run.beginForTest(t, StorageRestoreAloneActRestore)
	if err := run.GiveUp(t.Context(), SidecarActConfirmed); !errors.Is(err, ErrStorageRestoreAloneRuns) {
		t.Fatalf("a give-up beside a restore: %v", err)
	}
	run.Cancel()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := run.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("the cancelled restore: %v", err)
	}
	test.leave(test.record(StorageRecoveryRestoring, test.thisId), map[string]string{"seg/restored": "restored"})
	run.stateLock.Lock()
	run.state.ErrAct, run.state.Err = StorageRestoreAloneActRestore, ErrStorageRecoveryOther
	run.stateLock.Unlock()
	if err := run.GiveUp(t.Context(), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	state := run.State()
	if state.Err != nil || state.ErrAct != StorageRestoreAloneActNone || state.Export == nil || state.Export.Room.NeedByteCount != storageRunTestByteCount+storageRestoreObjectOverheadByteCount {
		t.Fatalf("after the give-up: %+v", state)
	}
}

// The room counts what is still to come, with what each object takes beside its bytes, and an unknown disk refuses nothing.
func TestStorageRestoreRoom(t *testing.T) {
	const byteCount, objectCount = 1_000_000, 10
	offer := &StorageImportOffer{Reader: &StorageExportReader{byteCount: byteCount, manifest: &protocol.EvsStoreManifest{ObjectCount: objectCount}}}
	whole := int64(byteCount + objectCount*storageRestoreObjectOverheadByteCount)
	for _, c := range []struct {
		name     string
		written  int64
		space    *StorageDiskSpace
		spaceErr error
		need     int64
		free     int64
		fits     bool
	}{
		{name: "just enough", space: &StorageDiskSpace{ByteCount: 1 << 40, FreeByteCount: whole}, need: whole, free: whole, fits: true},
		{name: "a byte too little", space: &StorageDiskSpace{ByteCount: 1 << 40, FreeByteCount: whole - 1}, need: whole, free: whole - 1},
		{name: "half is there", written: byteCount / 2, space: &StorageDiskSpace{ByteCount: 1 << 40, FreeByteCount: whole / 2}, need: whole / 2, free: whole / 2, fits: true},
		{name: "all is there", written: byteCount, space: &StorageDiskSpace{ByteCount: 1 << 40}, fits: true},
		{name: "more is there", written: 2 * byteCount, space: &StorageDiskSpace{ByteCount: 1 << 40}, fits: true},
		{name: "a disk that doesn't say", space: &StorageDiskSpace{}, need: whole, free: -1, fits: true},
		{name: "a disk that fails", spaceErr: errors.New("planted"), need: whole, free: -1, fits: true},
	} {
		room := storageRestoreRoom(offer, c.written, func() (*StorageDiskSpace, error) { return c.space, c.spaceErr })
		if room.NeedByteCount != c.need || room.FreeByteCount != c.free || room.Fits() != c.fits {
			t.Errorf("%s: %+v", c.name, room)
		}
	}
}
