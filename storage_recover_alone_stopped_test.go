//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// A restore that stopped, given up (storage_recover_alone_stopped.go): only what it wrote goes, and only where its mark says
// that it did. The room that a restore needs. Synthetic values only.

import (
	"errors"
	"testing"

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

// Nothing goes from a store that isn't a stopped restore of this device: one with objects and no mark, one that is restored,
// and one with another device's mark.
func TestStorageRestoreAloneGivesUpNothingElse(t *testing.T) {
	for name, mark := range map[string]func(test *storageStoppedTest) *StorageRecoveryRecord{
		"no mark": func(test *storageStoppedTest) *StorageRecoveryRecord { return nil },
		"restored": func(test *storageStoppedTest) *StorageRecoveryRecord {
			return test.record(StorageRecoveryRestored, test.thisId)
		},
		"another device's mark": func(test *storageStoppedTest) *StorageRecoveryRecord {
			return test.record(StorageRecoveryRestoring, NewId())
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
