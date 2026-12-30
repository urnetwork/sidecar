//go:build !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A network's stores at two places are apart: one goes and is counted without the other, a removal cut short or asked for
// again answers nil, and an erase of the network takes both. sidecar.json keeps the place with the record.
func TestAStoreAtAPlaceGoesAlone(t *testing.T) {
	osBackend, err := newSidecarOsBackend(t.TempDir(), syncOsDirectory)
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, osBackend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	networkId, placeId, otherNetworkId := testNetworkId, NewId(), NewId()
	files := map[string]int{
		storePlaceName(networkId, Id{}):      3,
		storePlaceName(networkId, placeId):   5,
		storePlaceName(networkId, NewId()):   7,
		storePlaceName(otherNetworkId, Id{}): 11,
	}
	path := func(name string) string {
		return filepath.Join(osBackend.directory, storeTreeName, name, "seg", "object")
	}
	for name, byteCount := range files {
		if err := os.MkdirAll(filepath.Dir(path(name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path(name), make([]byte, byteCount), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if first, second, all := osBackend.networkStoreByteCountAt(networkId, Id{}), osBackend.networkStoreByteCountAt(networkId, placeId),
		osBackend.networkStoresByteCount(networkId, nil); first != 3 || second != 5 || all != 15 {
		t.Fatalf("the sizes %d, %d and %d", first, second, all)
	}
	for range 2 {
		if err := instance.removeStoreAt(networkId, placeId); err != nil {
			t.Fatal(err)
		}
	}
	requireError(t, instance.removeStoreAt(Id{}, placeId), ErrSidecarStoreName)
	for name := range files {
		_, err := os.Stat(path(name))
		if gone := os.IsNotExist(err); gone != (name == storePlaceName(networkId, placeId)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := osBackend.eraseNetworkStores(networkId, nil); err != nil {
		t.Fatal(err)
	}
	if left := osBackend.networkStoresByteCount(networkId, nil); left != 0 || osBackend.networkStoresByteCount(otherNetworkId, nil) != 11 {
		t.Fatalf("%d bytes left after the erase, or another network's went", left)
	}

	document := instance.currentDocument().clone()
	document.NetworkRecords[0].StorePlaceId = placeId
	encoded, err := document.encode()
	if err != nil {
		t.Fatal(err)
	}
	read, err := decodeStateDocument(encoded)
	if err != nil || read.NetworkRecords[0] != document.NetworkRecords[0] {
		t.Fatalf("the record read back: %+v, %v", read, err)
	}
}

// The new device goes on in the old storage only where its log can take it: one that never began, that knows it already, or
// that another device of a person uses. Where only devices whose keys are kept here stand in it, nobody could let it in.
func TestAStoreTakesANewDeviceOnlyWhereSomebodyCanLetItIn(t *testing.T) {
	net := newTestConfigNet(t)
	newDevice := net.device("replacement", net.ownerMemberId)
	keptIds := []Id{testConfigId("an older one"), net.owner.sidecarId}
	if !storeTakesDevice(nil, newDevice.sidecarId, keptIds) {
		t.Error("a store that never began")
	}
	if storeTakesDevice(net.log.State(), newDevice.sidecarId, keptIds) {
		t.Error("a log that names only the old device")
	}
	if !storeTakesDevice(net.log.State(), newDevice.sidecarId, nil) {
		t.Error("a log whose device isn't kept here, so it is elsewhere and can let this one in")
	}
	net.admitDevice(net.owner, newDevice, 0)
	if !storeTakesDevice(net.log.State(), newDevice.sidecarId, keptIds) {
		t.Error("a log that knows the new device")
	}
	if !storeTakesDevice(net.log.State(), testConfigId("another replacement"), keptIds) {
		t.Error("a log that another device of the person uses")
	}
}

// A storage component of a device that started over in testNetworkId, on a disk of its own.
type testStorePlaceWorld struct {
	instance  *SidecarInstance
	component *storageComponent
	directory string
	record    SidecarNetworkRecord
}

func newTestStorePlaceWorld(t *testing.T) *testStorePlaceWorld {
	t.Helper()
	return newTestStorePlaceWorldAfter(t, func(document *sidecarStateDocument) {
		document.RetainedNetworks = append(document.RetainedNetworks,
			sidecarRetainedNetwork{NetworkId: testNetworkId, OldSidecarId: NewId(), ReplacementCommitted: true})
	})
}

// The same, with what came before in sidecar.json.
func newTestStorePlaceWorldAfter(t *testing.T, before func(document *sidecarStateDocument)) *testStorePlaceWorld {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	record := instance.Networks()[0]
	func() {
		instance.operationLock.Lock()
		defer instance.operationLock.Unlock()
		if err := instance.editDocumentWithLock(func(document *sidecarStateDocument) error {
			before(document)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}()
	sidecar := newTestStorageSidecar(t, instance, record.SidecarId)
	if err := sidecar.updateStorageStateRecord(func(state *StorageStateRecord) {
		state.LastMode, state.LastHolderId = string(StorageModeIsland), &record.SidecarId
	}); err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, sidecar, true)
	directory := t.TempDir()
	disk, err := NewStorageOsFs(directory)
	if err != nil {
		t.Fatal(err)
	}
	component.fs = disk
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component}}
	return &testStorePlaceWorld{instance: instance, component: component, directory: directory, record: record}
}

func (self *testStorePlaceWorld) open() *StorageService {
	self.component.Opened(&SidecarStoreEnv{NetworkId: self.record.NetworkId, Log: NewNoopLogger()})
	return self.component.Service()
}

// The place in sidecar.json, and the open store's directory, which have to agree.
func (self *testStorePlaceWorld) requirePlace(t *testing.T, service *StorageService, placeId Id) {
	t.Helper()
	if service == nil {
		t.Fatalf("no store opened: %v", self.component.openErr)
	}
	if place := self.instance.Networks()[0].StorePlaceId; place != placeId || service.Directory() != storePlaceName(self.record.NetworkId, placeId) {
		t.Fatalf("the place is %s and the store open is %s, want %s", place, service.Directory(), placeId)
	}
}

// The old device's storage doesn't read, so the new device starts its own beside it, stays there at the next opening and in
// its next generation, and never touches the old one. A sign-out then can't say what the old one holds, and takes neither
// for a move; a store of nobody here is one.
func TestANewDeviceStartsAStorageBesideAnOldOneItCantJoin(t *testing.T) {
	world := newTestStorePlaceWorld(t)
	file := filepath.Join(world.directory, storePlaceName(world.record.NetworkId, Id{}), "seg", "object")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("the old device's"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		world.requirePlace(t, world.open(), world.record.SidecarId)
		world.component.Locked()
	}
	next := world.record
	next.Generation, next.StorePlaceId = 2, Id{}
	if err := world.instance.commitNetworkRecord(next, false, nil); err != nil {
		t.Fatal(err)
	}
	world.requirePlace(t, world.open(), world.record.SidecarId)
	if held, err := world.component.logoutStorage(t.Context(), world.record.NetworkId); err != nil || held.State != SidecarLogoutStorageUnknown || held.Moving {
		t.Fatalf("a sign-out reads %+v, %v", held, err)
	}
	if err := os.Mkdir(filepath.Join(world.directory, storePlaceName(world.record.NetworkId, NewId())), 0o700); err != nil {
		t.Fatal(err)
	}
	if content, err := os.ReadFile(file); err != nil || !bytes.Equal(content, []byte("the old device's")) {
		t.Fatalf("the old storage holds %q, %v", content, err)
	}
	if err := os.RemoveAll(filepath.Dir(filepath.Dir(file))); err != nil {
		t.Fatal(err)
	}
	if held, err := world.component.logoutStorage(t.Context(), world.record.NetworkId); err != nil || held.State != SidecarLogoutStorageUnknown || !held.Moving {
		t.Fatalf("with a store of no device here a sign-out reads %+v, %v", held, err)
	}
}

// A new device whose storage stands beside an old one's joins the network's store. What it moves from is its own storage, at
// its own place, never the old device's.
func TestANewDeviceMovesFromItsOwnStorageBesideAnOldOne(t *testing.T) {
	world := newTestStorePlaceWorld(t)
	old := filepath.Join(world.directory, storePlaceName(world.record.NetworkId, Id{}))
	if err := os.MkdirAll(filepath.Join(old, "seg"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "seg", "object"), []byte("the old device's"), 0o600); err != nil {
		t.Fatal(err)
	}
	world.requirePlace(t, world.open(), world.record.SidecarId)
	names := func() []string {
		t.Helper()
		entries, err := os.ReadDir(old)
		if err != nil {
			t.Fatal(err)
		}
		names := []string{}
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		return names
	}
	// the look at whether this device can join it has been there
	before := names()
	sidecar, holderId := world.component.sidecar, NewId()
	source := StorageStoreRef{Mode: StorageModeIsland, HolderId: &world.record.SidecarId, GenesisSha256: bytes.Repeat([]byte{1}, 32)}
	if _, err := sidecar.StorageMigrations().Propose(t.Context(), &StorageMigrationProposal{
		MigrationId: NewId(), Reason: SidecarMigrationDesignated, Source: source,
		Destinations: []StorageStoreRef{{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: bytes.Repeat([]byte{2}, 32)}},
		Repos:        []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true}},
	}); err != nil {
		t.Fatal(err)
	}
	setTestStorageMode(t, sidecar, StorageModeNetwork, holderId)
	world.component.reconcile()
	opened := world.component.sourceService(source)
	if opened == nil || world.component.Service() != nil {
		t.Fatalf("the source is open: %t, a store in use: %t", opened != nil, world.component.Service() != nil)
	}
	if want := storePlaceName(world.record.NetworkId, world.record.SidecarId); opened.Directory() != want {
		t.Fatalf("the move's source is %s, want this device's own storage at %s", opened.Directory(), want)
	}
	if after := names(); !slices.Equal(after, before) {
		t.Fatalf("the old device's storage holds %q, and held %q before the move", after, before)
	}
}

// A sign-out left a storage that couldn't be read. The next sign-in there, a new device, isn't held up by it: it starts its
// own, the old one stays listed with its key, and only the person's delete takes it, and it alone. One that never began is
// the new device's again, and its note goes.
func TestASignInStartsAStorageBesideOneThatASignOutLeft(t *testing.T) {
	left := func(document *sidecarStateDocument) {
		document.LeftStores = append(document.LeftStores,
			sidecarLeftStores{NetworkId: testNetworkId, Kept: true, Elsewhere: true, LeftAtMillis: 7, SidecarIds: []Id{NewId()}})
	}
	world := newTestStorePlaceWorldAfter(t, left)
	old := filepath.Join(world.directory, storePlaceName(testNetworkId, Id{}))
	if err := os.MkdirAll(filepath.Join(old, "seg"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "seg", "object"), []byte("no store"), 0o600); err != nil {
		t.Fatal(err)
	}
	if kept := world.instance.KeptStorage(); len(kept) != 0 {
		t.Fatalf("before the store opened: %+v", kept)
	}
	requireError(t, world.component.sidecar.DeleteKeptStorage(t.Context(), testNetworkId, SidecarActConfirmed, false), ErrSidecarNoKeptStorage)
	service := world.open()
	world.requirePlace(t, service, world.record.SidecarId)
	want := SidecarKeptStorage{Key: testNetworkId.String(), NetworkId: testNetworkId, Reason: SidecarKeptStorageSignOut, KeptAtMs: 7}
	if kept := world.instance.KeptStorage(); len(kept) != 1 || kept[0] != want {
		t.Fatalf("beside the new storage: %+v", kept)
	}
	if held, err := world.component.logoutStorage(t.Context(), testNetworkId); err != nil || held.State != SidecarLogoutStorageUnknown || held.Moving {
		t.Fatalf("a sign-out reads %+v, %v", held, err)
	}
	if err := world.component.sidecar.DeleteKeptStorage(t.Context(), testNetworkId, SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Errorf("the old storage stands: %v", err)
	}
	if _, err := os.Stat(filepath.Join(world.directory, service.Directory())); err != nil || len(world.instance.currentDocument().LeftStores) != 0 {
		t.Errorf("the new storage: %v, the notes: %+v", err, world.instance.currentDocument().LeftStores)
	}

	world = newTestStorePlaceWorldAfter(t, left)
	world.requirePlace(t, world.open(), Id{})
	if kept := world.instance.KeptStorage(); len(kept) != 0 || len(world.instance.currentDocument().LeftStores) != 0 {
		t.Fatalf("back in the first place: %+v", kept)
	}
}

// An old device's storage is listed once the device in place has another one, by a key of its own.
func TestKeptStorageListsAnOldDevicesOnceTheNewOneHasItsOwn(t *testing.T) {
	oldSidecarId := NewId()
	world := newTestStorePlaceWorldAfter(t, func(document *sidecarStateDocument) {
		document.RetainedNetworks = append(document.RetainedNetworks,
			sidecarRetainedNetwork{NetworkId: testNetworkId, OldSidecarId: oldSidecarId, RetainedAtMillis: 9, ReplacementCommitted: true})
	})
	if kept := world.instance.KeptStorage(); len(kept) != 0 {
		t.Fatalf("while both have one place: %+v", kept)
	}
	if err := world.instance.setStorePlace(testNetworkId, world.record.SidecarId, world.record.SidecarId); err != nil {
		t.Fatal(err)
	}
	kept := world.instance.KeptStorage()
	if len(kept) != 1 || kept[0].Reason != SidecarKeptStorageStartOver || kept[0].OldSidecarId != oldSidecarId || !kept[0].CanUse || kept[0].KeptAtMs != 9 || kept[0].Key == "" {
		t.Fatalf("beside the new one: %+v", kept)
	}
	requireError(t, world.component.sidecar.DeleteKeptStorage(t.Context(), testNetworkId, SidecarActConfirmed, false), ErrSidecarNoKeptStorage)
}

// An old device's storage goes only by the person's yes, never an agent's, and only while nobody else uses it and it reads:
// it alone, with the old device and with any other old one that went on in it. The new device's own stays open beside it.
func TestAnOldDevicesStorageGoesOnlyWhileNobodyElseUsesIt(t *testing.T) {
	read := sidecarStorageAt
	t.Cleanup(func() { sidecarStorageAt = read })
	oldIds := []Id{NewId(), NewId()}
	world := newTestStorePlaceWorldAfter(t, func(document *sidecarStateDocument) {
		for _, oldSidecarId := range oldIds {
			document.RetainedNetworks = append(document.RetainedNetworks,
				sidecarRetainedNetwork{NetworkId: testNetworkId, OldSidecarId: oldSidecarId, ReplacementCommitted: true})
		}
	})
	file := filepath.Join(world.directory, storePlaceName(testNetworkId, Id{}), "seg", "object")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("the old device's"), 0o600); err != nil {
		t.Fatal(err)
	}
	service := world.open()
	world.requirePlace(t, service, world.record.SidecarId)
	sidecar := world.component.sidecar
	kept := sidecar.KeptStorage()
	if len(kept) != 1 || kept[0].OldSidecarId != oldIds[1] {
		t.Fatalf("two old devices in one storage: %+v", kept)
	}
	key := kept[0].Key
	requireStays := func(when string, err error, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", when, err, want)
		}
		if _, err := os.Stat(file); err != nil || len(world.instance.currentDocument().RetainedNetworks) != 2 {
			t.Fatalf("%s: %v, %d old devices", when, err, len(world.instance.currentDocument().RetainedNetworks))
		}
	}
	deleteBy := func(key string, origin SidecarActOrigin, harnessAncestor bool) error {
		return sidecar.DeleteKeptStorageByKey(t.Context(), key, origin, harnessAncestor)
	}
	_, err := sidecar.KeptStorageContents(t.Context(), key)
	requireStays("what is in one that doesn't read", err, ErrSidecarKeptStorageUnread)
	requireStays("one that doesn't read", deleteBy(key, SidecarActConfirmed, false), ErrSidecarKeptStorageUnread)

	held := &SidecarLogoutStorage{State: SidecarLogoutStorageShared, FolderCount: 3}
	sidecarStorageAt = func(_ context.Context, _ *Sidecar, networkId Id, placeId Id) (*SidecarLogoutStorage, error) {
		if networkId != testNetworkId || placeId != (Id{}) {
			t.Errorf("read %s at %s", networkId, placeId)
		}
		return held, nil
	}
	if contents, err := sidecar.KeptStorageContents(t.Context(), key); err != nil || contents.State != SidecarLogoutStorageShared || contents.FolderCount != 3 {
		t.Errorf("what is in it: %+v, %v", contents, err)
	}
	requireStays("one that others use", deleteBy(key, SidecarActConfirmed, false), ErrSidecarKeptStorageShared)
	held.State = SidecarLogoutStorageUnknown
	requireStays("one that can't tell who uses it", deleteBy(key, SidecarActConfirmed, false), ErrSidecarKeptStorageUnread)
	held.State = SidecarLogoutStorageOwn
	requireStays("an agent's yes", deleteBy(key, SidecarActMcp, false), ErrSidecarActMode)
	requireStays("a yes from under an agent", deleteBy(key, SidecarActConfirmed, true), ErrSidecarActMode)
	requireStays("another key", deleteBy(key+"0", SidecarActConfirmed, false), ErrSidecarNoKeptStorage)

	if err := deleteBy(key, SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(world.directory, storePlaceName(testNetworkId, Id{}))); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the old storage stands: %v", err)
	}
	if left := world.instance.currentDocument().RetainedNetworks; len(left) != 0 || len(sidecar.KeptStorage()) != 0 {
		t.Errorf("%d old devices and %+v are left", len(left), sidecar.KeptStorage())
	}
	if world.component.Service() != service {
		t.Error("the new device's storage closed")
	}
	world.requirePlace(t, service, world.record.SidecarId)
	requireError(t, deleteBy(key, SidecarActConfirmed, false), ErrSidecarNoKeptStorage)
}

// A write of what this device recorded fails while its person deletes an old device's storage: the delete says that it can't
// read it, and the storage stays.
func TestAnOldDevicesStorageStaysWhereTheRecordsFail(t *testing.T) {
	read := sidecarStorageAt
	t.Cleanup(func() { sidecarStorageAt = read })
	world := newTestStorePlaceWorldAfter(t, func(document *sidecarStateDocument) {
		document.RetainedNetworks = append(document.RetainedNetworks,
			sidecarRetainedNetwork{NetworkId: testNetworkId, OldSidecarId: NewId(), ReplacementCommitted: true})
	})
	file := filepath.Join(world.directory, storePlaceName(testNetworkId, Id{}), "seg", "object")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("the old device's"), 0o600); err != nil {
		t.Fatal(err)
	}
	world.requirePlace(t, world.open(), world.record.SidecarId)
	sidecar := world.component.sidecar
	kept := sidecar.KeptStorage()
	if len(kept) != 1 {
		t.Fatalf("kept: %+v", kept)
	}
	document := world.instance.currentDocument()
	t.Cleanup(func() { world.instance.setDocument(document) })
	sidecarStorageAt = func(context.Context, *Sidecar, Id, Id) (*SidecarLogoutStorage, error) {
		world.instance.setDocument(nil)
		return &SidecarLogoutStorage{State: SidecarLogoutStorageOwn}, nil
	}
	requireError(t, sidecar.DeleteKeptStorageByKey(t.Context(), kept[0].Key, SidecarActConfirmed, false), ErrSidecarKeptStorageUnread)
	if _, _, err := sidecar.readOldStorage(t.Context(), kept[0]); !errors.Is(err, ErrSidecarKeptStorageUnread) {
		t.Errorf("what is in it: %v", err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Errorf("the old storage: %v", err)
	}
}

// The same write fails while a new device settles whose the storage is: nothing that is kept may go then.
func TestAnOldStorageIsNotSettledWhereTheRecordsFail(t *testing.T) {
	storeIsAt := sidecarStoreIsAt
	t.Cleanup(func() { sidecarStoreIsAt = storeIsAt })
	oldSidecarId := NewId()
	world := newTestStorePlaceWorldAfter(t, func(document *sidecarStateDocument) {
		document.RetainedNetworks = append(document.RetainedNetworks,
			sidecarRetainedNetwork{NetworkId: testNetworkId, OldSidecarId: oldSidecarId, ReplacementCommitted: true})
	})
	sidecar := world.component.sidecar
	if err := sidecar.updateStorageStateRecord(func(state *StorageStateRecord) {
		state.LastMode, state.LastHolderId = string(StorageModeNetwork), &oldSidecarId
	}); err != nil {
		t.Fatal(err)
	}
	document := world.instance.currentDocument()
	t.Cleanup(func() { world.instance.setDocument(document) })
	sidecarStoreIsAt = func(*Sidecar, Id, Id) (bool, error) {
		world.instance.setDocument(nil)
		return true, nil
	}
	requireError(t, sidecar.keepOldStorageApart(testNetworkId), errOldStorageUnsettled)
}

// After a start over the page says which storage the device goes on in, and only what is certain: its own once that was
// opened beside the old one, another device's once this one joined it, and nothing where the old device is still named as
// the holder or nobody started over.
func TestAStartOverSaysWhichStorageItGoesOnIn(t *testing.T) {
	oldSidecarId, otherId := NewId(), NewId()
	world := newTestStorePlaceWorldAfter(t, func(document *sidecarStateDocument) {
		document.RetainedNetworks = append(document.RetainedNetworks,
			sidecarRetainedNetwork{NetworkId: testNetworkId, OldSidecarId: oldSidecarId, ReplacementCommitted: true})
	})
	sidecar := world.component.sidecar
	requireStart := func(when string, want SidecarStorageStart) {
		t.Helper()
		if start := sidecar.StorageStart(); start != want {
			t.Errorf("%s: %q, want %q", when, start, want)
		}
	}
	requireStart("before its store opened", "")
	if err := world.instance.setStorePlace(testNetworkId, world.record.SidecarId, world.record.SidecarId); err != nil {
		t.Fatal(err)
	}
	requireStart("with a storage of its own", SidecarStorageStartOwn)
	for _, c := range []struct {
		when     string
		holderId Id
		want     SidecarStorageStart
	}{
		{when: "in another device's", holderId: otherId, want: SidecarStorageStartJoined},
		{when: "while the lost device is the holder", holderId: oldSidecarId},
		{when: "as the holder itself", holderId: world.record.SidecarId},
	} {
		if err := sidecar.updateStorageStateRecord(func(state *StorageStateRecord) {
			state.LastMode, state.LastHolderId = string(StorageModeNetwork), &c.holderId
		}); err != nil {
			t.Fatal(err)
		}
		requireStart(c.when, c.want)
	}

	never := newTestStorePlaceWorldAfter(t, func(*sidecarStateDocument) {})
	never.open()
	if start := never.component.sidecar.StorageStart(); start != "" {
		t.Errorf("a device that never started over: %q", start)
	}
}

// Nothing to join and nothing to leave alone: with no old storage, or one that never began, the first place is this
// device's. While something else has the old one open nothing is chosen, and the next opening asks again.
func TestANewDeviceTakesTheFirstPlaceOfAStorageThatNeverBegan(t *testing.T) {
	world := newTestStorePlaceWorld(t)
	world.requirePlace(t, world.open(), Id{})
	world.component.Locked()

	held, err := OpenStorageBackend(world.component.fs, storePlaceName(world.record.NetworkId, Id{}), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if service := world.open(); service != nil {
		t.Fatal("a store that something else has open was opened")
	}
	requireError(t, world.component.openErr, ErrStorageHeld)
	if place := world.instance.Networks()[0].StorePlaceId; place != (Id{}) {
		t.Fatalf("a place was chosen without reading the old storage: %s", place)
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	world.component.Locked()
	world.requirePlace(t, world.open(), Id{})
}

// The places of a network's devices here: the one in place first, then the old ones', newest first, each once.
func TestTheStorePlacesOfANetworksDevices(t *testing.T) {
	networkId, first, second := NewId(), NewId(), NewId()
	retained := func(networkId Id, sidecarId Id, placeId Id) sidecarRetainedNetwork {
		return sidecarRetainedNetwork{NetworkId: networkId, OldSidecarId: sidecarId, Record: SidecarNetworkRecord{NetworkId: networkId, SidecarId: sidecarId, StorePlaceId: placeId}}
	}
	document := &sidecarStateDocument{
		NetworkRecords:   []SidecarNetworkRecord{{NetworkId: networkId, StorePlaceId: second}},
		RetainedNetworks: []sidecarRetainedNetwork{retained(networkId, NewId(), Id{}), retained(networkId, first, first), retained(networkId, NewId(), first), retained(NewId(), NewId(), NewId())},
	}
	if placeIds := document.storePlaceIds(networkId); !slices.Equal(placeIds, []Id{second, first, {}}) {
		t.Fatalf("the places are %v", placeIds)
	}
}

// A device that came back while a newer one is set aside (owner decision 1245): it never opens that one's storage. It goes
// back to its own, or starts one at its own place where it had none, though the newer one's stands at the first.
func TestADeviceThatCameBackKeepsOutOfTheOtherOnesStorage(t *testing.T) {
	aside := func(placeId Id) func(document *sidecarStateDocument) {
		return func(document *sidecarStateDocument) {
			newer := document.NetworkRecords[0]
			newer.ClientId, newer.SidecarId, newer.ConnectInstanceId, newer.StorePlaceId = NewId(), NewId(), NewId(), placeId
			document.RetainedNetworks = append(document.RetainedNetworks, sidecarRetainedNetwork{
				NetworkId: testNetworkId, OldSidecarId: newer.SidecarId, ReplacementCommitted: true, MemberId: newer.MemberId, Record: newer, SetAside: true,
			})
		}
	}
	// the newer one has its own place, so the first is still this device's
	world := newTestStorePlaceWorldAfter(t, aside(NewId()))
	for range 2 {
		world.requirePlace(t, world.open(), Id{})
		world.component.Locked()
	}

	world = newTestStorePlaceWorldAfter(t, aside(Id{}))
	file := filepath.Join(world.directory, storePlaceName(testNetworkId, Id{}), "seg", "object")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("the newer device's"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		world.requirePlace(t, world.open(), world.record.SidecarId)
		world.component.Locked()
	}
	if content, err := os.ReadFile(file); err != nil || !bytes.Equal(content, []byte("the newer device's")) {
		t.Fatalf("the newer device's storage holds %q, %v", content, err)
	}
}

// Writes the store at the first place as a restore alone left it for sidecarId in phase, with one object.
func (self *testStorePlaceWorld) leaveRestore(t *testing.T, phase StorageRecoveryPhase, sidecarId Id) *StorageRecoveryRecord {
	t.Helper()
	backend, err := OpenStorageBackend(self.component.fs, storePlaceName(testNetworkId, Id{}), self.component.sidecar.clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	record := (&storageStoppedTest{}).record(phase, sidecarId)
	if err := writeStorageRecovery(t.Context(), backend, record); err != nil {
		t.Fatal(err)
	}
	cluster, err := backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.PutIfNoneMatch(t.Context(), "seg/restored", []byte("restored"), nil); err != nil {
		t.Fatal(err)
	}
	return record
}

// What a device leaves behind that signed out, or that lost its keys and was started over.
func testStorePlaceBefore(oldSidecarId Id) map[string]func(document *sidecarStateDocument) {
	return map[string]func(document *sidecarStateDocument){
		"after a sign-out": func(document *sidecarStateDocument) {
			document.LeftStores = append(document.LeftStores,
				sidecarLeftStores{NetworkId: testNetworkId, Kept: true, Elsewhere: true, LeftAtMillis: 7, SidecarIds: []Id{oldSidecarId}})
		},
		"after a start over": func(document *sidecarStateDocument) {
			document.RetainedNetworks = append(document.RetainedNetworks,
				sidecarRetainedNetwork{NetworkId: testNetworkId, OldSidecarId: oldSidecarId, ReplacementCommitted: true})
		},
	}
}

// A restore stopped, and the device after the one that began it finds it in its place: it is shown as stopped, the same
// words and export go on with it there, and a give-up empties the store that this device goes on in.
func TestANewDeviceFindsTheRestoreThatStopped(t *testing.T) {
	oldSidecarId := NewId()
	for name, before := range testStorePlaceBefore(oldSidecarId) {
		t.Log(name)
		world := newTestStorePlaceWorldAfter(t, before)
		sidecar := world.component.sidecar
		sidecar.setIdentity(nil, &SidecarIdentity{SidecarId: world.record.SidecarId, NetworkId: testNetworkId})
		left := world.leaveRestore(t, StorageRecoveryRestoring, oldSidecarId)
		if service := world.open(); service != nil {
			t.Fatalf("a store opened at %s", service.Directory())
		}
		if phase, _, err := sidecar.StorageRestoreAloneStatus(t.Context()); err != nil || phase != StorageRestoreAloneStopped {
			t.Fatalf("the restore is %q, %v", phase, err)
		}
		if unfinished, err := sidecar.StorageRestoreAloneUnfinished(t.Context()); err != nil || unfinished.WrittenByteCount <= 0 {
			t.Fatalf("what stopped: %+v, %v", unfinished, err)
		}
		if err := world.component.restoreAlone(t.Context(), testNetworkId, func(backend *StorageBackend) error {
			record, err := readStorageRecovery(t.Context(), backend, testNetworkId)
			if err == nil && record.RecoveryId != left.RecoveryId {
				t.Errorf("a restore here would go on with %s", record.RecoveryId)
			}
			return err
		}); err != nil {
			t.Fatalf("where a restore goes on: %v", err)
		}
		if kept := world.instance.KeptStorage(); len(kept) != 0 {
			t.Errorf("listed as kept beside this device's: %+v", kept)
		}
		if err := sidecar.StorageRestoreAloneGiveUp(t.Context(), SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		world.requirePlace(t, world.component.Service(), Id{})
		if objects, _, err := world.component.Service().Backend().ListObjects(t.Context(), "", 1); err != nil || len(objects) != 0 {
			t.Errorf("after the give-up: %+v, %v", objects, err)
		}
	}
}

// A restored storage waits locked for a device that is gone. The one after it goes on in it, and is asked for the words as
// one that filed nothing; a plan bought meanwhile hides none of it.
func TestANewDeviceFindsTheRestoredStorageThatWaits(t *testing.T) {
	oldSidecarId := NewId()
	for name, before := range testStorePlaceBefore(oldSidecarId) {
		t.Log(name)
		world := newTestStorePlaceWorldAfter(t, before)
		sidecar := world.component.sidecar
		sidecar.setIdentity(nil, &SidecarIdentity{SidecarId: world.record.SidecarId, NetworkId: testNetworkId})
		world.leaveRestore(t, StorageRecoveryRestored, oldSidecarId)
		world.requirePlace(t, world.open(), Id{})
		for _, mode := range []StorageMode{StorageModeIsland, StorageModeHosted} {
			if err := sidecar.updateStorageStateRecord(func(state *StorageStateRecord) { state.LastMode = string(mode) }); err != nil {
				t.Fatal(err)
			}
			phase, status, err := sidecar.StorageRestoreAloneStatus(t.Context())
			if err != nil || phase != StorageRestoreAloneLocked || *status != (StorageAloneStatus{Locked: true}) {
				t.Fatalf("on %s the restore is %q, %+v, %v", mode, phase, status, err)
			}
		}
		if kept := world.instance.KeptStorage(); len(kept) != 0 {
			t.Errorf("listed as kept beside this device's: %+v", kept)
		}
	}
}

// The room of an export is asked where this device's storage is, and no other place is made for it.
func TestTheRoomOfAnExportIsAskedInTheDevicesOwnPlace(t *testing.T) {
	world := newTestStorePlaceWorld(t)
	sidecar := world.component.sidecar
	sidecar.setIdentity(nil, &SidecarIdentity{SidecarId: world.record.SidecarId, NetworkId: testNetworkId})
	first := filepath.Join(world.directory, storePlaceName(testNetworkId, Id{}))
	if err := os.MkdirAll(filepath.Join(first, "seg"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(first, "seg", "object"), []byte("no store"), 0o600); err != nil {
		t.Fatal(err)
	}
	world.requirePlace(t, world.open(), world.record.SidecarId)
	if err := os.RemoveAll(first); err != nil {
		t.Fatal(err)
	}
	offer := &StorageImportOffer{Reader: &StorageExportReader{byteCount: 1, manifest: &protocol.EvsStoreManifest{ObjectCount: 1}}}
	if room, err := sidecar.storageRestoreAloneRoom(t.Context(), offer, 0); err != nil || room.NeedByteCount <= 0 {
		t.Fatalf("the room: %+v, %v", room, err)
	}
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Errorf("the first place was made again: %v", err)
	}
}

// A storage that was never moved, on a device that uses none of its own after its start over (owner decision 1245): the plan
// keeps what is new on the service, or another device holds the network's storage. Whoever is let in next, it stays with its
// keys: the new device takes a place of its own at once, the old storage is listed, and a free plan later begins beside it.
// Where the new device goes on in it, or nobody can say yet, no place is chosen.
func TestAnUnmovedStorageStaysApartFromADeviceThatUsesNone(t *testing.T) {
	oldSidecarId, otherId := NewId(), NewId()
	for name, c := range map[string]struct {
		mode     StorageMode
		holderId *Id
		empty    bool
		apart    bool
		want     error
	}{
		"on a plan that stores on the service":        {mode: StorageModeHosted, apart: true},
		"on that plan with nothing here":              {mode: StorageModeHosted, empty: true},
		"beside the storage of another device":        {mode: StorageModeNetwork, holderId: &otherId, apart: true},
		"while the lost device still is its holder":   {mode: StorageModeNetwork, holderId: &oldSidecarId, want: errOldStorageUnsettled},
		"before the server said where the storage is": {want: errOldStorageUnsettled},
	} {
		world := newTestStorePlaceWorldAfter(t, func(document *sidecarStateDocument) {
			document.RetainedNetworks = append(document.RetainedNetworks,
				sidecarRetainedNetwork{NetworkId: testNetworkId, OldSidecarId: oldSidecarId, RetainedAtMillis: 9, ReplacementCommitted: true})
		})
		sidecar := world.component.sidecar
		setMode := func(mode StorageMode, holderId *Id) {
			t.Helper()
			if err := sidecar.updateStorageStateRecord(func(state *StorageStateRecord) {
				state.LastMode, state.LastHolderId = string(mode), holderId
			}); err != nil {
				t.Fatal(err)
			}
		}
		setMode(c.mode, c.holderId)
		file := filepath.Join(world.directory, storePlaceName(testNetworkId, Id{}), "seg", "object")
		if !c.empty {
			if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte("the old device's"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if service := world.open(); service != nil {
			t.Fatalf("%s: a store opened", name)
		}
		requireError(t, sidecar.keepOldStorageApart(testNetworkId), c.want)
		wantPlace, wantKept := Id{}, 0
		if c.apart {
			wantPlace, wantKept = world.record.SidecarId, 1
		}
		kept := world.instance.KeptStorage()
		if place := world.instance.Networks()[0].StorePlaceId; place != wantPlace || len(kept) != wantKept {
			t.Fatalf("%s: the place %s, and kept %+v", name, place, kept)
		}
		if goes := world.instance.keepsForAdmission(testNetworkId); goes == c.apart {
			t.Errorf("%s: what is kept goes with the admission: %t", name, goes)
		}
		if c.apart {
			if kept[0].OldSidecarId != oldSidecarId || kept[0].Reason != SidecarKeptStorageStartOver {
				t.Errorf("%s: kept %+v", name, kept)
			}
			world.component.Locked()
			setMode(StorageModeIsland, &world.record.SidecarId)
			world.requirePlace(t, world.open(), world.record.SidecarId)
		}
		if content, err := os.ReadFile(file); !c.empty && (err != nil || !bytes.Equal(content, []byte("the old device's"))) {
			t.Fatalf("%s: the old storage holds %q, %v", name, content, err)
		}
	}

	// it went on in the old storage before the plan, and still uses it
	world := newTestStorePlaceWorld(t)
	world.requirePlace(t, world.open(), Id{})
	if err := world.component.sidecar.updateStorageStateRecord(func(state *StorageStateRecord) {
		state.LastMode, state.LastHolderId = string(StorageModeHosted), nil
	}); err != nil {
		t.Fatal(err)
	}
	world.component.limitsAnswered()
	world.requirePlace(t, world.component.Service(), Id{})
	requireError(t, world.component.sidecar.keepOldStorageApart(testNetworkId), nil)
	if place := world.instance.Networks()[0].StorePlaceId; place != (Id{}) {
		t.Fatalf("a device that uses the storage was given another place: %s", place)
	}
}
