//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What a full copy has and the network's storage doesn't comes back as an export does (storage_copy_back.go).

package sidecar

import (
	"bytes"
	"errors"
	"io/fs"
	"testing"
	"time"
)

// The copy's device is unlocked and has its keys in its keychain, with which it signs what it exports.
func (self *storageTakeTestCopy) signs() {
	self.t.Helper()
	sidecar, networkId := self.device.sidecar, self.world.net.networkId
	keys := &sidecarIdentityKeys{identitySeed: self.keeper.key.Seed(), clientKeySeed: testConfigDeviceKey("client of a copy's keeper").Seed()}
	defer keys.erase()
	binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: networkId, SidecarId: self.keeper.sidecarId, ClientId: testConfigId("client of a copy's keeper"), Generation: 1,
		IssuedAt: time.UnixMilli(self.world.net.timeMs),
	}, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		self.t.Fatal(err)
	}
	secrets := self.device.instance.secrets(networkId, sidecarCoreSecretsNamespace)
	if _, err := persistSidecarIdentity(secrets, keys, binding); err != nil {
		self.t.Fatal(err)
	}
	if err := sidecar.adoptIdentity(secrets); err != nil {
		self.t.Fatal(err)
	}
	if !sidecar.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) ||
		!sidecar.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: 1}) {
		self.t.Fatal("the copy's device didn't unlock")
	}
}

func TestACopyThatIsAheadIsPickedAsAnExport(t *testing.T) {
	take := newStorageTakeTestCopy(t, true)
	take.signs()
	sidecar, ctx := take.device.sidecar, t.Context()
	picks := func() bool {
		page, err := sidecar.StorageBringBackPage(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return page.CanPickCopy
	}
	if _, _, err := sidecar.openStorageCopyFolder(ctx); picks() || !errors.Is(err, errStorageCopyNone) {
		t.Fatalf("a copy that has nothing of its own: %v", err)
	}
	if err := sidecar.ActOnStorageBringBack(ctx, &StorageBringBackAct{Act: StorageBringBackActCheckCopy}, SidecarActConfirmed); !errors.Is(err, errStorageCopyNone) {
		t.Fatalf("the act of such a copy: %v", err)
	}
	ahead := *take.answer
	ahead.State = StorageCopyAhead
	sidecar.storageCopies().setOwn(&ahead)
	if !picks() {
		t.Fatal("the page doesn't offer the copy")
	}
	directory := take.record().Own.Directory

	folder, close, err := sidecar.openStorageCopyFolder(ctx)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := sidecar.StorageImport(ctx, folder, SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	manifest := offer.Reader.Manifest()
	if offer.AnotherLog || manifest.GetTimeMs() != take.answer.CurrentAtMs || manifest.GetTip().GetVersion() != take.copiedThrough || manifest.GetObjectCount() == 0 {
		t.Errorf("the copy as an export, another log %t: %+v", offer.AnotherLog, manifest)
	}
	offer.Reader.Close()
	// nothing is written into it, and what it hasn't is nowhere
	if _, err := folder.CreateFile(offer.Reader.Directory() + "/objects/another"); !errors.Is(err, ErrStorageExportReadOnly) {
		t.Errorf("another file: %v", err)
	}
	if _, _, err := folder.OpenFile("nothing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a file it hasn't: %v", err)
	}
	// the keeper and a taking over leave the copy alone while it is read
	copies := sidecar.storageCopies()
	if copies.directoryLock.TryLock() {
		copies.directoryLock.Unlock()
		t.Error("the copy isn't held while it is read")
	}
	close()
	if !copies.directoryLock.TryLock() {
		t.Fatal("the copy is still held")
	}
	copies.directoryLock.Unlock()

	// from here on it is picked files, checked and on this disk apart from the copy. The comparison waits: no storage is here
	if err := sidecar.ActOnStorageBringBack(ctx, &StorageBringBackAct{Act: StorageBringBackActCheckCopy}, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	picked := func() *storageBackRecord {
		record, err := sidecar.storageBackRecord()
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	awaitTestState(t, "the copy is checked", func() bool { return picked().Step == storageBackStepCopied })
	sidecar.storageBack().stop()
	record := picked()
	if record.SourceKind != StorageBringBackExport || !record.Own || !record.Copy || record.MadeAtMs != take.answer.CurrentAtMs {
		t.Errorf("what is picked: %+v", record)
	}
	if !copies.directoryLock.TryLock() {
		t.Fatal("the copy is held after it was checked")
	}
	copies.directoryLock.Unlock()
	if state := take.copyIn(directory); state == nil || state.Tip.Version != take.copiedThrough {
		t.Errorf("the copy after it: %+v", state)
	}
}

// The storage's log went another way than the copy's, as after its holder was lost with its last entries. The copy comes back
// all the same, and an export of such a log is refused as before.
func TestACopyWhoseLogTheStorageLostComesBack(t *testing.T) {
	take := newStorageTakeTestCopy(t, true)
	take.signs()
	sidecar, ctx := take.device.sidecar, t.Context()
	ahead := *take.answer
	ahead.State = StorageCopyAhead
	sidecar.storageCopies().setOwn(&ahead)
	own := take.record().Own
	folder, close, err := sidecar.openStorageCopyFolder(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer close()
	offer, err := sidecar.StorageImport(ctx, folder, SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	defer offer.Reader.Close()
	// the same storage up to its last entries, where other devices came in than the copy has
	other := newStorageJoinTestWorldOf(t, newStorageJoinTestNetAt(t, "joined network", "designating device", take.startMs)).net
	for _, label := range []string{"another device", "a second one", "a third one"} {
		other.admitDevice(other.owner, other.device(label, other.ownerMemberId), 0)
	}
	state := other.log.State()
	if tip := offer.Reader.Manifest().GetTip(); !bytes.Equal(state.GenesisSha256(), own.GenesisSha256) || state.n < tip.GetVersion() {
		t.Fatalf("the storage at %d isn't the copy's gone on, which ends at %d", state.n, tip.GetVersion())
	}
	if err := storageBackOwnChain(state, offer); !errors.Is(err, ErrStorageExportInvalid) {
		t.Errorf("a log that isn't a part of the storage's: %v", err)
	}
	if !storageBackIsCopy(folder) || storageBackIsCopy(&storageBackCounting{folder: folder}) {
		t.Error("only the copy itself may have such a log")
	}
}
