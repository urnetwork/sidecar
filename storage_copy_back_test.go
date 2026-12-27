//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What a full copy has and the network's storage doesn't comes back as an export does (storage_copy_back.go).

package sidecar

import (
	"errors"
	"io/fs"
	"testing"
)

func TestACopyThatIsAheadIsPickedAsAnExport(t *testing.T) {
	take := newStorageTakeTestCopy(t, true)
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
	if err := offer.Reader.Close(); err != nil {
		t.Error(err)
	}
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

	// from here on it is picked files, checked and on this disk apart from the copy
	if err := sidecar.checkStorageBackCopy(ctx); err != nil {
		t.Fatal(err)
	}
	record, err := sidecar.storageBackRecord()
	if err != nil {
		t.Fatal(err)
	}
	if record.Step != storageBackStepCopied || record.SourceKind != StorageBringBackExport || !record.Own || record.MadeAtMs != take.answer.CurrentAtMs {
		t.Errorf("what is picked: %+v", record)
	}
	if state := take.copyIn(directory); state == nil || state.Tip.Version != take.copiedThrough {
		t.Errorf("the copy after it: %+v", state)
	}
}

// The storage's log went another way than the copy's, as after its holder was lost with its last entries. The copy comes back
// all the same, and an export of such a log is refused as before.
func TestACopyWhoseLogTheStorageLostComesBack(t *testing.T) {
	take := newStorageTakeTestCopy(t, true)
	sidecar, ctx := take.device.sidecar, t.Context()
	ahead := *take.answer
	ahead.State = StorageCopyAhead
	sidecar.storageCopies().setOwn(&ahead)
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
	tip := offer.Reader.Manifest().GetTip()
	tip.Chain = append([]byte{tip.Chain[0] ^ 1}, tip.Chain[1:]...)
	state, err := sidecar.verifiedConfigState()
	if err != nil {
		t.Fatal(err)
	}
	if err := storageBackOwnChain(state, offer); !errors.Is(err, ErrStorageExportInvalid) {
		t.Errorf("a log that isn't a part of the storage's: %v", err)
	}
	if !storageBackIsCopy(folder) || storageBackIsCopy(&storageBackCounting{folder: folder}) {
		t.Error("only the copy itself may have such a log")
	}
}
