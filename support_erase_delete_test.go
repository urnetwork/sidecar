//go:build !ios_extension && !sidecar_http && !js

package sidecar

// SupportClient.Delete's note for the second act (support_erase.go; QD-1761, AN-48), through the client's own Delete on
// support_client_test.go's fake service: before Delete the erasure is refused as not deleted, the record's error joined;
// once the service took the deletion the item is noted in the support store, so the erasure goes on to the record; a
// Delete the service never took notes nothing; and the deleted items' file keeps the newest DeletedMaxCount. Synthetic
// values only.

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestSupportEraseDeleteNotesTheItemForTheSecondAct(t *testing.T) {
	ctx := t.Context()
	world := newTestSupportWorld(t)
	noRecord := errors.New("this world has no record")
	eraser, err := world.client.RecordEraser(func() (*SidecarRecord, error) { return nil, noRecord })
	if err != nil {
		t.Fatal(err)
	}
	deletedHere := func(entry string) bool {
		t.Helper()
		deleted, err := eraser.deletedHere(entry)
		if err != nil {
			t.Fatal(err)
		}
		return deleted
	}

	// not deleted yet: refused, with why the vault could not say otherwise
	if _, err := eraser.Erase(ctx, &SupportEraseRecordArgs{Entry: "100171", Confirmed: true}); !errors.Is(err, ErrSupportEraseNotDeleted) || !errors.Is(err, noRecord) {
		t.Fatalf("the erasure before Delete: %v", err)
	}
	if err := world.client.Delete(ctx, "100171"); err != nil {
		t.Fatal(err)
	}
	if !deletedHere("100171") || deletedHere("100172") {
		t.Fatal("Delete did not note the item it deleted alone")
	}
	// deleted: the erasure goes on to the record, which this world lacks, so it fails closed on that alone
	if answer, err := eraser.Erase(ctx, &SupportEraseRecordArgs{Entry: "100171", Confirmed: true}); answer != nil || !errors.Is(err, noRecord) ||
		errors.Is(err, ErrSupportEraseNotDeleted) {
		t.Fatalf("the erasure after Delete: %+v, %v", answer, err)
	}

	// a Delete the service never took notes nothing
	world.service.server.Close()
	if err := world.client.Delete(ctx, "100172"); err == nil {
		t.Fatal("Delete with the service gone answered nil")
	}
	if deletedHere("100172") {
		t.Fatal("a Delete the service never took was noted")
	}

	// the newest DeletedMaxCount stay, the oldest out
	store := newTestMemoryStore()
	settings := DefaultSupportRecordEraseSettings()
	settings.DeletedMaxCount = 2
	for i, entry := range []string{"100171", "100172", "100173", "100172"} {
		if err := supportEraseNoteDeleted(store, settings, entry, int64(i)); err != nil {
			t.Fatal(err)
		}
	}
	file, err := supportEraseReadDeleted(store, settings)
	if err != nil {
		t.Fatal(err)
	}
	if len(file.Deleted) != 2 || file.Deleted[0].Entry != "100173" || file.Deleted[1].Entry != "100172" || file.Deleted[1].Millis != 3 {
		kept, _ := json.Marshal(file.Deleted)
		t.Fatalf("the deleted items kept: %s", kept)
	}
}
