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

// An item the person took back leaves the conversation on every device of theirs, the one they did it on included, where
// its own event brings no empty item back and asks nothing about a fix.
func TestSupportDeletedItemLeavesEveryDevice(t *testing.T) {
	here, other := newTestSupportWorld(t), newTestSupportWorld(t)
	tell := func(event *SupportServiceEvent) {
		for _, world := range []*testSupportWorld{here, other} {
			world.service.addEvent(event)
			world.pass()
		}
	}
	tell(&SupportServiceEvent{Entry: "100170", Seq: 1, Type: "submitted", Status: "received", Body: "another one"})
	tell(&SupportServiceEvent{Entry: "100171", Seq: 1, Type: "submitted", Status: "received", Body: "the build failed", Agent: "release-bot"})
	tell(&SupportServiceEvent{Entry: "100171", Seq: 2, Type: "status", Status: "fixed", FixedIn: "1.4.0", Note: "Repaired."})
	updates := []*SupportUpdate{}
	for _, world := range []*testSupportWorld{here, other} {
		remove := world.client.AddListener(func(update *SupportUpdate) { updates = append(updates, update) })
		defer remove()
	}
	if err := here.client.Delete(t.Context(), "100171"); err != nil {
		t.Fatal(err)
	}
	tell(&SupportServiceEvent{Entry: "100171", Seq: 3, Type: "deleted", Status: "fixed", FixedIn: "1.4.0", Final: true})
	for name, world := range map[string]*testSupportWorld{"the device it was taken back on": here, "another device": other} {
		items, err := world.client.List(nil)
		if err != nil || len(items) != 1 || items[0].Entry != "100170" {
			t.Fatalf("%s shows %+v, %v", name, items, err)
		}
	}
	if len(updates) != 2 {
		t.Fatalf("the two devices heard %d updates of the removal", len(updates))
	}
	for _, update := range updates {
		if update.Entry != "100171" || update.Seq != 3 || update.Type != "deleted" || !update.Final {
			t.Fatalf("a device heard %+v", update)
		}
	}
}
