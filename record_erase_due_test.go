//go:build !sidecar_http && !ios_extension && !js

// When the record's loop goes on with an erasure a kill cut off or a wrong clock put off (record_erase.go's journal row),
// and what a late copy's part ends of an erasure its own device did not (the late row). Every value is made up.

package sidecar_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Rewrites the journal of one erasure in device's store with change made to it.
func (self *testRecordDevice) changeErasure(erasureId sidecar.Id, change func(journal map[string]any)) {
	self.t.Helper()
	name := "erase/" + hex.EncodeToString(erasureId[:])
	reader, err := self.store.Open(name)
	if err != nil {
		self.t.Fatal(err)
	}
	content, err := io.ReadAll(reader)
	reader.Close()
	if err != nil {
		self.t.Fatal(err)
	}
	journal := map[string]any{}
	if err := json.Unmarshal(content, &journal); err != nil {
		self.t.Fatal(err)
	}
	change(journal)
	if content, err = json.Marshal(journal); err != nil {
		self.t.Fatal(err)
	}
	writer, err := self.store.Create(name)
	if err != nil {
		self.t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		self.t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		self.t.Fatal(err)
	}
}

// Whether device's store still holds the journal of an erasure.
func (self *testRecordDevice) erasing(erasureId sidecar.Id) bool {
	self.t.Helper()
	files, err := self.store.List("erase/")
	if err != nil {
		self.t.Fatal(err)
	}
	return slices.ContainsFunc(files, func(file sidecar.SidecarStoreEntry) bool {
		return file.Name == "erase/"+hex.EncodeToString(erasureId[:])
	})
}

// A device that erases count notes of its vault, one erasure each, whose index parts all wait: the erasures, by id.
func testEraseWaiting(t *testing.T, count int) (*testRecordWorld, *testRecordDevice, *sidecar.RecordEraseTestIndex, *sidecar.SidecarRecord, []sidecar.Id) {
	t.Helper()
	world := newTestRecordWorld(t)
	device, _ := world.eraserDevice()
	index := sidecar.NewRecordEraseTestIndex(t, protocol.RepoKind_REPO_KIND_VAULT, device.sidecarId)
	testEraseIndexTapOn(device, index)
	record := testEraseIndexOpen(device, index)
	erasureIds := []sidecar.Id{}
	for range count {
		ref := testRecordAppend(t, record, testRecordNote(nil, "a note"))
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		index.FailNext("cut", sidecar.ErrIndexErasureSetFull)
		result, err := record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
			LogId: world.vaultId, EntryIds: []sidecar.Id{ref.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
		})
		if err != nil || result.Index == nil || !result.Index.Waiting {
			t.Fatalf("an erasure with no room in the index: %+v, %v", result, err)
		}
		erasureIds = append(erasureIds, result.ErasureId)
	}
	slices.SortFunc(erasureIds, sidecar.Id.Cmp)
	return world, device, index, record, erasureIds
}

// A kill leaves an erasure with no next try. A restart goes on with it only where no erasure before it fails, as with the
// store away, so the record's loop does at its next pass, and not first at the next restart.
func TestRecordEraseCutOffGoesOnBehindAnotherThatFails(t *testing.T) {
	world, device, index, _, erasureIds := testEraseWaiting(t, 2)
	device.changeErasure(erasureIds[1], func(journal map[string]any) { delete(journal, "next_try_ms") })
	record := testEraseIndexOpen(device, index)
	index.FailNext("cut", errTestEraseIndexKilled)
	if err := record.Eraser().Resume(t.Context()); !errors.Is(err, errTestEraseIndexKilled) {
		t.Fatalf("the restart: %v", err)
	}
	world.clock.Advance(time.Second)
	if err := record.Eraser().ResumeDueForTest(t.Context()); err != nil {
		t.Fatal(err)
	}
	if device.erasing(erasureIds[1]) || !device.erasing(erasureIds[0]) {
		t.Fatalf("the cut off erasure waits %t, the one that failed %t", device.erasing(erasureIds[1]), device.erasing(erasureIds[0]))
	}
}

// A wait that a clock a year ahead set is over once the clock is set back.
func TestRecordEraseGoesOnOnceTheClockIsSetBack(t *testing.T) {
	world, device, _, record, erasureIds := testEraseWaiting(t, 1)
	if err := record.Eraser().ResumeDueForTest(t.Context()); err != nil || !device.erasing(erasureIds[0]) {
		t.Fatalf("the erasure did not wait: %v", err)
	}
	device.changeErasure(erasureIds[0], func(journal map[string]any) {
		ahead := world.clock.Now().Add(365 * 24 * time.Hour)
		journal["deferred_ms"] = ahead.UnixMilli()
		journal["next_try_ms"] = ahead.Add(10 * time.Minute).UnixMilli()
	})
	if err := record.Eraser().ResumeDueForTest(t.Context()); err != nil {
		t.Fatal(err)
	}
	if device.erasing(erasureIds[0]) {
		t.Fatal("the erasure still waits once the clock is right")
	}
}
