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
	"github.com/urnetwork/sidecar/sidecartest"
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

// An eraser that went away before its CUT listed nothing of what it erased. A late copy of the entry then lands, and the
// admin that erases it ends the erasure with that copy's part, so that part lists the rest too: nobody would take the
// erasure up any more, and the index would list what it took for good.
func TestRecordEraseLateCopyOfAnUnfinishedErasureListsAllOfIt(t *testing.T) {
	ctx := t.Context()
	world := newTestTeamWorld(t)
	member := world.memberDevice(true)
	eraser, other, third := world.teamEraser(), world.teamEraser(), world.teamEraser()
	index := sidecar.NewRecordEraseTestIndex(t, protocol.RepoKind_REPO_KIND_TEAM_RECORD, eraser.sidecarId, other.sidecarId, third.sidecarId)
	testEraseIndexTapOn(eraser, index)
	testEraseIndexTapOn(third, index)
	runId := sidecar.NewId()
	world.runs.StartRun(runId)
	memberRecord := member.open()
	drafts := testEraseTeamRunDrafts(&runId, "c0ffeequokka")
	testRecordAppendAll(t, memberRecord, drafts[0])
	change := testEraseIndexRefIn(t, testRecordAppendAll(t, memberRecord, drafts[1]), world.teamRecordId)
	if err := memberRecord.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	eraserRecord, otherRecord, thirdRecord := testEraseIndexOpen(eraser, index), other.open(), testEraseIndexOpen(third, index)
	// the second ingester's copies wait in its writer; the third's land, and it indexes its stream's card
	testEraseIngest(t, otherRecord, world.teamRecordId, false)
	for _, flush := range []bool{true, false} {
		for _, record := range []*sidecar.SidecarRecord{eraserRecord, thirdRecord} {
			testEraseIngest(t, record, world.teamRecordId, flush)
		}
	}
	if err := thirdRecord.Reader().Sync(ctx, world.teamRecordId); err != nil {
		t.Fatal(err)
	}
	thirdRef := sidecartest.FakeRecordStreamRefId(world.teamRecordId, third.sidecarId)
	indexed := index.PrepareCard(thirdRecord.Reader(), world.teamRecordId, third.sidecarId, thirdRef, runId, third.sidecarId, nil)
	if indexed == nil {
		t.Fatal("no card to index")
	}
	if err := indexed.Send(); err != nil {
		t.Fatal(err)
	}
	index.FailNext("cut", errTestEraseIndexKilled)
	if _, err := eraserRecord.Eraser().Erase(ctx, &sidecar.RecordEraseArgs{
		LogId: world.teamRecordId, EntryIds: []sidecar.Id{change.EntryId}, Reason: sidecar.RecordErasureReasonModeration, Confirmed: true,
	}); !errors.Is(err, errTestEraseIndexKilled) {
		t.Fatalf("the erasure killed before its CUT: %v", err)
	}
	// the late copy lands, and the eraser never comes back
	if err := otherRecord.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	lates, err := thirdRecord.Eraser().EraseLateCopies(ctx, world.teamRecordId)
	if err != nil || len(lates) != 1 {
		t.Fatalf("the late copies' erasures: %+v, %v", lates, err)
	}
	if _, complete := index.Erases(lates[0].ErasureId); !complete {
		t.Fatal("the late copy's part did not end the erasure")
	}
	listed := index.ErasureDocs(lates[0].ErasureId)
	for _, device := range []*testRecordDevice{eraser, other, third} {
		key := index.CardKey(sidecartest.FakeRecordStreamRefId(world.teamRecordId, device.sidecarId), runId)
		if version, ok := listed[key]; !ok {
			t.Fatalf("the erasure ended with a card of its entry unlisted: %d listed", len(listed))
		} else if card := testEraseIndexOneAbove(t, index, key, version); testEraseIndexHolds(card.Keys, index.TextKeys("c0ffeequokka")) {
			t.Fatal("a card still holds the erased change")
		}
	}
	index.Sweep()
}

// An erasure ended, then a late copy of its entry landed, and the device that erased that copy went away before its CUT.
// The erasure is open again, and the device that began it takes it up once the other had its time, though it ended it once
// itself; and it lists the late copy's document, which the set, still listing the erasure, lacks.
func TestRecordEraseOpenedAgainByALateCopyIsTakenUp(t *testing.T) {
	ctx := t.Context()
	world, index, devices, taps := testShareIndexed(t)
	laptop, desktop := devices[0], devices[1]
	phone, tablet, depositor := world.device(true).open(), world.device(true).open(), world.device(false).open()
	ref := testRecordAppend(t, depositor, testRecordNote(nil, "a note"))
	if err := depositor.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	// the phone's copy waits in its writer, and the tablet's
	testEraseIngest(t, phone, world.vaultId, false)
	testEraseIngest(t, tablet, world.vaultId, false)
	testEraseIngest(t, laptop.record, world.vaultId, true)
	result, err := laptop.record.Eraser().Erase(ctx, &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{ref.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	})
	if err != nil || result.Index == nil || !result.Index.Completed {
		t.Fatalf("the erasure: %+v, %v", result, err)
	}
	if err := phone.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	index.FailNext("cut", errTestEraseIndexKilled)
	if _, err := desktop.record.Eraser().EraseLateCopies(ctx, world.vaultId); !errors.Is(err, errTestEraseIndexKilled) || len(taps[1].erases) != 1 {
		t.Fatalf("the late copy's erasure killed before its CUT: %v, %d ERASEs", err, len(taps[1].erases))
	}
	listed := len(index.ErasureDocs(result.ErasureId))
	for _, hours := range []int{0, 25} {
		index.Advance(time.Duration(hours)*time.Hour + time.Minute)
		taken, err := laptop.record.Eraser().ResumeOthers(ctx, world.vaultId)
		if err != nil || len(taken) != 1 || taken[0].ErasureId != result.ErasureId || taken[0].Index.Completed != (hours != 0) {
			t.Fatalf("the laptop %d hours on: %+v, %v", hours, taken, err)
		}
	}
	entry, ok := laptop.record.Reader().Entry(world.vaultId, ref.EntryId)
	if !ok || len(entry.Copies) != 2 {
		t.Fatal("the note does not stand in two streams")
	}
	documents := index.ErasureDocs(result.ErasureId)
	for _, entryCopy := range entry.Copies {
		if _, ok := documents[index.DocKey(sidecartest.FakeRecordStreamRefId(world.vaultId, entryCopy.StreamSidecarId), []byte(entryCopy.Path))]; !ok {
			t.Fatalf("the erasure ended with a copy's document unlisted: %d listed before, %d after", listed, len(documents))
		}
	}
	// ended for good: the next look takes nothing up
	if taken, err := laptop.record.Eraser().ResumeOthers(ctx, world.vaultId); err != nil || len(taken) != 0 {
		t.Fatalf("a look after its end: %+v, %v", taken, err)
	}
	// until the tablet's copy, later still, opens it once more: this process ended it, and takes it up again
	if err := tablet.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	// the desktop is back and ends what it had begun, takes that copy too, and goes away again
	if err := desktop.record.Eraser().Resume(ctx); err != nil {
		t.Fatal(err)
	}
	index.FailNext("cut", errTestEraseIndexKilled)
	if lates, err := desktop.record.Eraser().EraseLateCopies(ctx, world.vaultId); !errors.Is(err, errTestEraseIndexKilled) {
		t.Fatalf("the tablet's late copy's erasure killed before its CUT: %+v, %v", lates, err)
	}
	index.Advance(25*time.Hour + time.Minute)
	if taken, err := laptop.record.Eraser().ResumeOthers(ctx, world.vaultId); err != nil || len(taken) != 1 || taken[0].ErasureId != result.ErasureId || !taken[0].Index.Completed {
		t.Fatalf("a day after the tablet's late copy the laptop takes up %+v, %v", taken, err)
	}
}

// The person erases an entry by its id while its one copy is still on its way from the phone, so the erasure finds no key
// and makes no ERASE. Its erasure entry names it, by which every reader counts it erased. The copy that lands then is
// erased as any late one, under that erasure: it would open for good, and hold each redaction of the vault open.
func TestRecordEraseTakesAnEntryThatWasStillOnItsWay(t *testing.T) {
	ctx := t.Context()
	world, index, devices, taps := testShareIndexed(t)
	laptop, desktop := devices[0], devices[1]
	phone := world.device(true)
	phoneRecord := phone.open()
	ref := testRecordAppend(t, phoneRecord, testRecordNote(nil, "a note"))
	result, err := laptop.record.Eraser().Erase(ctx, &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{ref.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	})
	if err != nil || !slices.Equal(result.Missing, []sidecar.Id{ref.EntryId}) || len(taps[0].erases) != 0 {
		t.Fatalf("the erasure of an entry nobody sent yet: %+v, %v, %d ERASEs", result, err, len(taps[0].erases))
	}
	if err := laptop.record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := phoneRecord.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if stored := testEraseStored(world, phone.sidecarId)[ref.EntryId]; stored == nil || stored.body == nil {
		t.Fatal("the phone's entry did not land")
	}
	lates, err := desktop.record.Eraser().EraseLateCopies(ctx, world.vaultId)
	if err != nil || len(lates) != 1 || lates[0].ErasureId != result.ErasureId || lates[0].Index == nil || !lates[0].Index.Completed {
		t.Fatalf("the look for late copies: %+v, %v", lates, err)
	}
	if stored := testEraseStored(world, phone.sidecarId)[ref.EntryId]; stored == nil || stored.body != nil {
		t.Fatal("the entry the person erased still opens")
	}
	index.Sweep()
	if lates, err = laptop.record.Eraser().EraseLateCopies(ctx, world.vaultId); err != nil || len(lates) != 0 {
		t.Fatalf("a look after that: %+v, %v", lates, err)
	}
}

// A device erased an entry and went away before the index's part. The weekly BASE of another leaves the entry's file where
// it is until that part is done: whoever does it lists the index's documents by the entry's copies, and with the file gone
// would find none to list, for good.
func TestRecordRetentionBaseLeavesAnErasureThatHasNotEnded(t *testing.T) {
	ctx := t.Context()
	world, index, devices, _ := testShareIndexed(t)
	laptop, desktop := devices[0], devices[1]
	ref := laptop.write(testRecordNote(nil, "a note"))[0]
	index.FailNext("cut", errTestEraseIndexKilled)
	if _, err := laptop.record.Eraser().Erase(ctx, &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{ref.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); !errors.Is(err, errTestEraseIndexKilled) {
		t.Fatalf("the erasure killed before its CUT: %v", err)
	}
	base := &testRetentionBase{}
	desktop.record.Retention().SetBase(base.base)
	if removed, err := desktop.record.Retention().Base(ctx, world.vaultId); err != nil || removed != 0 {
		t.Fatalf("a BASE before the erasure's end removed %d files: %v", removed, err)
	}
	index.Advance(25*time.Hour + time.Minute)
	if taken, err := desktop.record.Eraser().ResumeOthers(ctx, world.vaultId); err != nil || len(taken) != 1 || !taken[0].Index.Completed {
		t.Fatalf("the desktop a day on: %+v, %v", taken, err)
	}
	if removed, err := desktop.record.Retention().Base(ctx, world.vaultId); err != nil || removed != 1 {
		t.Fatalf("a BASE after the erasure's end removed %d files: %v", removed, err)
	}
}

// So does one that finds a late copy of an ended erasure: until that copy's key is gone too, the weekly BASE leaves the
// entry's every file, by which the device that erases the copy lists the index.
func TestRecordRetentionBaseLeavesTheFilesOfALateCopy(t *testing.T) {
	ctx := t.Context()
	world, _, devices, _ := testShareIndexed(t)
	laptop, desktop := devices[0], devices[1]
	phone, depositor := world.device(true).open(), world.device(false).open()
	ref := testRecordAppend(t, depositor, testRecordNote(nil, "a note"))
	if err := depositor.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	// the phone's copy waits in its writer
	testEraseIngest(t, phone, world.vaultId, false)
	testEraseIngest(t, laptop.record, world.vaultId, true)
	result, err := laptop.record.Eraser().Erase(ctx, &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{ref.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	})
	if err != nil || result.Index == nil || !result.Index.Completed {
		t.Fatalf("the erasure: %+v, %v", result, err)
	}
	if err := phone.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	base := &testRetentionBase{}
	desktop.record.Retention().SetBase(base.base)
	if removed, err := desktop.record.Retention().Base(ctx, world.vaultId); err != nil || removed != 0 {
		t.Fatalf("a BASE beside a late copy that opens removed %d files: %v", removed, err)
	}
	if _, err := desktop.record.Eraser().EraseLateCopies(ctx, world.vaultId); err != nil {
		t.Fatal(err)
	}
	if removed, err := desktop.record.Retention().Base(ctx, world.vaultId); err != nil || removed != 2 {
		t.Fatalf("a BASE past the late copy's erasure removed %d files: %v", removed, err)
	}
}
