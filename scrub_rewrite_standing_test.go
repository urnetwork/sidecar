//go:build !ios_extension && !sidecar_http && !js

// What keeps a redaction open though no scan finds its value any more (DESIGN-COMPUTE §37.9; RECORD.md section 6.4): an
// erasure the person made before, whose words the search index still lists; a copy of an erased entry that landed late; and
// a device that has the rest to do and is away. Every value is made up.

package sidecar_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The person erases an entry, and while the search index still lists its words redacts a value that was in it. No scan
// reads the entry any more, so none finds the value: the redaction waits for that erasure all the same, and says so. An
// erasure begun later, which waits in its turn, took nothing the scan had not read, so the redaction ends without it.
func TestRedactionWaitsForAnErasureThePersonMadeBefore(t *testing.T) {
	world, index, devices, _ := testShareIndexed(t)
	laptop, desktop := devices[0], devices[1]
	refs := laptop.write(testRecordNote(nil, "the violet key"), testRecordNote(nil, "a shopping list"))
	erase := func(ref *sidecar.RecordEntryRef) sidecar.Id {
		index.FailNext("cut", sidecar.ErrIndexErasureSetFull)
		result, err := laptop.record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
			LogId: world.vaultId, EntryIds: []sidecar.Id{ref.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
		})
		if err != nil || result.Index == nil || !result.Index.Waiting {
			t.Fatalf("an erasure the index has no room for: %+v, %v", result, err)
		}
		return result.ErasureId
	}
	attempt := func(count int) {
		for range count {
			laptop.attempt(1)
			desktop.attempt(1)
		}
	}
	before := erase(refs[0])
	laptop.redact("violet key")
	attempt(6)
	if laptop.done() || desktop.done() {
		t.Fatal("the redaction is done while the search index lists the entry the person erased")
	}
	waits := "Redacting: waits for " + laptop.sidecarId.String()[:8] + " (the search index still lists it, which can take a day)"
	for _, device := range devices {
		if said := device.progress().Text(); said != waits {
			t.Fatalf("the person reads %q, want %q", said, waits)
		}
	}
	retry := sidecar.DefaultRecordEraserSettings().RetryInterval
	world.clock.Advance(retry / 2)
	later := erase(refs[1])
	attempt(1)
	world.clock.Advance(retry / 2)
	if err := laptop.record.Eraser().ResumeDueForTest(t.Context()); err != nil {
		t.Fatal(err)
	}
	if laptop.erasing(before) || !laptop.erasing(later) {
		t.Fatalf("the erasure before waits %t, the later one %t", laptop.erasing(before), laptop.erasing(later))
	}
	attempt(4)
	if !laptop.done() || !desktop.done() {
		t.Fatalf("the redaction ends as %+v", laptop.progress())
	}
	world.requireGone("violet key", laptop, desktop)
	testShareAlarms(t, laptop.testRecordDevice, desktop.testRecordDevice)
}

// A phone that was away holds a second copy of an entry a redaction erased, and sends it as it comes back, with all it has
// to confirm. The redaction is not done before that copy is erased too, and the search index written again for it.
func TestRedactionWaitsForALateCopyThatStillOpens(t *testing.T) {
	world, index, devices, _ := testShareIndexed(t)
	laptop, desktop := devices[0], devices[1]
	phone, depositor := world.shareDevice(7, nil), world.device(false).open()
	if err := phone.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	ref := testRecordAppend(t, depositor, testRecordNote(nil, "the violet key"))
	if err := depositor.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	// the phone took the entry in, and sleeps before it sent its copy
	testEraseIngest(t, phone.record, world.vaultId, false)
	testEraseIngest(t, laptop.record, world.vaultId, true)
	laptop.redact("violet key")
	attempt := func(count int) {
		for range count {
			laptop.attempt(1)
			desktop.attempt(1)
		}
	}
	attempt(6)
	if progress := laptop.progress(); progress.Done || !slices.ContainsFunc(progress.WaitingFor, func(waits sidecar.RedactionHolder) bool { return waits.SidecarId == phone.sidecarId }) {
		t.Fatalf("with the phone asleep the redaction reads %+v", progress)
	}
	if err := phone.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if stored := testEraseStored(world, phone.sidecarId)[ref.EntryId]; stored == nil || !strings.Contains(string(stored.body), "violet key") {
		t.Fatal("the phone's copy did not land")
	}
	phone.attempt(3)
	attempt(3)
	if laptop.done() || desktop.done() || phone.done() {
		t.Fatal("the redaction is done while the phone's copy opens")
	}
	index.FailNext("cut", sidecar.ErrIndexErasureSetFull)
	if lates, err := laptop.record.Eraser().EraseLateCopies(t.Context(), world.vaultId); err != nil || len(lates) != 1 || !lates[0].Index.Waiting {
		t.Fatalf("the late copy's erasure: %+v, %v", lates, err)
	}
	attempt(3)
	if laptop.done() || desktop.done() {
		t.Fatal("the redaction is done while the search index lists the phone's copy")
	}
	if err := laptop.record.Eraser().Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		phone.attempt(1)
		attempt(1)
	}
	if !laptop.done() || !desktop.done() || !phone.done() {
		t.Fatalf("the redaction ends as %+v", laptop.progress())
	}
	world.requireGone("violet key", laptop, desktop, phone)
	testShareAlarms(t, laptop.testRecordDevice, desktop.testRecordDevice, phone.testRecordDevice)
}
