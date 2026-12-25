//go:build !ios_extension && !sidecar_http && !js

// What keeps a redaction open though no scan finds its value any more (DESIGN-COMPUTE §37.9; RECORD.md section 6.4): an
// erasure the person made before, whose words the search index still lists; a copy of an erased entry that landed late; and
// a device that has the rest to do and is away. Every value is made up.

package sidecar_test

import (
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
