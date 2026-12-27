//go:build !ios_extension && !sidecar_http && !js

// What keeps a redaction open though no scan finds its value any more (DESIGN-COMPUTE §37.9; RECORD.md section 6.4): an
// erasure the person made before, whose words the search index still lists; one a device slept through; a copy of an erased
// entry that landed late; and a device that has the rest to do and is away. Every value is made up.

package sidecar_test

import (
	"slices"
	"strings"
	"testing"
	"time"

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
	attempt(6)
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

// A tablet confirms a redaction, and sleeps. Before a device looks through the history the person erases the entry that
// held the value, so no scan finds it. The tablet read no word of that erasure and shows the entry still, so the redaction
// waits for it.
func TestRedactionWaitsForAHolderThatSleptThroughThePersonsErasure(t *testing.T) {
	world, _, devices, _ := testShareIndexed(t)
	laptop, desktop := devices[0], devices[1]
	phone, tablet := world.shareDevice(7, nil), world.shareDevice(9, nil)
	for _, device := range []*testShareDevice{phone, tablet} {
		if err := device.list.JoinKeysForTest(laptop.list); err != nil {
			t.Fatal(err)
		}
	}
	ref := laptop.write(testRecordNote(nil, "the violet key"))[0]
	// the phone decides, which may not rewrite, and no device that may is there yet
	phone.redact("violet key")
	for range 2 {
		phone.attempt(1)
		tablet.attempt(1)
	}
	if text := testShareNote(t, tablet.shown(ref.EntryId)); text != "the violet key" {
		t.Fatalf("the tablet shows %q before it sleeps", text)
	}
	result, err := laptop.record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{ref.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	})
	if err != nil || result.Index == nil || !result.Index.Completed {
		t.Fatalf("the person's erasure: %+v, %v", result, err)
	}
	for range 8 {
		laptop.attempt(1)
		desktop.attempt(1)
		phone.attempt(1)
	}
	waits := "Redacting: waits for " + tablet.sidecarId.String()[:8]
	for _, device := range []*testShareDevice{laptop, desktop, phone} {
		if said := device.progress().Text(); device.done() || said != waits {
			t.Fatalf("while the tablet sleeps the person reads %q, want %q", said, waits)
		}
	}
	for range 4 {
		tablet.attempt(1)
		laptop.attempt(1)
		desktop.attempt(1)
		phone.attempt(1)
	}
	if !laptop.done() || !desktop.done() || !phone.done() || !tablet.done() {
		t.Fatalf("the redaction ends as %+v", laptop.progress())
	}
	if entry := tablet.shown(ref.EntryId); entry.State != sidecar.RecordEntryErased || len(entry.Body) != 0 {
		t.Fatalf("the tablet has the entry as %v with %d bytes", entry.State, len(entry.Body))
	}
	world.requireGone("violet key", laptop, desktop, phone, tablet)
	testShareAlarms(t, laptop.testRecordDevice, desktop.testRecordDevice, phone.testRecordDevice, tablet.testRecordDevice)
}

// Every device confirmed, and the one that rewrites the history went away before it was through. On a phone, which may not
// rewrite it, the person reads which devices have the rest to do; one of those goes on itself, and names nobody. Once it
// has, the one that went away holds the old words still, and is all that is waited for.
func TestRedactionSaysWhoHasTheRestToDo(t *testing.T) {
	world, _, devices, taps := testShareIndexed(t)
	laptop, desktop := devices[0], devices[1]
	phone := world.shareDevice(7, nil)
	if err := phone.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	laptop.write(testRecordNote(nil, "the violet key"))
	taps[0].stop(true)
	laptop.redact("violet key")
	for range 4 {
		// refused while the store takes no ERASE of it
		laptop.share.Step(t.Context())
		if err := laptop.record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		phone.attempt(1)
		desktop.attempt(1)
	}
	names := []string{laptop.sidecarId.String()[:8], desktop.sidecarId.String()[:8]}
	said, found := strings.CutPrefix(phone.progress().Text(), "Redacting: waits for ")
	if !found || !slices.Equal(slices.Sorted(slices.Values(strings.Split(said, ", "))), slices.Sorted(slices.Values(names))) {
		t.Fatalf("on the phone the person reads %q, without %v", phone.progress().Text(), names)
	}
	if said := desktop.progress().Text(); said != "Redacting" {
		t.Fatalf("on the desktop, which goes on itself, the person reads %q", said)
	}
	world.clock.Advance(sidecar.DefaultScrubSettings().RewriteTakeoverTimeout + time.Minute)
	for range 6 {
		desktop.attempt(1)
		phone.attempt(1)
	}
	// the desktop did it, and the laptop slept through its erasure: it holds the old words until it is back
	for _, device := range []*testShareDevice{desktop, phone} {
		if said := device.progress().Text(); device.done() || said != "Redacting: waits for "+names[0] {
			t.Fatalf("with the laptop away the person reads %q", said)
		}
	}
	taps[0].stop(false)
	for range 6 {
		laptop.attempt(1)
		desktop.attempt(1)
		phone.attempt(1)
	}
	if !laptop.done() || !desktop.done() || !phone.done() {
		t.Fatalf("the redaction ends as %+v", desktop.progress())
	}
	world.requireGone("violet key", laptop, desktop, phone)
	testShareAlarms(t, laptop.testRecordDevice, desktop.testRecordDevice, phone.testRecordDevice)
}

// The device that rewrites the history rewrites the person's memory in the same pass, and what it cannot take out there
// keeps the redaction open (SCRUB-4).
func TestRedactionPassRewritesTheMemoryBesideTheVault(t *testing.T) {
	world, _, devices, _ := testShareIndexed(t)
	laptop := devices[0]
	laptop.write(testRecordNote(nil, "the violet key"))
	memory := laptop.share.HoldMemoryForTest(t, "the violet key opens the shed", "answer in one line")
	if !memory("violet key") {
		t.Fatal("the memory does not hold what was noted")
	}
	laptop.redact("violet key")
	for range 6 {
		laptop.attempt(1)
		devices[1].attempt(1)
	}
	if memory("violet key") {
		t.Fatal("the memory still holds what the person redacted")
	}
	if !memory("answer in one line") {
		t.Fatal("the memory lost a note that held nothing redacted")
	}
	if !laptop.done() {
		t.Fatalf("the redaction ends as %+v", laptop.progress())
	}
	world.requireGone("violet key", laptop, devices[1])
}

// The same of an erasure that the person made, which is no redaction's: a scan that ends while a late copy of what it took
// still opens has not passed it, and the copy's own erasure is awaited until the search index is written again.
func TestRedactionWaitsForALateCopyOfWhatThePersonErased(t *testing.T) {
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
	result, err := laptop.record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{ref.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	})
	if err != nil || result.Index == nil || !result.Index.Completed {
		t.Fatalf("the person's erasure: %+v, %v", result, err)
	}
	laptop.redact("violet key")
	attempt := func(count int) {
		for range count {
			laptop.attempt(1)
			desktop.attempt(1)
		}
	}
	attempt(3)
	if err := phone.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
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
}
