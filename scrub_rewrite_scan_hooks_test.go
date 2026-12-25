//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// A desktop that was away sends an entry with the value beside its confirmation, and the person erases that entry just as
// the last scan begins. The scan reads nothing of it, and the search index lists its words still, so the redaction waits
// for that erasure as for one made before.
func TestRedactionWaitsForAnErasureMadeAsTheScanBegins(t *testing.T) {
	world, index, devices, _ := testShareIndexed(t)
	laptop, desktop := devices[0], devices[1]
	var ref *sidecar.RecordEntryRef
	var erased *sidecar.RecordEraseResult
	var eraseErr error
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if name != "scrub.rewrite.scan" || ref == nil || erased != nil || eraseErr != nil {
			return
		}
		if _, held := laptop.record.Reader().Entry(world.vaultId, ref.EntryId); !held {
			// a scan before the laptop read what the desktop sent
			return
		}
		index.FailNext("cut", sidecar.ErrIndexErasureSetFull)
		erased, eraseErr = laptop.record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
			LogId: world.vaultId, EntryIds: []sidecar.Id{ref.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
		})
	}})
	defer sidecar.SetTestHooks(nil)
	laptop.redact("violet key")
	laptop.attempt(3)
	ref = desktop.write(testRecordNote(nil, "the violet key"))[0]
	// the desktop's list has the value by now, and nothing more: its turn to rewrite is not yet
	desktop.attempt(2)
	attempt := func(count int) {
		for range count {
			laptop.attempt(1)
			desktop.attempt(1)
		}
	}
	attempt(8)
	if eraseErr != nil || erased == nil || erased.Index == nil || !erased.Index.Waiting {
		t.Fatalf("the person's erasure as the scan began: %+v, %v", erased, eraseErr)
	}
	if laptop.done() || desktop.done() {
		t.Fatal("the redaction is done while the search index lists the entry erased as the scan began")
	}
	world.clock.Advance(sidecar.DefaultRecordEraserSettings().RetryInterval)
	if err := laptop.record.Eraser().ResumeDueForTest(t.Context()); err != nil {
		t.Fatal(err)
	}
	attempt(6)
	if !laptop.done() || !desktop.done() {
		t.Fatalf("the redaction ends as %+v", laptop.progress())
	}
	world.requireGone("violet key", laptop, desktop)
	testShareAlarms(t, laptop.testRecordDevice, desktop.testRecordDevice)
}
