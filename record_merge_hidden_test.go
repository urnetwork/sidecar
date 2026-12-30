//go:build !sidecar_http

// A vault merge over texts that a removed device's unchecked erasure hides (record_hidden.go): they don't come up shown
// in the destination and aren't erased by the merge. Until a person answers they stay in the source, hidden with both
// answers; shown again they go over and stay shown; kept erased they go over erased.

package sidecar_test

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A merge whose source holds a note that a device removed as compromised erased, by an entry in its own stream, and a
// note beside it. The destination never heard of the compromise.
type testHiddenMerge struct {
	*testRecordMerge
	hiddenWorld *testHiddenWorld
	record      *sidecar.SidecarRecord
	kept        sidecar.Id
	beside      sidecar.Id
}

func newTestHiddenMerge(t *testing.T) *testHiddenMerge {
	t.Helper()
	self := &testHiddenMerge{testRecordMerge: newTestRecordMerge(t)}
	world := &testHiddenWorld{testRecordWorld: self.source}
	world.laptop, _ = world.eraserDevice()
	world.phone, _ = world.eraserDevice()
	self.hiddenWorld = world
	self.know(world.laptop, world.phone)
	// the destination admitted every writer, so the entry names none
	self.vouch()
	record := world.laptop.open()
	// the one in question last, so that leaving it behind cuts nothing off
	entryIds := world.append(record, testRecordNote(nil, "beside"), testRecordNote(nil, "kept"))
	self.beside, self.kept = entryIds[0], entryIds[1]
	world.phone.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{world.phone.handChain().sealErasure(self.kept)}, nil)
	world.fixture.CompromisedSince = map[sidecar.Id]uint64{world.phone.sidecarId: world.auth.Tip().Pin().GetVersion() + 1}
	world.publish()
	self.record = world.laptop.open()
	world.checkState(self.record, self.kept, sidecar.RecordEntryHidden)
	return self
}

// The source's entry as a new reader of the destination finds it, nil where it isn't there.
func (self *testHiddenMerge) merged(entryId sidecar.Id) *sidecar.RecordReadEntry {
	self.t.Helper()
	reader := self.destination.newReader(nil, nil)
	var merged *sidecar.RecordReadEntry
	for _, entry := range testRecordMerged(reader.sync(self.t, self.destination), self.source.vaultId) {
		if entry.EntryId == entryId {
			merged = entry
		}
	}
	if reasons := reader.reasons(); len(reasons) != 0 {
		self.t.Errorf("the destination's reader alarmed %v", reasons)
	}
	return merged
}

func (self *testHiddenMerge) checkText(entryId sidecar.Id, want string) {
	self.t.Helper()
	if entry := self.merged(entryId); entry == nil || entry.State != sidecar.RecordEntryLive || testRecordMergeText(self.t, entry) != want {
		self.t.Errorf("the destination reads %+v and not %q", entry, want)
	}
}

// Unanswered: a merge that may leave nothing behind refuses before it writes. One that may says so ahead, leaves the
// text in the source, hidden with both answers, and carries the rest.
func TestRecordMergeLeavesAnUnansweredHiddenTextInTheSource(t *testing.T) {
	merge := newTestHiddenMerge(t)
	if result, err := merge.run(nil); !errors.Is(err, sidecar.ErrStorageMergeRefused) || merge.standing() != 0 || merge.head() != nil {
		t.Fatalf("a merge that leaves nothing behind: %+v, %v", result, err)
	}
	compared, err := merge.leaveBehind(true)
	if err != nil || !testRecordMergeBehind(compared, merge.hiddenWorld.laptop) {
		t.Fatalf("ahead of the merge: %+v, %v", compared, err)
	}
	result, err := merge.leaveBehind(false)
	if err != nil || !testRecordMergeBehind(result, merge.hiddenWorld.laptop) {
		t.Fatalf("the merge: %+v, %v", result, err)
	}
	if entry := merge.merged(merge.kept); entry != nil {
		t.Errorf("the hidden text went over as %+v", entry)
	}
	merge.checkText(merge.beside, "beside")
	merge.hiddenWorld.checkState(merge.record, merge.kept, sidecar.RecordEntryHidden)
	listed := merge.hiddenWorld.hidden(merge.record)
	if listed == nil || !testSameIds(listed.EntryIds, merge.kept) {
		t.Fatalf("the source lists %+v", listed)
	}
	if shown, err := merge.record.ShowAgain(t.Context(), merge.hiddenWorld.showArgs(listed)); err != nil || shown.Waiting {
		t.Errorf("the answer in the source after the merge: %+v, %v", shown, err)
	}
	merge.hiddenWorld.checkState(merge.record, merge.kept, sidecar.RecordEntryLive)
}

// Shown again: the text goes over with the rest and stays shown there, though the destination knows of no compromise and
// would take the erasure for one that counts.
func TestRecordMergeKeepsAShownTextShown(t *testing.T) {
	merge := newTestHiddenMerge(t)
	if _, err := merge.record.ShowAgain(t.Context(), merge.hiddenWorld.showArgs(merge.hiddenWorld.hidden(merge.record))); err != nil {
		t.Fatal(err)
	}
	if result, err := merge.run(nil); err != nil || len(result.Behind) != 0 || result.Refused != 0 {
		t.Fatalf("the merge: %+v, %v", result, err)
	}
	merge.checkText(merge.kept, "kept")
	merge.checkText(merge.beside, "beside")
}

// Kept erased: the person's own erasure goes over, and the text is gone there as in the source.
func TestRecordMergeKeepsAnErasedHiddenTextErased(t *testing.T) {
	merge := newTestHiddenMerge(t)
	listed := merge.hiddenWorld.hidden(merge.record)
	if result, err := merge.record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
		LogId: merge.source.vaultId, EntryIds: listed.EntryIds, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); err != nil || len(result.Erased) != 1 {
		t.Fatalf("the person's erasure: %+v, %v", result, err)
	}
	if err := merge.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if result, err := merge.run(nil); err != nil || len(result.Behind) != 0 || result.Refused != 0 {
		t.Fatalf("the merge: %+v, %v", result, err)
	}
	if entry := merge.merged(merge.kept); entry == nil || entry.State != sidecar.RecordEntryErased || entry.Body != nil {
		t.Errorf("the erased text went over as %+v", entry)
	}
	merge.checkText(merge.beside, "beside")
}

// A deposit that no ingester took yet is no entry of the source's streams, so nothing there hides it before it is taken
// in. The merge treats it as it treats a hidden entry, and carries it once a person has shown it again.
func TestRecordMergeLeavesAHiddenDepositInTheSource(t *testing.T) {
	merge := newTestHiddenMerge(t)
	world := merge.hiddenWorld
	depositor := world.device(false)
	merge.know(depositor)
	deposited := world.append(depositor.open(), testRecordNote(nil, "deposited"))[0]
	if deposits := world.waitingDeposits(world.laptop, depositor.sidecarId); len(deposits) != 1 {
		t.Fatalf("%d deposits wait in the source", len(deposits))
	}
	// the first hidden text is answered, so the deposit alone is in question
	if _, err := merge.record.ShowAgain(t.Context(), world.showArgs(world.hidden(merge.record))); err != nil {
		t.Fatal(err)
	}
	second, _ := world.eraserDevice()
	merge.know(second)
	second.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{second.handChain().sealErasure(deposited)}, nil)
	world.fixture.CompromisedSince[second.sidecarId] = world.auth.Tip().Pin().GetVersion() + 1
	world.publish()

	if result, err := merge.run(nil); !errors.Is(err, sidecar.ErrStorageMergeRefused) || merge.standing() != 0 || merge.head() != nil {
		t.Fatalf("a merge that leaves nothing behind: %+v, %v", result, err)
	}
	compared, err := merge.leaveBehind(true)
	if err != nil || !testRecordMergeBehind(compared, depositor) {
		t.Fatalf("ahead of the merge: %+v, %v", compared, err)
	}
	tablet := world.device(true)
	merge.know(tablet)
	tablet.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{tablet.handChain().sealMessage(sidecar.RecordKindShownAgain, &protocol.ShownAgainBody{
		EraserSidecarId: second.sidecarId.Bytes(), EntryIds: [][]byte{deposited.Bytes()},
	})}, nil)
	// its source is no person's approval, so it answers nothing
	if result, err := merge.run(nil); !errors.Is(err, sidecar.ErrStorageMergeRefused) {
		t.Fatalf("an answer of no person: %+v, %v", result, err)
	}
	page := world.device(true)
	merge.know(page)
	page.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{page.handChain().sealShownAgain(second.sidecarId, nil, deposited)}, nil)
	if result, err := merge.run(nil); err != nil || len(result.Behind) != 0 || result.Refused != 0 {
		t.Fatalf("the merge: %+v, %v", result, err)
	}
	merge.checkText(deposited, "deposited")
}
