//go:build !sidecar_http && !ios_extension

// A record erasure of more search documents than the erasure set holds of it at once (record_erase.go; evs_index_parts.go;
// §11.12's cut row; DESIGN-DETAILS 15.2.13), on the record erase tests' streams and index: an entry of a long run a
// person erases leaves the index with every turn that began in it, though the erased body no longer tells their names;
// the erasure reads done only after its last CUT; one that stops at a part goes on at the same device's next try, and
// where that device went away another ends it with no turn left; an index file that does not read as the erasure goes
// keeps it from done until it does, for the device that began it and for one that takes it up; and one past the bound of
// the whole is refused with nothing erased.

package sidecar_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A transcript entry of runId with turnCount turns, each its own prompt and answer.
func testEraseTurnsDraft(runId *sidecar.Id, turnCount int) *sidecar.RecordDraft {
	lines := strings.Builder{}
	for turn := range turnCount {
		fmt.Fprintf(&lines, `{"type":"user","message":{"role":"user","content":"prompt %d of the quokkazebra"}}`+"\n", turn)
		fmt.Fprintf(&lines, `{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"answer %d"}]}}`+"\n", turn)
	}
	return &sidecar.RecordDraft{Kind: sidecar.RecordKindTranscript, Source: sidecar.RecordSourceHook, RunId: runId,
		Body: &protocol.TranscriptBody{FirstLine: 1, LineCount: uint32(2 * turnCount), Lines: []byte(lines.String())}}
}

// A vault with two of its owner's devices and a run of turnCount turns in one entry, all of it indexed.
type testEraseTurnsWorld struct {
	*testRecordWorld
	index           *sidecar.RecordEraseTestIndex
	laptop, desktop *sidecar.SidecarRecord
	laptopId        sidecar.Id
	tap             *testEraseIndexTap
	runId           sidecar.Id
	entry, note     *sidecar.RecordEntryRef
	turns           [][16]byte
}

// That vault, its entry of turnCount turns indexed, parts holding documentCount documents.
func newTestEraseTurnsWorld(t *testing.T, turnCount int, documentCount int) *testEraseTurnsWorld {
	t.Helper()
	return newTestEraseTurnsWorldIndexedBy(t, turnCount, documentCount, nil)
}

// The same, the run indexed by indexerId in files of its own, nil for the laptop.
func newTestEraseTurnsWorldIndexedBy(t *testing.T, turnCount int, documentCount int, indexerId *sidecar.Id) *testEraseTurnsWorld {
	t.Helper()
	ctx := t.Context()
	world := &testEraseTurnsWorld{testRecordWorld: newTestRecordWorld(t)}
	laptop, _ := world.eraserDevice()
	desktop, _ := world.eraserDevice()
	world.laptopId = laptop.sidecarId
	if indexerId == nil {
		indexerId = &world.laptopId
	}
	world.index = sidecar.NewRecordEraseTestIndex(t, protocol.RepoKind_REPO_KIND_VAULT, laptop.sidecarId, desktop.sidecarId)
	world.tap = testEraseIndexTapOn(laptop, world.index)
	testEraseIndexTapOn(desktop, world.index)
	runId := sidecar.NewId()
	world.runs.StartRun(runId)
	world.laptop, world.desktop = testEraseIndexOpen(laptop, world.index), testEraseIndexOpen(desktop, world.index)
	settings := sidecar.DefaultRecordEraserSettings()
	settings.CutDocumentCount = documentCount
	settings.CutPartCount = 6
	for _, record := range []*sidecar.SidecarRecord{world.laptop, world.desktop} {
		record.SetEraserSettingsForTest(settings)
	}
	world.entry = testRecordAppend(t, world.laptop, testEraseTurnsDraft(&runId, turnCount))
	world.runId = runId
	world.note = testRecordAppend(t, world.laptop, testRecordNote(&runId, "kept beside it"))
	if err := world.laptop.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := world.laptop.Reader().Sync(ctx, world.vaultId); err != nil {
		t.Fatal(err)
	}
	refId := sidecartest.FakeRecordStreamRefId(world.vaultId, laptop.sidecarId)
	world.turns = world.index.PushRun(world.laptop.Reader(), world.vaultId, laptop.sidecarId, refId, runId, *indexerId)
	if len(world.turns) != turnCount {
		t.Fatalf("%d turns indexed", len(world.turns))
	}
	return world
}

// An erasure of the run's entry, which its person confirmed.
func (self *testEraseTurnsWorld) args() *sidecar.RecordEraseArgs {
	return &sidecar.RecordEraseArgs{LogId: self.vaultId, EntryIds: []sidecar.Id{self.entry.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true}
}

// Lands one more entry of the run, a handoff, which its card folds beside the turns' entry, as it does no note.
func (self *testEraseTurnsWorld) handoff() *sidecar.RecordEntryRef {
	self.t.Helper()
	ctx := self.t.Context()
	draft := testRecordNote(&self.runId, "handed on")
	draft.Kind = sidecar.RecordKindHandoff
	handoff := testRecordAppend(self.t, self.laptop, draft)
	if err := self.laptop.Flush(ctx); err != nil {
		self.t.Fatal(err)
	}
	if err := self.laptop.Reader().Sync(ctx, self.vaultId); err != nil {
		self.t.Fatal(err)
	}
	return handoff
}

// How many of the entry's turns the index still holds.
func (self *testEraseTurnsWorld) held() int {
	count := 0
	for _, key := range self.turns {
		if 0 < len(self.index.Entries(key)) {
			count += 1
		}
	}
	return count
}

// The turns that began in an erased entry leave the index, few as they are, though its body goes before the CUT names
// them.
func TestRecordEraseTakesTheErasedEntrysTurns(t *testing.T) {
	world := newTestEraseTurnsWorld(t, 3, 256)
	result, err := world.laptop.Eraser().Erase(t.Context(), world.args())
	if err != nil {
		t.Fatal(err)
	}
	if held := world.held(); held != 0 {
		t.Fatalf("the index still holds %d turns of the erased entry", held)
	}
	if result.Index == nil || !result.Index.Completed {
		t.Fatalf("the erasure did not end: %+v", result.Index)
	}
	world.index.Sweep()
}

// An entry of more turns than one part's set may list is erased whole: the index holds none of it afterwards, and its
// set still names no more than a part's worth.
func TestRecordEraseOfMoreTurnsThanTheSetHolds(t *testing.T) {
	ctx := t.Context()
	world := newTestEraseTurnsWorld(t, 11, 3)
	result, err := world.laptop.Eraser().Erase(ctx, world.args())
	if err != nil {
		t.Fatal(err)
	}
	if held := world.held(); held != 0 {
		t.Fatalf("the index still holds %d turns of the erased entry", held)
	}
	if result.Index == nil || !result.Index.Completed || result.Index.DocumentCount != 12 {
		t.Fatalf("the erasure did not end: %+v", result.Index)
	}
	if documentCount, idCount := world.index.ErasureParts(result.ErasureId); documentCount != 3 || idCount != 1 || world.index.ErasureDocs(result.ErasureId) == nil {
		t.Fatalf("the set lists %d documents under %d ids", documentCount, idCount)
	}
	world.index.Sweep()
}

// The allowance is spent within the first part. The erasure is not done, and its next try ends it.
func TestRecordEraseInPartsGoesOnAtItsNextTry(t *testing.T) {
	ctx := t.Context()
	world := newTestEraseTurnsWorld(t, 11, 3)
	world.index.RefuseClosures(1)
	result, err := world.laptop.Eraser().Erase(ctx, world.args())
	if err != nil {
		t.Fatal(err)
	}
	if result.Index == nil || !result.Index.Waiting || result.Index.Completed || result.Index.Erasure == nil || result.Index.Erasure.ErasureId != result.ErasureId {
		t.Fatalf("an erasure whose part waits: %+v", result.Index)
	}
	if _, complete := world.index.Erases(result.ErasureId); complete || world.held() == 0 {
		t.Fatal("the erasure read done at its first part")
	}
	if err := world.laptop.Eraser().Resume(ctx); err != nil {
		t.Fatal(err)
	}
	if _, complete := world.index.Erases(result.ErasureId); !complete || world.held() != 0 {
		t.Fatalf("after its next try: complete %t, %d turns held", complete, world.held())
	}
	world.index.Sweep()
}

// The device that began it goes away after its first part. 25 hours on another device of its person ends the erasure: it
// never read the entry, and the index's own rows tell it the turns.
func TestRecordEraseInPartsTakenUpByAnotherDevice(t *testing.T) {
	ctx := t.Context()
	world := newTestEraseTurnsWorld(t, 11, 3)
	world.index.RefuseClosures(1)
	result, err := world.laptop.Eraser().Erase(ctx, world.args())
	if err != nil {
		t.Fatal(err)
	}
	results, err := world.desktop.Eraser().ResumeOthers(ctx, world.vaultId)
	if err != nil || len(results) != 1 || results[0].Index == nil || !results[0].Index.Waiting || results[0].Index.Fenced {
		t.Fatalf("before 25 h: %+v, %v", results, err)
	}
	world.index.Advance(25*time.Hour + time.Minute)
	if results, err = world.desktop.Eraser().ResumeOthers(ctx, world.vaultId); err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].ErasureId != result.ErasureId || results[0].Index == nil || !results[0].Index.Completed {
		t.Fatalf("after 25 h: %+v", results)
	}
	if held := world.held(); held != 0 {
		t.Fatalf("the index still holds %d turns", held)
	}
	world.index.Sweep()
	if err := world.laptop.Eraser().Resume(ctx); err != nil {
		t.Fatal(err)
	}
	if documentCount, idCount := world.index.ErasureParts(result.ErasureId); documentCount > 3 || idCount != 1 {
		t.Fatalf("the first device, back again, lists %d documents under %d ids", documentCount, idCount)
	}
}

// The index of the device that erases is out of reach as it begins, and the erasure waits for it with nothing gone. It then
// names the turns from the entry's body, and the file that holds them does not read until after its first CUT. The erasure
// is not done before that part's files read, and then no turn is left, though they are more than the set holds of one
// erasure at once.
func TestRecordEraseTakesTheTurnsOfAFileThatReadsLate(t *testing.T) {
	ctx := t.Context()
	indexerId := sidecar.NewId()
	world := newTestEraseTurnsWorldIndexedBy(t, 11, 3, &indexerId)
	world.laptop.SetEraseIndex(func(context.Context, sidecar.Id) (sidecar.RecordEraseIndex, error) {
		return nil, errTestEraseIndexKilled
	})
	if _, err := world.laptop.Eraser().Erase(ctx, world.args()); !errors.Is(err, sidecar.ErrRecordEraseIndexUnavailable) {
		t.Fatalf("an erasure whose index is out of reach: %v", err)
	}
	if erases := world.tap.committed(); len(erases) != 0 || world.held() != 11 {
		t.Fatalf("an erasure that waits for its index sent %d ERASEs and left %d turns", len(erases), world.held())
	}
	world.laptop.SetEraseIndex(world.index.Open(world.laptopId))
	read := world.index.Unread(world.turns)
	if err := world.laptop.Eraser().Resume(ctx); err != nil {
		t.Fatal(err)
	}
	erasureId := world.tap.committed()[0].ErasureId
	_, complete := world.index.Erases(erasureId)
	if documentCount, idCount := world.index.ErasureParts(erasureId); complete || documentCount == 0 || 3 < documentCount || idCount != 1 {
		t.Fatalf("while a file did not read: complete %t, %d documents listed under %d ids", complete, documentCount, idCount)
	}
	read()
	if held := world.held(); held != 11 {
		t.Fatalf("the file that reads again holds %d turns", held)
	}
	if err := world.laptop.Eraser().Resume(ctx); err != nil {
		t.Fatal(err)
	}
	if _, complete := world.index.Erases(erasureId); !complete || world.held() != 0 {
		t.Fatalf("once it reads: complete %t, %d turns held", complete, world.held())
	}
	// the run's card and the last turns, where one CUT of all of them would list 12
	if documentCount, idCount := world.index.ErasureParts(erasureId); 4 < documentCount || idCount != 1 {
		t.Fatalf("the set lists %d documents under %d ids", documentCount, idCount)
	}
	world.index.Sweep()
}

// The device that began the erasure goes away before its CUT. The one that takes it up CUTs while the file that holds the
// turns does not read. It looks again when it comes back to the erasure, and only then ends it.
func TestRecordEraseTakenUpLooksAgainForAFileThatReadsLate(t *testing.T) {
	ctx := t.Context()
	indexerId := sidecar.NewId()
	world := newTestEraseTurnsWorldIndexedBy(t, 11, 3, &indexerId)
	world.index.FailNext("cut", errTestEraseIndexKilled)
	if _, err := world.laptop.Eraser().Erase(ctx, world.args()); !errors.Is(err, errTestEraseIndexKilled) {
		t.Fatalf("an erasure stopped before its CUT: %v", err)
	}
	erasureId := world.tap.committed()[0].ErasureId
	read := world.index.Unread(world.turns)
	world.index.Advance(25*time.Hour + time.Minute)
	results, err := world.desktop.Eraser().ResumeOthers(ctx, world.vaultId)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Index == nil || !results[0].Index.Unproven || results[0].Index.Completed || world.index.ErasureDocs(erasureId) == nil {
		t.Fatalf("taken up while a file did not read: %+v", results)
	}
	read()
	world.index.Advance(25*time.Hour + time.Minute)
	if results, err = world.desktop.Eraser().ResumeOthers(ctx, world.vaultId); err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Index == nil || !results[0].Index.Completed {
		t.Fatalf("taken up once it reads: %+v", results)
	}
	if held := world.held(); held != 0 {
		t.Fatalf("the index still holds %d turns of the erased entry", held)
	}
	world.index.Sweep()
}

// A run erased whole, an erasure an entry here. The note's lists the note alone, since no card folds a note (RECORD.md
// 7.4's sources). The context's lists the card and each turn, and the handoff's itself too: the re-entry of each gives the
// index the card and the turns back, for the transcript that still holds them. The transcript's takes them all.
func TestRecordEraseOfARunOfMoreTurnsThanTheSetHolds(t *testing.T) {
	ctx := t.Context()
	world := newTestEraseTurnsWorld(t, 11, 3)
	opening := testRecordAppend(t, world.laptop, testEraseVaultRunDrafts(&world.runId, "src/keys.go")[0])
	settings := sidecar.DefaultRecordEraserSettings()
	settings.CutDocumentCount, settings.CutPartCount, settings.EntryCount = 3, 6, 1
	world.laptop.SetEraserSettingsForTest(settings)
	handoff := world.handoff()
	args := world.args()
	args.EntryIds = []sidecar.Id{world.note.EntryId, opening.EntryId, handoff.EntryId, world.entry.EntryId}
	results, err := world.laptop.Eraser().EraseAll(ctx, args)
	if err != nil || len(results) != 4 {
		t.Fatalf("%d erasures: %v", len(results), err)
	}
	for i, want := range []struct {
		documentCount, enteredCount int
	}{{documentCount: 1}, {documentCount: 12, enteredCount: 12}, {documentCount: 13, enteredCount: 12}, {documentCount: 12}} {
		index := results[i].Index
		if index == nil || !index.Completed || index.DocumentCount != want.documentCount || index.EnteredCount != want.enteredCount {
			t.Fatalf("erasure %d of the run, want %+v: %+v", i, want, index)
		}
	}
	if held := world.held(); held != 0 {
		t.Fatalf("the index still holds %d turns of the erased run", held)
	}
	world.index.Sweep()
}

// A handoff of the run is erased while the file that holds the run's turns does not read. The erasure is not done before the
// file reads, and then every turn stands in the index again, since the transcript holds them all. Its own erasure takes them.
func TestRecordEraseOfAHandoffKeepsTheTurnsOfAFileThatReadsLate(t *testing.T) {
	ctx := t.Context()
	indexerId := sidecar.NewId()
	world := newTestEraseTurnsWorldIndexedBy(t, 11, 3, &indexerId)
	args := world.args()
	args.EntryIds = []sidecar.Id{world.handoff().EntryId}
	read := world.index.Unread(world.turns)
	result, err := world.laptop.Eraser().Erase(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	if _, complete := world.index.Erases(result.ErasureId); complete || result.Index == nil || !result.Index.Unproven || result.Index.DocumentCount != 13 {
		t.Fatalf("while a file did not read: complete %t, %+v", complete, result.Index)
	}
	read()
	if err := world.laptop.Eraser().Resume(ctx); err != nil {
		t.Fatal(err)
	}
	if _, complete := world.index.Erases(result.ErasureId); !complete || world.held() != 11 {
		t.Fatalf("once it reads: complete %t, %d turns held of the 11 that stand", complete, world.held())
	}
	world.index.Sweep()
	if result, err = world.laptop.Eraser().Erase(ctx, world.args()); err != nil {
		t.Fatal(err)
	}
	if held := world.held(); held != 0 || result.Index == nil || !result.Index.Completed {
		t.Fatalf("the transcript's erasure left %d turns: %+v", held, result.Index)
	}
	world.index.Sweep()
}

// Past the bound of the whole nothing is erased, the entry's own turns counted, and the refusal names the bound.
func TestRecordEraseRefusesMoreThanItsParts(t *testing.T) {
	world := newTestEraseTurnsWorld(t, 11, 3)
	settings := sidecar.DefaultRecordEraserSettings()
	settings.CutDocumentCount, settings.CutPartCount = 3, 3
	world.laptop.SetEraserSettingsForTest(settings)
	_, err := world.laptop.Eraser().Erase(t.Context(), world.args())
	if !errors.Is(err, sidecar.ErrRecordEraseTooLarge) || !strings.Contains(err.Error(), "12 documents, at most 9") {
		t.Fatalf("an erasure past its parts: %v", err)
	}
	if count := len(world.tap.committed()); count != 0 || world.held() != 11 {
		t.Fatalf("a refused erasure sent %d ERASEs and left %d turns", count, world.held())
	}
}

// A refused erasure leaves its entry as it was, on the device that asked too: it reads live, with its words, and a later
// erasure that the index has room for takes it.
func TestRecordEraseRefusedLeavesTheEntryRead(t *testing.T) {
	ctx := t.Context()
	world := newTestEraseTurnsWorld(t, 11, 3)
	settings := sidecar.DefaultRecordEraserSettings()
	settings.CutDocumentCount, settings.CutPartCount = 3, 3
	world.laptop.SetEraserSettingsForTest(settings)
	if _, err := world.laptop.Eraser().Erase(ctx, world.args()); !errors.Is(err, sidecar.ErrRecordEraseTooLarge) {
		t.Fatalf("an erasure past its parts: %v", err)
	}
	if entry, ok := world.laptop.Reader().Entry(world.vaultId, world.entry.EntryId); !ok || entry.State != sidecar.RecordEntryLive || entry.Body == nil {
		t.Fatalf("the entry of a refused erasure reads %+v", entry)
	}
	world.laptop.SetEraserSettingsForTest(sidecar.DefaultRecordEraserSettings())
	// refused is refused: with room for it now, nothing takes it up behind the person's back
	if err := world.laptop.Eraser().Resume(ctx); err != nil {
		t.Fatal(err)
	}
	if entry, ok := world.laptop.Reader().Entry(world.vaultId, world.entry.EntryId); !ok || entry.State != sidecar.RecordEntryLive || entry.Body == nil {
		t.Fatalf("a refused erasure was taken up again: %+v", entry)
	}
	result, err := world.laptop.Eraser().Erase(ctx, world.args())
	if err != nil || len(result.Erased) != 1 || world.held() != 0 {
		t.Fatalf("the erasure with room for it took %+v, with %d turns left: %v", result, world.held(), err)
	}
}

// An expiry of more search documents than one erasure takes goes in halves, however they fall. The entry that no erasure
// takes stays as it was, reads so, holds up no other, and goes once there is room for it.
func TestRecordRetentionHalvesWhatOneErasureHasNoRoomFor(t *testing.T) {
	ctx := t.Context()
	world := newTestRecordWorld(t)
	device, _ := world.eraserDevice()
	index := sidecar.NewRecordEraseTestIndex(t, protocol.RepoKind_REPO_KIND_VAULT, device.sidecarId)
	testEraseIndexTapOn(device, index)
	record := testEraseIndexOpen(device, index)
	settings := sidecar.DefaultRecordEraserSettings()
	settings.CutDocumentCount, settings.CutPartCount = 4, 1
	record.SetEraserSettingsForTest(settings)
	for _, class := range []sidecar.RecordClass{sidecar.RecordClassCapture, sidecar.RecordClassCoordination} {
		testRetentionSet(t, record, &sidecar.RecordRetentionSetArgs{LogId: world.vaultId, Class: class, KeepDays: 1, Confirmed: true})
	}
	runId := sidecar.NewId()
	world.runs.StartRun(runId)
	notes := []sidecar.Id{}
	note := func(count int) {
		for range count {
			notes = append(notes, testRecordAppend(t, record, testRecordNote(nil, "past its days")).EntryId)
		}
	}
	note(3)
	long := testRecordAppend(t, record, testEraseTurnsDraft(&runId, 6)).EntryId
	note(3)
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(2 * testRetentionDay)
	args := &sidecar.RecordRetentionExpireArgs{LogId: world.vaultId}
	pass, err := record.Retention().Expire(ctx, args)
	if err != nil || len(pass.Expired) != len(notes) || !slices.Equal(pass.Refused, []sidecar.Id{long}) {
		t.Fatalf("a pass past one erasure's room: %+v, %v", pass, err)
	}
	entries := testRetentionEntries(t, record, world.vaultId)
	for _, entryId := range notes {
		if entry := entries[entryId]; entry.State != sidecar.RecordEntryExpired || entry.Body != nil {
			t.Errorf("a note past its days reads %s", entry.State)
		}
	}
	if entry := entries[long]; entry.State != sidecar.RecordEntryLive || entry.Body == nil {
		t.Errorf("the entry nothing took reads %s", entry.State)
	}
	record.SetEraserSettingsForTest(sidecar.DefaultRecordEraserSettings())
	if pass, err = record.Retention().Expire(ctx, args); err != nil || !slices.Equal(pass.Expired, []sidecar.Id{long}) || len(pass.Refused) != 0 {
		t.Fatalf("a pass with room for the entry: %+v, %v", pass, err)
	}
}
