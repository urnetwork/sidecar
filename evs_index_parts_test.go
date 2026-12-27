//go:build !ios_extension

package sidecar

// An erasure of more documents than the erasure set holds of it at once (evs_index_parts.go; §11.12's cut row;
// DESIGN-DETAILS 15.2.13), on the erase tests' fake of evs: every document leaves the index, the set never holds more of
// the erasure than it may nor one document twice, and nothing says the erasure complete before its last CUT; a wait
// stops it and another device goes on where it stood, whichever way the first part had left the set; a CUT that meets a
// part nobody ended takes its documents along; a second device that divides them otherwise loses none; the parts' own
// ids tell an erasure from its reopened self; a look at the index that did not read every file is taken again, after the
// CUT too; and a card's builder reads the entries erased from the first part on.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A world whose index holds count documents of label at version 1, in two writers' files.
func testPartsWorld(t testing.TB, label string, count int) (*testEraseWorld, []*IndexCutDocument) {
	t.Helper()
	world := testNewEraseWorld()
	// each of the devices that take an erasure up from one another may erase
	world.admins = append(world.admins, evsTestId("laptop"), evsTestId("desktop"), evsTestId("sibling"))
	documents := []*IndexCutDocument{}
	for index := range count {
		writer := evsTestId(fmt.Sprintf("writer %d", index%2))
		world.push(t, writer, testLive(label, index, 1, testHeadKeys(index, 0)))
		documents = append(documents, &IndexCutDocument{Key: testIndexId(label, index), Version: 1})
	}
	return world, documents
}

// Every erasure set the ref held, oldest first.
func (self *testEraseWorld) sets(t testing.TB) []*protocol.IndexErasureSet {
	t.Helper()
	sets := []*protocol.IndexErasureSet{}
	for _, version := range self.evs.versions()[indexErasureSetPath(false)] {
		erasureSet, err := indexDecodeErasureSet(version.plaintext, self.settings)
		if err != nil {
			t.Fatal(err)
		}
		sets = append(sets, erasureSet)
	}
	return sets
}

// Fails unless the sets the ref held list each of documents under one erasure, all of them but those of the erasure's own
// CUT under a part's id, and never more than most of the erasure at once.
func (self *testEraseWorld) checkParts(t testing.TB, erasureId Id, documents []*IndexCutDocument, most int) {
	t.Helper()
	head := indexErasurePartHeadOf(erasureId)
	under := map[[indexIdByteCount]byte]Id{}
	for _, erasureSet := range self.sets(t) {
		held := 0
		for _, erasure := range erasureSet.GetErasures() {
			id := Id(erasure.GetErasureId())
			if _, part := head.through(id); !part && id != erasureId {
				continue
			}
			held += len(erasure.GetDocs())
			for _, erased := range erasure.GetDocs() {
				key := [indexIdByteCount]byte(erased.GetDocKey())
				if other, ok := under[key]; ok && other != id {
					t.Fatalf("a document is listed under %s and under %s", other, id)
				}
				under[key] = id
			}
		}
		if most < held {
			t.Fatalf("the set holds %d documents of the erasure", held)
		}
	}
	for _, document := range documents {
		if _, ok := under[document.Key]; !ok {
			t.Fatal("a document was never listed")
		}
	}
	listed := indexEraseListed{}
	for _, document := range documents {
		listed[document.Key] = document.Version
	}
	if held := self.holding(t, listed); len(held) != 0 {
		t.Fatalf("files still hold the documents: %v", held)
	}
	self.evs.sweep(t, listed)
}

// How often an ERASE of id said it complete.
func (self *testEraseWorld) completed(id Id) int {
	self.evs.stateLock.Lock()
	defer self.evs.stateLock.Unlock()
	count := 0
	for _, erase := range self.evs.erases {
		if erase.erasureId == id && erase.erased.complete {
			count += 1
		}
	}
	return count
}

// Documents past one part's count are cut into parts that list each of them once, the last kept for the erasure's own
// files. The erasure reads done only once those are rewritten, no event names a part, and asked again it does
// nothing.
func TestIndexCutPartsListsEveryDocument(t *testing.T) {
	ctx := context.Background()
	erasureId := evsTestId("erasure")
	for _, count := range []int{1, 3, 4, 7, 12} {
		world, documents := testPartsWorld(t, "d", count)
		eraser := world.completingEraser(t)
		result, err := eraser.CutParts(ctx, &IndexCutPartsArgs{ErasureId: erasureId, Documents: documents, DocumentCount: 3})
		if err != nil {
			t.Fatal(err)
		}
		if !result.Through || result.EndedCount != (count-1)/3 {
			t.Fatalf("%d documents: through %t after %d parts", count, result.Through, result.EndedCount)
		}
		if world.completed(erasureId) != 0 || slices.Contains(world.states(), SidecarErasureDone) {
			t.Fatal("the erasure read done before its own files were rewritten")
		}
		for index, event := range world.events {
			if event.ErasureId != erasureId {
				t.Fatal("an event names a part")
			}
			if last := index == len(world.events)-1; (event.State == SidecarErasureFenced) != last {
				t.Fatalf("event %d of %d is %s: only the erasure's own CUT, the last, fences it", index+1, len(world.events), event.State)
			}
		}
		world.rewrite(t, eraser, "erasure", true)
		if world.completed(erasureId) != 1 {
			t.Fatal("the erasure did not end")
		}
		world.checkParts(t, erasureId, documents, 3)
		// asked again it does nothing
		head := world.view(t, evsTestId("reader")).head.version
		if result, err = eraser.CutParts(ctx, &IndexCutPartsArgs{ErasureId: erasureId, Documents: documents, DocumentCount: 3}); err != nil || !result.Through {
			t.Fatalf("asked again: %+v, %v", result, err)
		}
		if count > 3 && world.view(t, evsTestId("reader")).head.version != head {
			t.Fatal("asked again it pushed")
		}
	}
}

// An allowance stops the second part. Another device goes on from there and ends the erasure, each document listed once.
// The first device, back again, finds nothing left. Another erasure's CUT in between drops the first part from the set,
// complete: the ERASE that said so stands for it.
func TestIndexCutPartsGoOnFromEvsState(t *testing.T) {
	ctx := context.Background()
	erasureId := evsTestId("erasure")
	for _, dropped := range []bool{false, true} {
		world, documents := testPartsWorld(t, "d", 8)
		complete := world.completingEraser(t).args.complete
		laptop := world.eraserJudging(t, evsTestId("laptop"), nil, complete)
		desktop := world.eraserJudging(t, evsTestId("desktop"), nil, complete)
		args := &IndexCutPartsArgs{ErasureId: erasureId, Documents: documents, DocumentCount: 3}
		first := *args
		first.FirstOnly = true
		result, err := laptop.CutParts(ctx, &first)
		if err != nil || result.Through {
			t.Fatalf("the first part: %+v, %v", result, err)
		}
		if result, err = laptop.CutParts(ctx, &first); err != nil || len(world.sets(t)) != 1 {
			t.Fatalf("the first part again: %d sets, %v", len(world.sets(t)), err)
		}
		if dropped {
			parts := indexErasurePartsListed(world.view(t, evsTestId("reader")).erasureSet, erasureId)
			if len(parts) != 1 {
				t.Fatalf("%d parts listed", len(parts))
			}
			if _, err := laptop.rewritePart(ctx, erasureId, Id(parts[0].GetErasureId())); err != nil {
				t.Fatal(err)
			}
			testCut(t, desktop, "another erasure", &IndexCutDocument{Key: testIndexId("other", 0), Version: 1})
			if len(indexErasurePartsListed(world.view(t, evsTestId("reader")).erasureSet, erasureId)) != 0 {
				t.Fatal("another erasure's CUT kept the complete part")
			}
		}
		world.evs.stateLock.Lock()
		world.evs.closureRefusals = []error{&indexRefusal{kind: indexRefusalRetry, retryAfter: 1}}
		world.evs.stateLock.Unlock()
		if result, err = laptop.CutParts(ctx, args); err != nil {
			t.Fatal(err)
		}
		if result.Through || result.Rewrite == nil || result.Rewrite.Erasure.State != SidecarErasureWaiting || result.Rewrite.Erasure.ErasureId != erasureId {
			t.Fatalf("a part that waits: %+v", result)
		}
		resumed, err := desktop.Resume(ctx, &IndexResumeArgs{ErasureId: erasureId, Role: IndexResumeAny, Documents: documents, DocumentCount: 3, Complete: true})
		if err != nil || !resumed.Listed || resumed.Rewrite == nil {
			t.Fatalf("the other device: %+v, %v", resumed, err)
		}
		if world.completed(erasureId) != 1 {
			t.Fatal("the other device did not end the erasure")
		}
		world.checkParts(t, erasureId, documents, 3)
		count := len(world.sets(t))
		if result, err = laptop.CutParts(ctx, args); err != nil || !result.Through || len(world.sets(t)) != count {
			t.Fatalf("the first device, back again: %+v, %v", result, err)
		}
	}
}

// Another device of the eraser's member leaves an erasure alone while its parts move.
func TestIndexResumeWaitsWhilePartsMove(t *testing.T) {
	ctx := context.Background()
	world, documents := testPartsWorld(t, "d", 5)
	eraser := world.completingEraser(t)
	if _, err := eraser.CutParts(ctx, &IndexCutPartsArgs{ErasureId: evsTestId("erasure"), Documents: documents, DocumentCount: 2, FirstOnly: true}); err != nil {
		t.Fatal(err)
	}
	cutAt := world.at
	resumed, err := world.eraserAs(t, evsTestId("sibling"), nil).Resume(ctx, &IndexResumeArgs{
		ErasureId: evsTestId("erasure"), Role: IndexResumeMember, Documents: documents, DocumentCount: 2, Complete: true,
		Find: func(ctx context.Context, fenced bool) ([]*IndexCutDocument, error) {
			t.Error("the index was read for an erasure not yet the sibling's")
			return documents, nil
		},
	})
	if err != nil || resumed.NotBefore.Before(cutAt) {
		t.Fatalf("a sibling took up a part just cut: %+v, %v", resumed, err)
	}
}

// Two devices that divide the documents otherwise, as where one reads a turn the other does not, each going on from the
// other's part; and a CUT that meets a part whose end nobody showed keeps its documents listed.
func TestIndexCutPartsOfTwoDevicesLoseNone(t *testing.T) {
	ctx := context.Background()
	erasureId := evsTestId("erasure")
	world, documents := testPartsWorld(t, "d", 11)
	complete := world.completingEraser(t).args.complete
	laptop := world.eraserJudging(t, evsTestId("laptop"), nil, complete)
	desktop := world.eraserJudging(t, evsTestId("desktop"), nil, complete)
	if _, err := laptop.CutParts(ctx, &IndexCutPartsArgs{ErasureId: erasureId, Documents: documents, DocumentCount: 2, FirstOnly: true}); err != nil {
		t.Fatal(err)
	}
	next := slices.Clone(documents)
	slices.SortFunc(next, func(a *IndexCutDocument, b *IndexCutDocument) int { return compareIndexKeys(a.Key, b.Key) })
	next = next[2:5]
	if _, err := desktop.Cut(ctx, &IndexCutArgs{ErasureId: indexErasurePartId(erasureId, indexErasurePlace(next[2].Key)), Documents: next, Whole: erasureId}); err != nil {
		t.Fatal(err)
	}
	parts := indexErasurePartsListed(world.view(t, evsTestId("reader")).erasureSet, erasureId)
	if len(parts) != 1 || len(parts[0].GetDocs()) != 5 {
		t.Fatalf("a CUT left out a part nobody ended: %d parts", len(parts))
	}
	result, err := laptop.CutParts(ctx, &IndexCutPartsArgs{ErasureId: erasureId, Documents: documents, DocumentCount: 2})
	if err != nil || !result.Through {
		t.Fatalf("%+v, %v", result, err)
	}
	world.rewrite(t, laptop, "erasure", true)
	listed := indexEraseListed{}
	for _, document := range documents {
		listed[document.Key] = 1
	}
	if held := world.holding(t, listed); len(held) != 0 {
		t.Fatalf("files still hold the documents: %v", held)
	}
	world.evs.sweep(t, listed)
}

// A device that finds a document in the index that the parts so far passed by lists it with the next.
func TestIndexCutPartsTakeWhatEarlierPartsPassedBy(t *testing.T) {
	ctx := context.Background()
	erasureId := evsTestId("erasure")
	world, documents := testPartsWorld(t, "d", 9)
	complete := world.completingEraser(t).args.complete
	slices.SortFunc(documents, func(a *IndexCutDocument, b *IndexCutDocument) int { return compareIndexKeys(a.Key, b.Key) })
	laptop := world.eraserJudging(t, evsTestId("laptop"), nil, complete)
	if _, err := laptop.CutParts(ctx, &IndexCutPartsArgs{ErasureId: erasureId, Documents: documents[3:], DocumentCount: 2, FirstOnly: true}); err != nil {
		t.Fatal(err)
	}
	for _, document := range documents {
		document.Held = true
	}
	resumed, err := world.eraserJudging(t, evsTestId("desktop"), nil, complete).Resume(ctx, &IndexResumeArgs{
		ErasureId: erasureId, Role: IndexResumeAny, Documents: documents[3:], DocumentCount: 2, Complete: true,
		Find: func(ctx context.Context, fenced bool) ([]*IndexCutDocument, error) { return documents, nil },
	})
	if err != nil || !resumed.Listed || world.completed(erasureId) != 1 {
		t.Fatalf("%+v, %v", resumed, err)
	}
	world.checkParts(t, erasureId, documents, 2)
}

// A look at the index that did not read every file tells what the others hold. That is listed and rewritten, but nothing
// says the erasure complete, though the rewrite reads every file. The next look, after the CUT, lists the rest.
func TestIndexResumeLooksAgainAfterAFileDidNotRead(t *testing.T) {
	ctx := context.Background()
	erasureId := evsTestId("erasure")
	world, documents := testPartsWorld(t, "d", 5)
	for _, document := range documents {
		document.Held = true
	}
	// the erasure's first ERASE, of the entry's own keys, went before its device did
	if err := world.evs.as(evsTestId("laptop")).Erase(ctx, &indexErasePush{erasureId: erasureId, keys: []*EvsErasedKey{{SlotId: evsTestId("entry body slot")}}, note: []byte("note")}); err != nil {
		t.Fatal(err)
	}
	unread, looks := true, []bool{}
	args := &IndexResumeArgs{
		ErasureId: erasureId, Role: IndexResumeAny, Documents: documents[:1], Relist: true, Complete: true, Note: []byte("note"),
		Find: func(ctx context.Context, fenced bool) ([]*IndexCutDocument, error) {
			looks = append(looks, fenced)
			if unread {
				return documents[:2], errIndexDocumentsUnread
			}
			return documents, nil
		},
	}
	desktop := world.eraserJudging(t, evsTestId("desktop"), nil, world.completingEraser(t).args.complete)
	resumed, err := desktop.Resume(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	if resumed.Cut == nil || resumed.Rewrite == nil || !resumed.Rewrite.Unproven || resumed.Rewrite.FileCount == 0 || world.completed(erasureId) != 0 {
		t.Fatalf("while a file did not read: %+v, complete %d", resumed.Rewrite, world.completed(erasureId))
	}
	unread = false
	if resumed, err = desktop.Resume(ctx, args); err != nil {
		t.Fatal(err)
	}
	if resumed.Cut == nil || resumed.Rewrite == nil || !resumed.Rewrite.Completed || world.completed(erasureId) != 1 {
		t.Fatalf("once it reads: %+v, complete %d", resumed.Rewrite, world.completed(erasureId))
	}
	if !slices.Equal(looks, []bool{false, true}) {
		t.Fatalf("looks at the index, fenced once a CUT stands: %v", looks)
	}
	world.checkParts(t, erasureId, documents, 5)
}

// The rewrite of an erasure's last CUT stops half way at an allowance. The device that takes the erasure up rewrites what
// is left and CUTs nothing again: the parts before it ended, though an ERASE of the erasure's own came after them.
func TestIndexResumeCutsNoEndedPartAgain(t *testing.T) {
	ctx := context.Background()
	erasureId := evsTestId("erasure")
	world := testNewEraseWorld()
	// either of the devices may erase
	world.admins = append(world.admins, evsTestId("laptop"), evsTestId("desktop"))
	indexes := []int{0, 1, 2, 3, 4, 5, 6, 7}
	slices.SortFunc(indexes, func(a int, b int) int { return compareIndexKeys(testIndexId("d", a), testIndexId("d", b)) })
	documents := []*IndexCutDocument{}
	for place, index := range indexes {
		// neighbours lie in two writers' files, so the two of the last CUT take two pairs
		world.push(t, evsTestId(fmt.Sprintf("writer %d", place%2)), testLive("d", index, 1, testHeadKeys(index, 0)))
		documents = append(documents, &IndexCutDocument{Key: testIndexId("d", index), Version: 1})
	}
	if err := world.evs.as(evsTestId("laptop")).Erase(ctx, &indexErasePush{erasureId: erasureId, keys: []*EvsErasedKey{{SlotId: evsTestId("entry body slot")}}, note: []byte("note")}); err != nil {
		t.Fatal(err)
	}
	complete := world.completingEraser(t).args.complete
	settings := DefaultIndexEraseSettings()
	settings.PairByteCount = 1
	laptop := world.eraserJudging(t, evsTestId("laptop"), settings, complete)
	if cut, err := laptop.CutParts(ctx, &IndexCutPartsArgs{ErasureId: erasureId, Documents: documents, DocumentCount: 3}); err != nil || !cut.Through || cut.EndedCount != 2 {
		t.Fatalf("the CUTs: %+v, %v", cut, err)
	}
	world.evs.stateLock.Lock()
	world.evs.closureRefusals = []error{nil, &indexRefusal{kind: indexRefusalRetry, retryAfter: 1}}
	world.evs.stateLock.Unlock()
	waiting, err := laptop.Rewrite(ctx, &IndexRewriteArgs{ErasureId: erasureId, Complete: true, Note: []byte("note")})
	if err != nil {
		t.Fatal(err)
	}
	if waiting.PairCount != 1 || waiting.Erasure == nil || waiting.Erasure.State != SidecarErasureWaiting {
		t.Fatalf("a rewrite that waits after its first pair: %+v", waiting)
	}
	count := len(world.sets(t))
	resumed, err := world.eraserJudging(t, evsTestId("desktop"), settings, complete).Resume(ctx, &IndexResumeArgs{
		ErasureId: erasureId, Role: IndexResumeAny, Documents: documents, DocumentCount: 3, Relist: true, Complete: true, Note: []byte("note"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if again := len(world.sets(t)) - count; again != 0 || world.completed(erasureId) != 1 {
		t.Fatalf("taken up after the wait: %d CUTs again, complete %d, %+v", again, world.completed(erasureId), resumed.Rewrite)
	}
	world.checkParts(t, erasureId, documents, 3)
}

// A document that an ended part reached was that part's: the erasure lacks nothing without it, unless the index holds it
// still. One past the ended parts, or listed below its version, is lacking.
func TestIndexEraseLacksNothingOfItsEndedParts(t *testing.T) {
	keys := [][indexIdByteCount]byte{testIndexId("d", 0), testIndexId("d", 1)}
	slices.SortFunc(keys, compareIndexKeys)
	ended := indexErasePartProgress{ended: true, through: indexErasurePlace(keys[0])}
	erasure := &protocol.IndexErasure{Docs: []*protocol.IndexErased{{DocKey: keys[1][:], Version: 2}}}
	for _, c := range []struct {
		name     string
		document *IndexCutDocument
		parts    indexErasePartProgress
		want     bool
	}{
		{name: "one the ended parts reached", document: &IndexCutDocument{Key: keys[0], Version: 1}, parts: ended},
		{name: "one they reached that the index holds still", document: &IndexCutDocument{Key: keys[0], Version: 1, Held: true}, parts: ended, want: true},
		{name: "one no part reached", document: &IndexCutDocument{Key: keys[0], Version: 1}, want: true},
		{name: "one the erasure lists", document: &IndexCutDocument{Key: keys[1], Version: 2}, parts: ended},
		{name: "one it lists below its version", document: &IndexCutDocument{Key: keys[1], Version: 3}, parts: ended, want: true},
	} {
		if lacks := indexEraseLacks(erasure, []*IndexCutDocument{c.document}, c.parts); lacks != c.want {
			t.Errorf("%s: lacking %t, want %t", c.name, lacks, c.want)
		}
	}
}

// What the erasure ref says of an erasure's parts: how far the complete ones reach, nothing once an ERASE of the
// erasure's own took more, which its note tells from one of its index files' keys, and nothing of another erasure's.
func TestIndexErasePartsReadFromTheErasureRef(t *testing.T) {
	type erase struct {
		id       Id
		complete bool
		noted    bool
	}
	whole, other := evsTestId("erasure"), evsTestId("other erasure")
	read := func(erase erase) (Id, bool, bool, int64) { return erase.id, erase.complete, erase.noted, 7 }
	first, second := indexErasurePartId(whole, 0x40), indexErasurePartId(whole, 0x9000_0000)
	for _, check := range []struct {
		erases []erase
		want   indexErasePartProgress
	}{
		{erases: []erase{{id: whole, noted: true}}},
		{erases: []erase{{id: whole, noted: true}, {id: first}}, want: indexErasePartProgress{lastMs: 7}},
		{erases: []erase{{id: whole, noted: true}, {id: first, complete: true}, {id: second, complete: true}, {id: first, complete: true}}, want: indexErasePartProgress{ended: true, through: 0x9000_0000, lastMs: 7}},
		{erases: []erase{{id: whole, noted: true}, {id: second, complete: true}, {id: whole}}, want: indexErasePartProgress{ended: true, through: 0x9000_0000, lastMs: 7}},
		{erases: []erase{{id: whole, noted: true}, {id: second, complete: true}, {id: whole, noted: true}}, want: indexErasePartProgress{lastMs: 7}},
		{erases: []erase{{id: whole, noted: true}, {id: indexErasurePartId(other, 9), complete: true}, {id: other, noted: true}}},
	} {
		if parts := indexEraseParts(check.erases, whole, read); parts != check.want {
			t.Fatalf("%+v read %+v", check.erases, parts)
		}
	}
	complete := map[Id]bool{whole: true, other: false}
	indexCompleteParts([]Id{first, indexErasurePartId(other, 9)}, complete)
	if !complete[first] || complete[indexErasurePartId(other, 9)] {
		t.Fatalf("the parts of a complete erasure: %v", complete)
	}
}

// 15.2.2's erased at E for an erasure in parts: from its first part's CUT, and past another erasure's CUT that dropped a
// complete part, but not once its own ERASE opened it again.
func TestIndexRecordErasuresReadPartsAsCut(t *testing.T) {
	whole := evsTestId("erasure")
	entry := &indexRecordEntry{entryId: evsTestId("entry"), slotKeys: []RecordSlotKey{{SlotId: evsTestId("slot")}}}
	opened := &RecordStreamErasure{ErasureId: whole, Keys: []*RecordSlotKey{{SlotId: evsTestId("slot")}}}
	part := indexErasurePartId(whole, 5)
	ended := &RecordStreamErasure{ErasureId: part, Complete: true}
	none := &protocol.IndexErasureSet{}
	partListed := &protocol.IndexErasureSet{Erasures: []*protocol.IndexErasure{{ErasureId: part.Bytes()}}}
	for _, check := range []struct {
		erasures []*RecordStreamErasure
		set      *protocol.IndexErasureSet
		want     bool
	}{
		{erasures: []*RecordStreamErasure{opened}, set: none},
		{erasures: []*RecordStreamErasure{opened}, set: partListed, want: true},
		{erasures: []*RecordStreamErasure{opened, ended}, set: none, want: true},
		{erasures: []*RecordStreamErasure{opened, ended, opened}, set: none},
	} {
		if erased := newIndexRecordErasures(check.erasures, check.set).erasedAtEpoch(entry); erased != check.want {
			t.Fatalf("%d ERASEs, %d listed: erased %t", len(check.erasures), len(check.set.GetErasures()), erased)
		}
	}
}

// A set full of others' pending erasures makes the first CUT wait, as it does any.
func TestIndexCutPartsWaitOnAFullSet(t *testing.T) {
	world, documents := testPartsWorld(t, "d", 9)
	eraser := world.completingEraser(t)
	pending := []*IndexCutDocument{}
	for index := range 728 {
		pending = append(pending, &IndexCutDocument{Key: testIndexId("pending", index), Version: 1})
	}
	testCut(t, eraser, "pending erasure", pending...)
	if _, err := eraser.CutParts(context.Background(), &IndexCutPartsArgs{ErasureId: evsTestId("erasure"), Documents: documents, DocumentCount: 8}); !errors.Is(err, ErrIndexErasureSetFull) {
		t.Fatalf("a full set answered %v", err)
	}
}

// ur evs erasures lists an erasure in parts once, under its own id: not done while its own last CUT is out, though each
// part's last ERASE says that part complete, and not stalled while its parts end one after the other. The ERASEs are sent
// here as an eraser sends them, since the stand-in's repo is a general one, whose history proves no part rewritten. That an
// eraser sends them is TestIndexCutPartsListsEveryDocument's and, on evs's engine,
// TestEvsFileEraseOfMoreDocumentsThanOneCutEndsEndToEnd's.
func TestEvsErasuresListAnErasureInPartsOnce(t *testing.T) {
	ctx := context.Background()
	writer, _, _ := newEvsTestDropPusher(t)
	writer.world.autoRefs = true
	erasureId := evsTestId("erasure")
	for index, erase := range []struct {
		id       Id
		complete bool
		state    string
	}{
		{id: erasureId, state: SidecarErasureRewriting},
		{id: indexErasurePartId(erasureId, 0x40), complete: true, state: SidecarErasureRewriting},
		{id: indexErasurePartId(erasureId, 0x9000_0000), complete: true, state: SidecarErasureRewriting},
		{id: erasureId, complete: true, state: SidecarErasureDone},
	} {
		if _, err := writer.repo.Erase(ctx, &EvsEraseArgs{
			ErasureId: erase.id, Keys: []*EvsErasedKey{{SlotId: evsTestId(fmt.Sprintf("slot %d", index))}}, Complete: erase.complete,
		}); err != nil {
			t.Fatal(err)
		}
		// two of these waits are past ErasureStallAfter, one is not
		writer.test.clock.advance(20 * time.Hour)
		if erases, err := writer.repo.ReadErasures(ctx, 0); err != nil || len(erases) != index+1 {
			t.Fatalf("%d of %d ERASEs read: %v", len(erases), index+1, err)
		}
		listed, err := writer.repo.Erasures(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(listed) != 1 || listed[0].ErasureId != erasureId || listed[0].State != erase.state {
			t.Fatalf("after %d ERASEs %d erasures are listed, the first %+v", index+1, len(listed), listed[:min(1, len(listed))])
		}
	}
}
