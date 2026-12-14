//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Only the two read methods are implemented. No journal or index writer.
type testPayloadDocumentIndex struct {
	RecordEraseIndex
	events []string
	hook   func() error
}

func (index *testPayloadDocumentIndex) LogKind() protocol.RepoKind {
	index.events = append(index.events, "vault")
	return protocol.RepoKind_REPO_KIND_VAULT
}

func (index *testPayloadDocumentIndex) DocKey(ref Id, path []byte) ([indexIdByteCount]byte, error) {
	index.events = append(index.events, string(path))
	key := [indexIdByteCount]byte{ref[0]}
	if path[0] == 'e' {
		key[1] = path[len(path)-1]
	}
	if index.hook != nil {
		return key, index.hook()
	}
	return key, nil
}

func (index *testPayloadDocumentIndex) include(c *RecordEntryCopy) bool {
	index.events = append(index.events, "?"+c.Path)
	return (RecordSlotKey{SlotId: c.SlotId, KeyIndex: c.KeyIndex}) != (RecordSlotKey{SlotId: Id{1}, KeyIndex: 4})
}

// Supply the same local metadata to an ordinary reader and a private
// enrollment with a compact note. Nothing is synced after this setup.
func testPayloadDocuments(t *testing.T) (*testPayloadCard, *RecordEraser, []Id) {
	t.Helper()
	w := testEnrolledCard(t, "")
	b, g := w.binding, w.binding.owner
	streams := b.record.writer.boundStreams().(*testNoticeOwner)
	streams.events = nil
	t.Cleanup(func() {
		w.calls(t)
		if len(streams.events) != 0 {
			t.Fatal("document lookup refreshed a stream")
		}
	})
	resident := &RecordReader{logs: map[Id]*recordReadLog{}}
	ordinary := resident.readLog(g.logId)
	reader := b.record.reader
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	g.lock.Lock()
	defer g.lock.Unlock()
	log := reader.logs[g.logId]
	if log.notes == nil || log.ordered[5].Header != log.notes.header {
		t.Fatal("expected a compact note")
	}
	a, z, absent := Id{10}, Id{11}, Id{12}
	for _, target := range []*recordReadLog{ordinary, log} {
		target.streamPushes = map[Id][]*RecordReadPush{a: {{Version: 5}}, z: nil}
		target.streamRefIds = map[Id]Id{a: {3}, z: {2}, absent: {1}}
		target.complete = false
	}
	g.complete = false
	first, shell, missing, malformed, note := log.ordered[0], log.ordered[2], log.ordered[3], log.ordered[4], log.ordered[5]
	first.Header = &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindClaim), RunId: w.run[:]}}
	first.State = RecordEntryForked
	first.Copies = []*RecordEntryCopy{
		{StreamSidecarId: absent},
		{StreamSidecarId: a, SlotId: Id{1}, KeyIndex: 1, Version: 2, Path: "e/1", BodyVersion: 91},
		{StreamSidecarId: a, SlotId: Id{1}, KeyIndex: 2, Version: 7, Path: "e/1"},
		{StreamSidecarId: z, SlotId: Id{1}, KeyIndex: 3, Version: 4, Path: "e/2"},
		{StreamSidecarId: absent, SlotId: Id{1}, KeyIndex: 4, Version: 8, Path: "e/3"},
	}
	// Later occurrence, empty inner and outer headers, truncated run.
	log.ordered[1].EntryId = first.EntryId
	shell.Header, missing.Header = &StoredRecordHeader{}, nil
	malformed.Header = &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindContext), RunId: []byte{1}}}
	malformed.Copies = []*RecordEntryCopy{{StreamSidecarId: a, SlotId: Id{2}, KeyIndex: 7, Path: "e/4"}}
	note.Copies = []*RecordEntryCopy{{StreamSidecarId: a, SlotId: Id{3}, KeyIndex: 8, Version: 9, Path: "e/5"}}
	log.searchChangedWithLock()
	for _, row := range log.ordered {
		metadata := (&RecordReadEntry{
			LogId: g.logId, EntryId: row.EntryId, State: row.State, Header: row.Header, Copies: row.Copies,
		}).clone()
		if row == note {
			metadata.Header = &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindNote)}}
		}
		ordinary.ordered = append(ordinary.ordered, metadata)
	}
	ids := []Id{first.EntryId, shell.EntryId, missing.EntryId, Id{99}, malformed.EntryId, note.EntryId, first.EntryId}
	limits := &g.archive.limits
	limits.documentIds, limits.journalStreams = len(ids), 2
	limits.journalCopies, limits.journalPathBytes = 12, 30
	return w, &RecordEraser{record: &SidecarRecord{reader: resident}}, ids
}

func TestRecordPayloadDocumentsOrder(t *testing.T) {
	w, ordinary, ids := testPayloadDocuments(t)
	logId := w.binding.owner.logId
	expected, got := &testPayloadDocumentIndex{}, &testPayloadDocumentIndex{}
	wantDocs, wantCards, err := ordinary.documentsOf(t.Context(), expected, logId, ids, expected.include)
	if err != nil {
		t.Fatal(err)
	}
	eraser := w.binding.record.Eraser()
	docs, cards, err := eraser.documentsOf(t.Context(), got, logId, ids, got.include)
	if err != nil || !reflect.DeepEqual(docs, wantDocs) || !reflect.DeepEqual(cards, wantCards) ||
		!reflect.DeepEqual(got.events, expected.events) {
		t.Fatalf("different documents, cards or callbacks: %v, %v", got.events, err)
	}
	card := string(indexRunCardName(w.run))
	step := []string{"?e/1", "e/1", card, "?e/1", "e/1", card, "?e/2", "e/2", card, "?e/3"}
	events := append(append(append([]string{"vault"}, step...), "?e/5", "e/5"), step...)
	if !reflect.DeepEqual(got.events, events) || len(docs) != 5 || len(cards) != 2 ||
		!docs[0].ThroughEpoch || docs[1].Version != 4 || !docs[2].ThroughEpoch ||
		docs[3].Version != 7 || docs[4].Version != 9 || cards[0].RefId != (Id{2}) ||
		cards[0].StreamSidecarId != (Id{11}) || cards[1].RefId != (Id{3}) ||
		cards[1].StreamSidecarId != (Id{10}) || cards[0].RunId != w.run || cards[1].RunId != w.run {
		t.Fatalf("wrong prefix, filter, order, versions or card source: %v", got.events)
	}
	// A ref without a push-map key cannot name an included copy.
	docs, cards, err = eraser.documentsOf(t.Context(), got, logId, ids, nil)
	if docs != nil || cards != nil || !errors.Is(err, ErrRecordEraseIndexUnavailable) {
		t.Fatalf("accepted missing stream or returned partial results: %v", err)
	}
}

func TestRecordPayloadDocumentsLimits(t *testing.T) {
	w, _, ids := testPayloadDocuments(t)
	g, eraser := w.binding.owner, w.binding.record.Eraser()
	original := g.archive.limits
	for _, which := range []string{"ids", "streams", "copies", "paths"} {
		next := original
		events := 1
		switch which {
		case "ids":
			next.documentIds--
		case "streams":
			next.journalStreams--
		case "copies":
			next.journalCopies--
			events = 13
		case "paths":
			next.journalPathBytes--
			events = 13
		}
		g.lock.Lock()
		g.archive.limits = next
		g.lock.Unlock()
		index := &testPayloadDocumentIndex{}
		docs, cards, err := eraser.documentsOf(t.Context(), index, g.logId, ids, index.include)
		if docs != nil || cards != nil || err != ErrBlobTooLarge || errors.Is(err, ErrRecordEraseTooLarge) ||
			errors.Is(err, ErrRecordEraseInvalid) || len(index.events) != events {
			t.Fatalf("%s: partial or permanent result, events %v, error %v", which, index.events, err)
		}
	}
}

func TestRecordPayloadDocumentsCallbacks(t *testing.T) {
	w, _, ids := testPayloadDocuments(t)
	g, eraser := w.binding.owner, w.binding.record.Eraser()
	revise := func() {
		reader := w.binding.record.reader
		if !reader.stateLock.TryLock() {
			t.Fatal("reader lock held")
		}
		reader.logs[g.logId].searchChangedWithLock()
		reader.stateLock.Unlock()
		if !g.lock.TryLock() {
			t.Fatal("owner lock held")
		}
		refs := g.refs
		g.lock.Unlock()
		if refs != 1 {
			t.Fatal("callback held a lease")
		}
	}
	index := &testPayloadDocumentIndex{}
	docs, cards, err := eraser.documentsOf(t.Context(), index, g.logId, ids, func(*RecordEntryCopy) bool {
		revise()
		return false
	})
	if docs != nil || cards != nil || err != errRecordPayloadBusy || len(index.events) != 1 {
		t.Fatalf("ignored prefix change after rejecting a copy: %v", err)
	}
	fail := errors.New("local key lookup failed")
	for _, want := range []error{errRecordPayloadBusy, fail, context.Canceled} {
		ctx, cancel := context.WithCancel(t.Context())
		index := &testPayloadDocumentIndex{hook: func() error {
			if want == context.Canceled {
				cancel()
				return nil
			}
			revise()
			if want == fail {
				return fail
			}
			return nil
		}}
		docs, cards, err := eraser.documentsOf(ctx, index, g.logId, ids, nil)
		cancel()
		if docs != nil || cards != nil || err != want || len(index.events) != 2 {
			t.Fatalf("published after callback or lost its error: got %v, want %v", err, want)
		}
	}
}

func TestRecordPayloadDocumentsFreshness(t *testing.T) {
	w, ordinary, ids := testPayloadDocuments(t)
	logId := w.binding.owner.logId
	// The resident route retains the original ref snapshot while later
	// point reads, even a repeated ID, still see a callback's update.
	calls := 0
	index := &testPayloadDocumentIndex{hook: func() error {
		calls++
		if calls == 2 {
			reader := ordinary.record.reader
			if !reader.stateLock.TryLock() {
				t.Fatal("resident reader locked during card lookup")
			}
			log := reader.logs[logId]
			log.streamRefIds[Id{10}] = Id{1}
			log.ordered[0].Copies[1].Version = 12
			log.ordered[5].Copies[0].Version = 11
			log.searchChangedWithLock()
			reader.stateLock.Unlock()
		}
		return nil
	}}
	docs, cards, err := ordinary.documentsOf(t.Context(), index, logId, ids, index.include)
	if err != nil || len(docs) != 5 || len(cards) != 2 || cards[1].RefId != (Id{3}) ||
		docs[3].Version != 12 || docs[4].Version != 11 {
		t.Fatalf("resident lookup changed its snapshot order: %v", err)
	}
	// Retirement inside the private card callback must discard the
	// already staged entry key and prevent the next lookup.
	calls = 0
	index = &testPayloadDocumentIndex{hook: func() error {
		calls++
		if calls == 2 {
			w.binding.follower.moveTo(SidecarConfigFollowerClosed, "")
		}
		return nil
	}}
	docs, cards, err = w.binding.record.Eraser().documentsOf(t.Context(), index, logId, ids, index.include)
	if docs != nil || cards != nil || err != ErrEvsNoConfig || calls != 2 {
		t.Fatalf("retired route returned a partial listing: %v", err)
	}
}

// Stop before any draw, index update or journal write. An earlier
// listing and all prior classifications must survive a late failure.
func TestRecordPayloadDocumentsPromotions(t *testing.T) {
	w, ordinary, ids := testPayloadDocuments(t)
	b, g := w.binding, w.binding.owner
	malformed, note := ids[4], ids[5]
	input := func() *recordEraseJournal {
		return &recordEraseJournal{
			LogId: g.logId, EntryIds: []Id{malformed, note, Id{99}, note},
			Missing: []Id{Id{99}, note, malformed, note}, Erased: []Id{{100}},
			Listing: true, Documents: []*recordEraseJournalDocument{{Version: 91}},
			Cards: []*recordEraseJournalCard{{RunId: Id{101}}},
		}
	}
	journal := input()
	g.lock.Lock()
	g.archive.limits.rereadIds = 9
	g.archive.limits.journalPathBytes = 8 // e/4, e/5, then the repeated e/5
	g.lock.Unlock()
	query := recordPayloadJournalQuery{read: recordPayloadJournalReread, journal: journal}
	staged, err := b.journalMetadata(t.Context(), g.logId, query)
	if err != nil || len(staged.reread) != 4 {
		t.Fatalf("missing staged points: %v", err)
	}
	index := &testPayloadDocumentIndex{}
	eraser := b.record.Eraser()
	keys, err := eraser.rereadMetadata(t.Context(), b.record.reader, journal, index, staged.reread)
	if err != ErrBlobTooLarge || keys != nil || !reflect.DeepEqual(index.events, []string{"vault", "e/5"}) ||
		!reflect.DeepEqual(journal, input()) {
		t.Fatalf("failed listing changed the previous journal: %v, %v", index.events, err)
	}
	g.lock.Lock()
	g.archive.limits.journalPathBytes = 9
	g.lock.Unlock()
	keys, err = eraser.rereadMetadata(t.Context(), b.record.reader, journal, index, staged.reread)
	wantKeys := []*RecordSlotKey{{SlotId: Id{2}, KeyIndex: 7}, {SlotId: Id{3}, KeyIndex: 8}}
	if err != nil || !reflect.DeepEqual(keys, wantKeys) || !reflect.DeepEqual(journal.Missing, []Id{{99}}) ||
		!reflect.DeepEqual(journal.Erased, []Id{{100}, malformed, note}) ||
		!journal.Listing || len(journal.Documents) != 1 || journal.Documents[0].Version != 9 || len(journal.Cards) != 0 {
		t.Fatalf("successful retry changed promotion order or multiplicity: %v", err)
	}
	// A resident index error still follows the original in-loop promotions.
	previous := input()
	fault := errors.New("local index unavailable")
	index = &testPayloadDocumentIndex{hook: func() error { return fault }}
	_, err = ordinary.rereadMetadata(t.Context(), ordinary.record.reader, previous, index, nil)
	if err != fault || !reflect.DeepEqual(previous.Missing, journal.Missing) ||
		!reflect.DeepEqual(previous.Erased, journal.Erased) || previous.Documents[0].Version != 91 {
		t.Fatalf("changed resident failure order: %v", err)
	}
}
