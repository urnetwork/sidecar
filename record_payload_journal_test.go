//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Ordered metadata only. These in-memory rows never enter a stream,
// store, journal, authority check, signer or erasure operation.
func testPayloadJournalRows() (*RecordReader, *recordReadLog) {
	reader := &RecordReader{logs: map[Id]*recordReadLog{}}
	log := reader.readLog(Id{80})
	makeRow := func(id byte, state RecordEntryState, kind RecordKind, indices ...byte) *RecordReadEntry {
		row := &RecordReadEntry{
			LogId: log.logId, EntryId: Id{id}, State: state,
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(kind), RunId: make([]byte, len(Id{}))}},
		}
		for i, n := range indices {
			slot := Id{50}
			if n == 0 {
				slot = Id{}
			}
			row.Copies = append(row.Copies, &RecordEntryCopy{
				SlotId: slot, KeyIndex: uint32(n), StreamSidecarId: Id{byte(i + 10)},
				Version: uint64(i + 1), Path: "e/1",
			})
		}
		return row
	}
	log.ordered = []*RecordReadEntry{
		makeRow(1, RecordEntryErased, RecordKindNote, 0, 1, 2, 1),
		makeRow(2, RecordEntryExpired, RecordKindContext, 1, 3),
		makeRow(1, RecordEntryForked, RecordKindClaim, 4),
		makeRow(3, RecordEntryLive, RecordKindLogSettings, 5),
		makeRow(4, RecordEntryLive, RecordKindNote, 6),
		makeRow(5, RecordEntryLive, RecordKindNote, 7),
		makeRow(6, RecordEntryLost, RecordKindNote, 8),
		makeRow(7, RecordEntryLive, RecordKindContext),
		makeRow(8, RecordEntryLive, RecordKindNote),
	}
	log.ordered[0].Copies[0].Path = ""
	log.ordered[6].Header = nil
	log.ordered[7].Header.Header.RunId = nil
	log.ordered[8].Header = &StoredRecordHeader{}
	log.streamPushes[Id{10}] = []*RecordReadPush{{Version: 1}}
	log.streamPushes[Id{11}] = nil
	log.streamRefIds[Id{10}], log.streamRefIds[Id{12}] = Id{90}, Id{91}
	return reader, log
}

func testPayloadJournalSnapshot(reader *RecordReader, log *recordReadLog, query recordPayloadJournalQuery, limits recordPayloadArchiveLimits) (*recordPayloadJournalMetadata, error) {
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	return query.snapshotWithLock(log, limits, nil)
}

func TestRecordPayloadJournalPoints(t *testing.T) {
	reader, log := testPayloadJournalRows()
	limits := recordPayloadArchiveLimits{journalCopies: 4, journalPathBytes: 9, journalStreams: 2}
	point := func(mode recordPayloadJournalRead, n byte) *recordPayloadJournalMetadata {
		t.Helper()
		query := recordPayloadJournalQuery{read: mode, entryId: Id{n}}
		got, err := testPayloadJournalSnapshot(reader, log, query, limits)
		if err != nil || got == nil {
			t.Fatalf("point %d failed: %v", n, err)
		}
		return got
	}
	first, found := reader.Entry(log.logId, Id{1})
	doc := point(recordPayloadJournalDocument, 1)
	keys := point(recordPayloadJournalKeys, 1)
	if !found || !doc.found || !doc.hasHeader || !doc.hasFields || doc.kind != first.Kind() ||
		!doc.hasRun || doc.runId != (Id{}) || doc.entryId != first.EntryId || len(doc.documents) != len(first.Copies) ||
		len(keys.keys) != len(first.Copies) || keys.documents != nil || doc.keys != nil {
		t.Fatal("point lost the first match, zero run or copy order")
	}
	for i, location := range first.Copies {
		key := RecordSlotKey{SlotId: location.SlotId, KeyIndex: location.KeyIndex}
		if keys.keys[i] != key || doc.documents[i] != (recordPayloadJournalCopy{
			key: key, streamId: location.StreamSidecarId, version: location.Version, path: location.Path,
		}) {
			t.Fatal("altered location or lost zero or duplicate slot")
		}
	}
	doc.documents[1].path = "local"
	keys.keys[1].KeyIndex = 99
	if point(recordPayloadJournalDocument, 1).documents[1].path != "e/1" || point(recordPayloadJournalKeys, 1).keys[1].KeyIndex != 1 {
		t.Fatal("returned a live copy alias")
	}
	lost, empty, shell := point(recordPayloadJournalHeader, 6), point(recordPayloadJournalDocument, 7), point(recordPayloadJournalHeader, 8)
	if !lost.found || lost.hasHeader || !empty.found || empty.hasRun || len(empty.documents) != 0 ||
		!shell.hasHeader || shell.hasFields || point(recordPayloadJournalHeader, 9).found {
		t.Fatal("missing, no header and no copies collapsed")
	}
	expected := map[Id]Id{}
	streams, _ := reader.Streams(log.logId)
	for _, stream := range streams {
		expected[stream.StreamSidecarId] = stream.RefId
	}
	refs := point(recordPayloadJournalStreams, 0).refs
	if !reflect.DeepEqual(refs, expected) || len(refs) != 2 {
		t.Fatal("included a ref without a push-map key or lost an empty stream")
	}
	delete(refs, Id{10})
	if point(recordPayloadJournalStreams, 0).refs[Id{10}] != (Id{90}) {
		t.Fatal("stream map aliased the reader")
	}
}

func testPayloadJournalLateQuery() recordPayloadJournalQuery {
	return recordPayloadJournalQuery{
		read: recordPayloadJournalLate,
		named: map[Id]Id{
			Id{1}: Id{20}, Id{2}: Id{21}, Id{3}: Id{21}, Id{4}: Id{22}, Id{6}: Id{21},
		},
		journaled: map[Id]bool{Id{22}: true},
		held:      map[RecordSlotKey]bool{{SlotId: Id{50}, KeyIndex: 2}: true},
	}
}

func TestRecordPayloadJournalLate(t *testing.T) {
	reader, log := testPayloadJournalRows()
	q := testPayloadJournalLateQuery()
	got, err := testPayloadJournalSnapshot(reader, log, q, recordPayloadArchiveLimits{journalCopies: 7})
	if err != nil || got == nil {
		t.Fatalf("late scan: %v", err)
	}
	// Independent replay on the ordinary detached rows.
	want := []recordPayloadJournalLateKey{}
	prior := testPayloadJournalLateQuery()
	for _, row := range reader.Entries(log.logId) {
		group, named := prior.named[row.EntryId]
		if !named || prior.journaled[group] || row.Header == nil || row.Kind().Class() == RecordClassLog {
			continue
		}
		for _, location := range row.Copies {
			key := RecordSlotKey{SlotId: location.SlotId, KeyIndex: location.KeyIndex}
			if location.SlotId == (Id{}) || prior.held[key] {
				continue
			}
			prior.held[key] = true
			want = append(want, recordPayloadJournalLateKey{erasureId: group, entryId: row.EntryId, key: key})
		}
	}
	if !slices.Equal(got.late, want) || len(got.late) != 3 || got.late[0].key.KeyIndex != 1 ||
		got.late[1].key.KeyIndex != 3 || got.late[1].erasureId != (Id{21}) || got.late[2].key.KeyIndex != 4 ||
		got.late[2].entryId != (Id{1}) || !reflect.DeepEqual(q, testPayloadJournalLateQuery()) {
		t.Fatal("changed the first attribution, ordered occurrences or caller maps")
	}
}

func TestRecordPayloadJournalLimits(t *testing.T) {
	reader, log := testPayloadJournalRows()
	for _, tc := range []struct {
		query  recordPayloadJournalQuery
		limits recordPayloadArchiveLimits
	}{
		{query: recordPayloadJournalQuery{read: recordPayloadJournalKeys, entryId: Id{1}}, limits: recordPayloadArchiveLimits{journalCopies: 3}},
		{query: recordPayloadJournalQuery{read: recordPayloadJournalDocument, entryId: Id{1}}, limits: recordPayloadArchiveLimits{journalCopies: 4, journalPathBytes: 8}},
		{query: recordPayloadJournalQuery{read: recordPayloadJournalStreams}, limits: recordPayloadArchiveLimits{journalStreams: 1}},
		{query: testPayloadJournalLateQuery(), limits: recordPayloadArchiveLimits{journalCopies: 6}},
	} {
		got, err := testPayloadJournalSnapshot(reader, log, tc.query, tc.limits)
		if got != nil || err != ErrBlobTooLarge || errors.Is(err, ErrRecordEraseInvalid) || errors.Is(err, ErrRecordEraseTooLarge) {
			t.Fatalf("partial or permanent refusal for %d: %v", tc.query.read, err)
		}
	}
	headerless, err := testPayloadJournalSnapshot(reader, log, recordPayloadJournalQuery{read: recordPayloadJournalDocument, entryId: Id{6}}, recordPayloadArchiveLimits{})
	if err != nil || headerless == nil || !headerless.found || headerless.hasHeader || len(headerless.documents) != 0 {
		t.Fatalf("charged a headerless document: %v", err)
	}
	empty, err := testPayloadJournalSnapshot(reader, log, recordPayloadJournalQuery{read: recordPayloadJournalLate}, recordPayloadArchiveLimits{})
	if err != nil || empty == nil || len(empty.late) != 0 {
		t.Fatalf("empty selection: %v", err)
	}
}

func TestRecordPayloadJournalEnrolled(t *testing.T) {
	// This existing enrolled fixture fails any signed-envelope read and
	// counts every Size and ReadAt on each private body.
	w := testEnrolledCard(t, "")
	b := w.binding
	g := b.owner
	log := g.reader.readLog(g.logId)
	note := g.rows[5].entry
	if log.notes == nil || note.Header != log.notes.header || len(note.Header.Header.GetEntryId()) != 0 {
		t.Fatal("expected a compact note")
	}
	q := recordPayloadJournalQuery{read: recordPayloadJournalHeader, entryId: note.EntryId}
	got, err := b.journalMetadata(t.Context(), g.logId, q)
	if err != nil || got == nil || !got.found || got.entryId != note.EntryId || got.kind != RecordKindNote ||
		!got.hasRun || got.runId != w.run || got.keys != nil || got.documents != nil {
		t.Fatalf("lost compact metadata: %v", err)
	}
	q.read = recordPayloadJournalDocument
	if result, err := b.journalMetadata(t.Context(), g.logId, q); result != nil || err != ErrBlobTooLarge {
		t.Fatalf("zero allowance ignored: %v", err)
	}
	if result, err := b.journalMetadata(t.Context(), Id{88}, q); result != nil || err != errRecordPayloadMode {
		t.Fatalf("redirected a different log: %v", err)
	}
	w.calls(t)
}

// Arm the final live route callback after its entry check. It must run
// after lease release and before the result can escape.
type testPayloadJournalRoute struct {
	context.Context
	arm func()
}

func (self testPayloadJournalRoute) Done() <-chan struct{} {
	self.arm()
	return self.Context.Done()
}

func TestRecordPayloadJournalCurrency(t *testing.T) {
	w := testEnrolledCard(t, "")
	b, g := w.binding, w.binding.owner
	log := g.reader.readLog(g.logId)
	q := recordPayloadJournalQuery{read: recordPayloadJournalHeader, entryId: g.rows[0].entry.EntryId}
	refuse := func(ctx context.Context, want error) {
		t.Helper()
		got, err := b.journalMetadata(ctx, g.logId, q)
		if got != nil || err != want {
			t.Fatalf("stale metadata, error %v, want %v", err, want)
		}
	}
	g.complete, log.complete = false, false
	if got, err := b.journalMetadata(t.Context(), g.logId, q); err != nil || got == nil || !got.found {
		t.Fatalf("rejected a published prefix: %v", err)
	}
	g.archive.pending = true
	refuse(t.Context(), errRecordPayloadBusy)
	g.archive.pending = false
	g.withdrawn = true
	refuse(t.Context(), errRecordPayloadBusy)
	g.withdrawn = false
	g.visible--
	refuse(t.Context(), errRecordPayloadBusy)
	g.visible++
	last := len(g.rows) - 1
	prior := g.rows[last].entry
	g.rows[last].entry = g.rows[0].entry
	refuse(t.Context(), errRecordPayloadBusy)
	g.rows[last].entry = prior
	deadline, expire := context.WithCancel(t.Context())
	expire()
	refuse(testNoticeDeadline{Context: deadline}, context.DeadlineExceeded)
	called := false
	refuse(testPayloadJournalRoute{Context: t.Context(), arm: func() {
		w.clock.hook = func() {
			w.clock.hook = nil
			called = true
			if !g.lock.TryLock() {
				t.Fatal("owner lock held across live check")
			}
			refs := g.refs
			g.lock.Unlock()
			if refs != 1 || !g.reader.stateLock.TryLock() {
				t.Fatal("lease or reader lock held across live check")
			}
			log.searchChangedWithLock()
			g.reader.stateLock.Unlock()
		}
	}}, errRecordPayloadBusy)
	if !called {
		t.Fatal("missing final route check")
	}
	w.calls(t)
	b.release()
	refuse(t.Context(), ErrSidecarClosed)
}
