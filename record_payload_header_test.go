//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"
)

// Two independent verified pushes through the single private record
// assembly. A fresh reader cannot replay the first push on the second Sync.
func testPayloadNotes(t *testing.T, splitRun, short bool) (*recordPayloadGeneration, *testPayloadUpdates, enrolledRecordPages) {
	t.Helper()
	args, streams := testPayloadChanges(t)
	world := streams.world
	id := world.auth.logId
	env := testRecordSealEnv(t, world.writerId, world.key, nil)
	limits := recordPayloadArchiveLimits{rows: 2, bytes: 8192}
	for i, text := range []string{"first", "second"} {
		note := testRecordNoteArgs(id, text)
		note.Tainted = i == 1
		if splitRun && i == 1 {
			run := NewId()
			note.RunId = &run
		}
		entry, err := RecordSeal(env, note)
		if err != nil {
			t.Fatal(err)
		}
		streams.entries[i] = entry
		streams.slots[i] = RecordSlot{SlotId: NewEvsSlotId(), Rows: []*RecordSlotRow{entry.SlotRow(0)}}
		limits.notePageBytes += int64(len(entry.Signed))
	}
	if short {
		limits.notePageBytes--
	}
	record := &SidecarRecord{writer: newRecordWriter(&SidecarRecordArgs{
		SidecarId: world.writerId, Store: args.Store, Streams: streams,
		Auth: args.Auth, Clock: testPayloadArchiveClock{}, Settings: defaultSidecarRecordSettings(),
	})}
	g, err := newRecordPayloadRetention(record, id, limits, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := g.close(); err != nil {
			t.Error(err)
		}
		testPayloadGone(t, args)
	})
	for _, version := range []uint64{1, 2, 2} {
		streams.version = version
		if err := g.sync(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if record.reader != g.reader || !g.complete || len(g.rows) != 2 || !slices.Equal(streams.after, []uint64{0, 1}) {
		t.Fatalf("wrong reader or suffix: %v", streams.after)
	}
	return g, streams, enrolledRecordPages{reader: record.reader}
}

func TestRecordPayloadNoteHeaders(t *testing.T) {
	g, streams, pages := testPayloadNotes(t, false, false)
	notes := g.reader.readLog(g.logId).notes
	if notes == nil || notes.header == nil || len(notes.header.Bytes) != 0 || !slices.Equal(notes.seqs, []uint64{1, 2}) {
		t.Fatal("common note facts missing")
	}
	rows, total, err := pages.DisplayPage(t.Context(), g.logId, 0, 2)
	if err != nil || total != 2 || len(rows) != 2 {
		t.Fatalf("exact page allowance: %v", err)
	}
	caps := &SessionCaps{record: g.archive.retention.record}
	for i, row := range rows {
		entry, sealed := g.rows[i].entry, streams.entries[i]
		header, err := sealed.Header()
		if err != nil || entry.Header != notes.header || entry.SignedBytes != nil || entry.Leaf != sealed.Leaf ||
			row.Header == notes.header || !bytes.Equal(row.Header.Bytes, header.Bytes) || !proto.Equal(row.Header.Header, header.Header) ||
			row.Header.LeafHash() != entry.Leaf || row.EntryId != sealed.EntryId || len(row.Body) == 0 || row.Flagged != (i == 1) {
			t.Fatalf("header or body changed on row %d: %v", i, err)
		}
		if got := caps.heldRunId(g.logId, &recordHeldBody{Seq: sealed.Seq}); got != recordIdOf(header.Header.GetRunId()) {
			t.Fatalf("lost sequence %d", sealed.Seq)
		}
	}
	clear(rows[0].Header.Bytes)
	clear(rows[0].Header.Header.RunId)
	streams.erase = true
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	again, total, err := pages.DisplayPage(t.Context(), g.logId, 0, 1)
	if err != nil || total != 2 || len(again) != 1 || again[0].State != RecordEntryErased || again[0].Body != nil ||
		again[0].Header.LeafHash() != streams.entries[0].Leaf || len(rows[0].Body) == 0 {
		t.Fatalf("header or prior detached body lost to erasure: %v", err)
	}
	if err := g.close(); err != nil {
		t.Fatal(err)
	}
	want := Id(bytes.Repeat([]byte{0x77}, 16))
	if got := caps.heldRunId(g.logId, &recordHeldBody{Seq: 1}); got != want ||
		recordIdOf(again[0].Header.Header.GetRunId()) != want || rows[1].Header.LeafHash() != streams.entries[1].Leaf {
		t.Fatal("caller mutation or retirement changed note facts")
	}
}

func TestRecordPayloadNoteSelection(t *testing.T) {
	g, streams, pages := testPayloadNotes(t, false, true)
	fault := errors.New("private note envelope")
	g.rows[1].headers.store = &testInlineStore{SidecarStore: g.rows[1].headers.store, fault: fault}
	testDisplayRefused(t, t.Context(), pages, g.logId, ErrBlobTooLarge)
	rows, total, err := pages.DisplayPage(t.Context(), g.logId, 0, 1)
	if err != nil || len(rows) != 1 || total != 2 || rows[0].Header.LeafHash() != streams.entries[0].Leaf {
		t.Fatalf("unselected envelope was needed: %v", err)
	}
	if page, count, err := pages.DisplayPage(t.Context(), g.logId, 1, 1); err != ErrSidecarStoreFailed || page != nil || count != 0 {
		t.Fatalf("partial results or leaked store error: %v", err)
	}
	other, split, view := testPayloadNotes(t, true, false)
	full := other.rows[1].entry.Header
	if len(full.Bytes) == 0 || full.LeafHash() != split.entries[1].Leaf {
		t.Fatal("different run lost its header")
	}
	other.rows[1].headers.store = &testInlineStore{SidecarStore: other.rows[1].headers.store, fault: fault}
	shown, count, err := view.DisplayPage(t.Context(), other.logId, 1, 1)
	if err != nil || len(shown) != 1 || count != 2 || shown[0].Header != full {
		t.Fatalf("different run opened a compact envelope: %v", err)
	}
}

type testNoteHeaderStore struct {
	SidecarStore
	before func()
}

func (self *testNoteHeaderStore) Open(name string) (io.ReadCloser, error) {
	self.before()
	return self.SidecarStore.Open(name)
}

func TestRecordPayloadNoteCurrency(t *testing.T) {
	g, _, pages := testPayloadNotes(t, false, false)
	first := &testDisplayBody{BlobSource: g.rows[0].inner}
	g.rows[0].inner = first
	ref := &g.rows[1]
	ref.entry.Leaf[0] ^= 1
	testDisplayRefused(t, t.Context(), pages, g.logId, ErrSidecarStoreFailed)
	first.cleared(t)
	ref.entry.Leaf[0] ^= 1
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	before := func() {
		if !g.reader.stateLock.TryLock() {
			t.Fatal("display opened a sealed envelope under the reader lock")
		}
		g.reader.stateLock.Unlock()
		if !g.lock.TryLock() {
			t.Fatal("display opened a sealed envelope under the owner lock")
		}
		g.lock.Unlock()
		if err := g.sync(t.Context()); err != errRecordPayloadBusy {
			t.Fatalf("header lost its generation lease: %v", err)
		}
	}
	store := &testNoteHeaderStore{SidecarStore: ref.headers.store, before: func() {
		before()
		cancel()
	}}
	ref.headers.store = store
	testDisplayRefused(t, ctx, pages, g.logId, context.Canceled)
	first.cleared(t)
	store.before = func() {
		before()
		g.reader.noteErased(g.logId, []Id{ref.entry.EntryId}, nil)
	}
	testDisplayRefused(t, t.Context(), pages, g.logId, errRecordPayloadBusy)
	first.cleared(t)
	if !ref.entry.State.KeyGone() || ref.committed != nil {
		t.Fatal("lease release did not drain header-time withdrawal")
	}
}

// The compact note is between context and body-apart rows, with an
// authenticated policy after it. The next push changes both decisions.
func TestRecordPayloadNoteArchive(t *testing.T) {
	g, streams, auth := testPayloadArchiveOwner(t, recordPayloadArchiveLimits{rows: 2, bytes: 8192, notePageBytes: 8192})
	if err := g.sync(t.Context()); err != nil || auth.decisions != 1 {
		t.Fatalf("first policy: %v", err)
	}
	notes := g.reader.readLog(g.logId).notes
	if notes == nil || len(g.rows) != 4 || !slices.Equal(notes.seqs, []uint64{streams.more[0].Seq}) {
		t.Fatal("wrong note in mixed push")
	}
	for i, ref := range g.rows {
		if (ref.entry.Header == notes.header) != (i == 1) || (len(ref.entry.Header.Bytes) == 0) != (i == 1) {
			t.Fatalf("wrong header shape at %d", i)
		}
	}
	testPayloadArchiveStates(t, g, RecordEntryLive, RecordEntryArchived, RecordEntryWithheld, RecordEntryLive)
	streams.version, streams.erase = 2, true
	if err := g.sync(t.Context()); err != nil || auth.decisions != 3 {
		t.Fatalf("replacement policy: %v", err)
	}
	testPayloadArchiveStates(t, g, RecordEntryErased, RecordEntryLive, RecordEntryDeferred, RecordEntryLive, RecordEntryLive)
	pages := enrolledRecordPages{reader: g.reader}
	rows, total, err := pages.DisplayPage(t.Context(), g.logId, 1, 1)
	if err != nil || total != 5 || len(rows) != 1 || rows[0].Header.LeafHash() != streams.more[0].Leaf {
		t.Fatalf("wrong selected header within mixed chunk: %v", err)
	}
}
