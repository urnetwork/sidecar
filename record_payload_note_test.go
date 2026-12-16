//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Two verified pushes, distinct body keys and a shared header shape.
// The vault counts the exact commitment without reopening a file.
func TestRecordPayloadNoteBodies(t *testing.T) {
	g, streams, pages := testPayloadNotes(t, false, false)
	id, reader := g.logId, g.reader
	log := reader.readLog(id)
	totals := func(want int64) {
		t.Helper()
		reader.stateLock.Lock()
		got, err := g.sessionTotalsWithLock(reader, log)
		reader.stateLock.Unlock()
		if err != nil || got.vault != want || got.history != 0 {
			t.Fatalf("stored totals %d, %d, want %d: %v", got.vault, got.history, want, err)
		}
	}
	prior, total, err := pages.DisplayPage(t.Context(), id, 0, 2)
	if err != nil || total != 2 || len(prior) != 2 {
		t.Fatalf("first page: %v", err)
	}
	var want int64
	for i, text := range []string{"first", "second"} {
		ref := &g.rows[i]
		body := &protocol.CoordinationBody{}
		if ref.note == nil || ref.inner != ref.note || ref.committed != nil || ref.bodySize != len(prior[i].Body) ||
			ref.note.Size() != int64(ref.bodySize) || proto.Unmarshal(prior[i].Body, body) != nil || body.GetText() != text {
			t.Fatalf("wrong storage or display at %d", i)
		}
		want += int64(len(streams.entries[i].Signed) + len(prior[i].Body))
		limit := int64(ref.size + ref.bodySize + len(ref.entry.Salt))
		visits := 0
		visit := func(value *recordPayloadValue) (bool, error) {
			visits++
			if !bytes.Equal(value.Body, prior[i].Body) || !bytes.Equal(value.SignedBytes, streams.entries[i].Signed) ||
				value.BodyBlob != nil || value.CommittedBlob != nil {
				t.Fatal("wrong detached value or exposed handle")
			}
			return false, nil
		}
		if err := g.walk(t.Context(), &ref.entry.EntryId, limit-1, visit); !errors.Is(err, ErrBlobTooLarge) || visits != 0 {
			t.Fatalf("short row allowance: %v", err)
		}
		if err := g.walk(t.Context(), &ref.entry.EntryId, limit, visit); err != nil || visits != 1 {
			t.Fatalf("exact row allowance: %v", err)
		}
	}
	totals(want)
	first, second := g.rows[0].note, g.rows[1].note
	if first.slot == second.slot {
		t.Fatal("two notes share a slot")
	}
	checkFiles := func(note *recordInlineNote, count int) {
		t.Helper()
		if files, err := g.store.List(note.name()); err != nil || len(files) != count {
			t.Fatalf("found %d chunks, want %d: %v", len(files), count, err)
		}
	}
	checkFiles(first, 1)
	checkFiles(second, 1)
	view := &testDisplayBody{BlobSource: first, after: func(n int) (int, error) {
		reader.noteErased(id, []Id{prior[0].EntryId}, nil)
		if first.closed.Load() {
			t.Fatal("removed a note while still leased")
		}
		return n, nil
	}}
	g.rows[0].inner = view
	testDisplayRefused(t, t.Context(), pages, id, errRecordPayloadBusy)
	view.cleared(t)
	if !first.closed.Load() || second.closed.Load() || g.rows[0].inner != nil || g.rows[0].hasCommitted() {
		t.Fatal("wrong note retired after withdrawal")
	}
	checkFiles(first, 0)
	checkFiles(second, 1)
	totals(want - first.Size())
	rows, _, err := pages.DisplayPage(t.Context(), id, 0, 2)
	if err != nil || len(rows) != 2 || rows[0].Body != nil || rows[0].State != RecordEntryErased ||
		len(prior[0].Body) == 0 || !bytes.Equal(rows[1].Body, prior[1].Body) {
		t.Fatalf("erasure changed another note or a detached page: %v", err)
	}
	if err := g.close(); err != nil || !second.closed.Load() {
		t.Fatalf("last note was not retired: %v", err)
	}
	if _, err := second.ReadAt(make([]byte, 1), 0); err != ErrBlobClosed {
		t.Fatalf("retired source reopened: %v", err)
	}
}

// Exercise the transfer itself with an independently sealed two-chunk
// body. A replacement handle must not own any memory or a second copy.
func TestRecordPayloadNoteHandle(t *testing.T) {
	g, _, _ := testPayloadNotes(t, true, false)
	if g.rows[1].note != nil || g.rows[1].committed == nil {
		t.Fatal("different run lost its ordinary handle")
	}
	data := bytes.Repeat([]byte{7}, blobChunkByteCount+2)
	data[blobChunkByteCount] = 9
	blob, err := CopyToBlob(g.store, NewBlobBudget(0), bytes.NewReader(data), -1)
	if err != nil {
		t.Fatal(err)
	}
	defer blob.Close()
	ref := recordPayloadRef{entry: g.rows[0].entry, committed: blob, inner: blob, bodySize: len(data), inline: true}
	defer ref.closeBody()
	ref.wrapped = true
	ref.compactBody()
	ref.wrapped = false
	ref.inner = BlobSection(blob, 0, blob.Size())
	ref.compactBody()
	if ref.note != nil || ref.committed != blob || blob.closed.Load() {
		t.Fatal("a wrapped body or a view surrendered its commitment")
	}
	ref.inner = blob
	ref.compactBody()
	if ref.note == nil || ref.committed != nil || ref.note.name() != blob.name || !blob.closed.Load() {
		t.Fatal("name or exclusive removal was lost")
	}
	if err := blob.Close(); err != nil {
		t.Fatal(err)
	}
	var got [4]byte
	if n, err := ref.inner.ReadAt(got[:], blobChunkByteCount-1); n != 3 || err != io.EOF || got != ([4]byte{7, 9, 7, 0}) {
		t.Fatalf("cross-chunk read %d: %v", n, err)
	}
	if err := ref.closeBody(); err != nil {
		t.Fatal(err)
	}
	if files, err := g.store.List(blob.name); err != nil || len(files) != 0 {
		t.Fatalf("chunk removal incomplete: %v", err)
	}
	empty := BlobOf([]byte{})
	defer empty.Close()
	zero := recordPayloadRef{entry: ref.entry, inline: true, committed: empty, inner: empty, bodySize: 0}
	zero.compactBody()
	if zero.committed != empty || zero.inner == nil || zero.note != nil || empty.closed.Load() {
		t.Fatal("empty body lost its presence")
	}
}

// A close occurs after authenticated local file close and before the
// outer display can admit its bytes. No chunk handle crosses the callback.
func TestRecordPinNoteBodyClose(t *testing.T) {
	for _, mode := range []StorageMode{StorageModeIsland, StorageModeHosted} {
		func(t *testing.T) {
			t.Logf("case %v", string(mode))
			limits := recordPayloadArchiveLimits{rows: 2, bytes: 8192, notePageBytes: 8192}
			host, g, _, _ := testPinPayloadWithLimits(t, mode, limits)
			if err := g.sync(t.Context()); err != nil {
				t.Fatal(err)
			}
			reader, id := g.reader, g.logId
			note := g.rows[1].note
			if note == nil || note.store != g.store || g.rows[0].committed == nil {
				t.Fatal("lost bound store or changed a context")
			}
			calls := 0
			note.store = &testPinNoteStore{SidecarStore: note.store, after: func() {
				calls++
				testPinPayloadStop(t, host)
			}}
			view := &testDisplayBody{BlobSource: note}
			g.rows[1].inner = view
			pages := enrolledRecordPages{reader: reader}
			if rows, total, err := pages.DisplayPage(t.Context(), id, 1, 1); err != ErrBlobClosed || rows != nil || total != 0 {
				t.Fatalf("display escaped retirement: %v", err)
			}
			view.cleared(t)
			if err := g.wait(t.Context()); err != nil || calls != 1 || !note.closed.Load() || g.reader != nil {
				t.Fatalf("incomplete retirement: %v, closes %d", err, calls)
			}
			testPinPayloadVersion(t, reader, id, 1)
		}(t)
	}
}

// A failed per-entry removal still blocks publication and reaches the
// owner. Teardown then sweeps the original sealed subtree.
func TestRecordPayloadNoteRemoval(t *testing.T) {
	g, _, _ := testPayloadNotes(t, false, false)
	note := g.rows[0].note
	if note == nil {
		t.Fatal("missing compact body")
	}
	cause := errors.New("sealed removal unavailable")
	calls := 0
	note.store = &testPayloadWithdrawalStore{SidecarStore: note.store, remove: func() error {
		calls++
		return cause
	}}
	g.reader.noteErased(g.logId, []Id{g.rows[0].entry.EntryId}, nil)
	if !note.closed.Load() || g.rows[0].hasCommitted() || !errors.Is(g.sync(t.Context()), cause) {
		t.Fatal("cleanup failure allowed another refresh")
	}
	if !errors.Is(g.close(), cause) || !errors.Is(g.wait(t.Context()), cause) || calls != 1 {
		t.Fatalf("lost or retried a per-entry failure: %d", calls)
	}
	if files, err := note.store.List(note.name()); err != nil || len(files) != 0 {
		t.Fatalf("subtree cleanup left %d chunks: %v", len(files), err)
	}
}
