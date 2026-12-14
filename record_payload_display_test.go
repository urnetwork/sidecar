//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
)

func testPayloadDisplay(t *testing.T) (*recordPayloadGeneration, enrolledRecordPages) {
	t.Helper()
	args, streams := testPayloadWithdrawalSource(t)
	g, err := newRecordPayloadGeneration(t.Context(), args, streams.world.auth.logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := g.close(); err != nil {
			t.Error(err)
		}
		testPayloadGone(t, args)
	})
	testPayloadWithdrawalBodies(t, g, true)
	return g, enrolledRecordPages{reader: g.reader}
}

func testDisplayRefused(t *testing.T, ctx context.Context, pages testRecordDisplayPages, logId Id, want error) error {
	t.Helper()
	page, total, err := pages.DisplayPage(ctx, logId, 0, math.MaxInt)
	if !errors.Is(err, want) || page != nil || total != 0 {
		t.Fatalf("reserved page returned %d rows of %d, error %v, want %v", len(page), total, err, want)
	}
	return err
}

// Drive the ordinary production wrapper through Sidecar.RecordPages.
// The first public record alias stays usable after the page methods.
func TestRecordPayloadDisplayEnrolled(t *testing.T) {
	host, reader, streams := testPinInline(t, StorageModeNetwork, false)
	logId := streams.world.auth.logId
	pages, err := host.RecordPages()
	if err != nil {
		t.Fatal(err)
	}
	if err := pages.Sync(t.Context(), logId); err != nil {
		t.Fatal(err)
	}
	shown, total, err := pages.(testRecordDisplayPages).DisplayPage(t.Context(), logId, 0, 1)
	if err != nil || len(shown) != 1 || total != 2 || len(shown[0].Body) == 0 || shown[0].CopyCount != 2 {
		t.Fatalf("bad ordinary display: %v", err)
	}
	full, count, err := pages.EntriesPage(t.Context(), logId, 0, 1)
	if err != nil || len(full) != 1 || count != total || shown[0].Header != full[0].Header ||
		!bytes.Equal(shown[0].Body, full[0].Body) || reader.readLog(logId).payloadReserved {
		t.Fatalf("full page changed: %v", err)
	}
	clear(shown[0].Body)
	testPinInlineNote(t, streams, full[0])
	clear(full[0].Body)
	clear(full[0].SignedBytes)
	testPinInlineNote(t, streams, reader.Entries(logId)[0])
}

func TestRecordPayloadDisplayPage(t *testing.T) {
	g, pages := testPayloadDisplay(t)
	logId, reader := g.logId, g.reader
	want := make([]*RecordDisplayEntry, 2)
	for i, ref := range g.rows {
		entry := ref.entry
		data, err := RecordStreamBytes(ref.inner)
		if err != nil || len(data) == 0 || ref.bodySize != len(data) || entry.Body != nil || entry.SignedBytes != nil {
			t.Fatalf("missing detached bytes: %v", err)
		}
		want[i] = &RecordDisplayEntry{
			EntryId: entry.EntryId, Header: entry.Header, State: entry.State,
			Flagged: entry.Flagged, BodyInvalid: entry.BodyInvalid, PushTimeMillis: entry.PushTimeMillis,
			Skewed: entry.Skewed, CopyCount: len(entry.Copies), Body: data,
		}
	}
	fault := errors.New("envelope store should not open")
	g.headers.store = &testInlineStore{SidecarStore: g.headers.store, fault: fault}
	for _, b := range [][4]int{{0, 0, 0, 0}, {0, 1, 0, 1}, {1, math.MaxInt, 1, 2}, {math.MaxInt, math.MaxInt, 2, 2}, {0, 2, 0, 2}} {
		rows, total, err := pages.DisplayPage(t.Context(), logId, b[0], b[1])
		if err != nil || total != 2 || !reflect.DeepEqual(rows, want[b[2]:b[3]]) {
			t.Fatalf("display bounds %v got %d of %d: %v", b, len(rows), total, err)
		}
		for _, row := range rows {
			clear(row.Body)
		}
	}
	for _, b := range [][2]int{{-1, 0}, {0, -1}} {
		if rows, total, err := pages.DisplayPage(t.Context(), logId, b[0], b[1]); err == nil || rows != nil || total != 0 {
			t.Fatal("negative page bounds accepted")
		}
	}
	if rows, total, err := pages.EntriesPage(t.Context(), logId, 0, 1); err != errRecordPayloadMode || rows != nil || total != 0 {
		t.Fatal("reserved reader exported a full alias")
	}
	prior, total, err := pages.DisplayPage(t.Context(), logId, 0, 2)
	if err != nil || total != 2 || len(prior) != 2 {
		t.Fatalf("display before erasure: %v", err)
	}
	reader.noteErased(logId, []Id{prior[0].EntryId}, nil)
	rows, total, err := pages.DisplayPage(t.Context(), logId, 0, 2)
	if err != nil || total != 2 || len(rows) != 2 || rows[0].State != RecordEntryErased || rows[0].Body != nil ||
		!reflect.DeepEqual(rows[1], want[1]) || !reflect.DeepEqual(prior, want) {
		t.Fatalf("wrong detached page across withdrawal: %v", err)
	}
}

func TestRecordPayloadDisplayStream(t *testing.T) {
	g := testPayloadWithdrawalStreams(t)
	pages := enrolledRecordPages{reader: g.reader}
	for _, ref := range g.rows {
		ref.committed.store = &testInlineStore{SidecarStore: ref.committed.store, fault: errors.New("streamed body opened")}
	}
	rows, total, err := pages.DisplayPage(t.Context(), g.logId, 0, 2)
	if err != nil || total != 2 || len(rows) != 2 || rows[0].Body != nil || rows[1].Body != nil || rows[0].CopyCount != 2 {
		t.Fatalf("display materialized a streamed body: %v", err)
	}
}

// Record the actual output buffers, including the failed partial body.
type testDisplayBody struct {
	BlobSource
	dst   []byte
	after func(int) (int, error)
}

func (self *testDisplayBody) ReadAt(dst []byte, off int64) (int, error) {
	self.dst = dst
	n, err := self.BlobSource.ReadAt(dst, off)
	if err != nil || self.after == nil {
		return n, err
	}
	return self.after(n)
}

func (self *testDisplayBody) cleared(t *testing.T) {
	t.Helper()
	if len(self.dst) == 0 || !bytes.Equal(self.dst, make([]byte, len(self.dst))) {
		t.Fatal("failed display kept staged bytes")
	}
}

func TestRecordPayloadDisplayFault(t *testing.T) {
	g, pages := testPayloadDisplay(t)
	first := &testDisplayBody{BlobSource: g.rows[0].inner}
	second := &testDisplayBody{BlobSource: g.rows[1].inner}
	g.rows[0].inner, g.rows[1].inner = first, second
	fault := errors.New("private/scratch/display")
	second.after = func(n int) (int, error) { return n, fault }
	rows, total, err := pages.DisplayPage(t.Context(), g.logId, 0, 1)
	if err != nil || total != 2 || len(rows) != 1 || first.dst == nil || second.dst != nil {
		t.Fatalf("page read outside selection: %v", err)
	}
	retained := bytes.Clone(rows[0].Body)
	err = testDisplayRefused(t, t.Context(), pages, g.logId, ErrSidecarStoreFailed)
	if errors.Is(err, fault) || errors.Unwrap(err) != nil || strings.Contains(err.Error(), fault.Error()) ||
		!bytes.Equal(rows[0].Body, retained) {
		t.Fatal("exposed a storage path or changed an earlier page")
	}
	first.cleared(t)
	second.cleared(t)
	second.after = func(n int) (int, error) { return n - 1, io.EOF }
	testDisplayRefused(t, t.Context(), pages, g.logId, io.ErrUnexpectedEOF)
	first.cleared(t)
	second.cleared(t)
	second.after = nil
	g.rows[1].inner = BlobSection(second, 0, second.Size()-1)
	testDisplayRefused(t, t.Context(), pages, g.logId, io.ErrUnexpectedEOF)
	g.rows[1].inner = second
	blob := g.rows[1].committed
	old := blob.store
	var path *os.PathError
	for _, want := range []error{ErrSidecarStoreFailed, ErrSidecarStoreLocked, context.DeadlineExceeded} {
		blob.store = &testInlineStore{SidecarStore: old, fault: &os.PathError{Op: "open", Path: fault.Error(), Err: want}}
		err := testDisplayRefused(t, t.Context(), pages, g.logId, want)
		if err != want || errors.Unwrap(err) != nil || errors.As(err, &path) || strings.Contains(err.Error(), fault.Error()) {
			t.Fatal("display exported a backend error")
		}
	}
	blob.store = old
	if rows, total, err := pages.DisplayPage(t.Context(), g.logId, 1, 1); err != nil || total != 2 || len(rows) != 1 {
		t.Fatalf("display could not retry: %v", err)
	}
}

func TestRecordPayloadDisplayCurrency(t *testing.T) {
	for _, change := range []string{"withdraw", "replace", "archive", "cancel", "close"} {
		g, pages := testPayloadDisplay(t)
		reader, logId := g.reader, g.logId
		log := reader.readLog(logId)
		first := &testDisplayBody{BlobSource: g.rows[0].inner}
		second := &testDisplayBody{BlobSource: g.rows[1].inner}
		g.rows[0].inner, g.rows[1].inner = first, second
		ctx, cancel := context.WithCancel(t.Context())
		want := errRecordPayloadBusy
		if change == "cancel" {
			want = context.Canceled
		} else if change == "close" {
			want = ErrBlobClosed
		}
		second.after = func(n int) (int, error) {
			if !reader.stateLock.TryLock() || !g.lock.TryLock() {
				t.Fatal("display storage under lock")
			}
			g.lock.Unlock()
			reader.stateLock.Unlock()
			if err := g.sync(t.Context()); err != errRecordPayloadBusy {
				t.Fatalf("display did not pin the generation: %v", err)
			}
			ids := []Id{g.rows[0].entry.EntryId}
			switch change {
			case "withdraw":
				reader.noteErased(logId, ids, nil)
			case "replace":
				reader.stateLock.Lock()
				reader.logs[logId] = &recordReadLog{logId: logId, complete: true, searchRevision: log.searchRevision}
				reader.stateLock.Unlock()
			case "archive":
				reader.setArchived(logId, ids)
			case "cancel":
				cancel()
			case "close":
				if err := g.close(); err != nil {
					t.Fatal(err)
				}
			}
			return n, nil
		}
		testDisplayRefused(t, ctx, pages, logId, want)
		cancel()
		first.cleared(t)
		second.cleared(t)
		if change == "replace" {
			reader.stateLock.Lock()
			reader.logs[logId] = log
			reader.stateLock.Unlock()
		}
		if change == "close" {
			testDisplayRefused(t, t.Context(), pages, logId, ErrBlobClosed)
		}
	}
}

// A failed archive preparation can retain the previous prefix while
// the log already contains a suffix. Even empty pages must refuse it.
func TestRecordPayloadDisplayPending(t *testing.T) {
	g, streams, _ := testPayloadArchiveOwner(t, recordPayloadArchiveLimits{rows: 2, bytes: 2 * 4096})
	pages := enrolledRecordPages{reader: g.reader}
	testDisplayRefused(t, t.Context(), pages, g.logId, errRecordPayloadBusy)
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(g.rows) != 4 || g.rows[3].committed == nil || g.rows[2].entry.State != RecordEntryWithheld {
		t.Fatal("missing committed archive")
	}
	rows, total, err := pages.DisplayPage(t.Context(), g.logId, 1, 2)
	if err != nil || total != 4 || len(rows) != 2 || rows[0].State != RecordEntryArchived ||
		len(rows[0].Body) == 0 || rows[1].State != RecordEntryWithheld || rows[1].Body != nil {
		t.Fatalf("wrong initial display: %v", err)
	}
	blob := g.rows[3].committed
	old := blob.store
	fault := errors.New("private policy scratch fault")
	blob.store = &testInlineStore{SidecarStore: old, fault: fault}
	streams.version = 2
	if err := g.sync(t.Context()); !errors.Is(err, fault) || !g.archive.pending || g.visible != 4 || len(g.rows) != 5 {
		t.Fatalf("wrong failed refresh: %v", err)
	}
	testDisplayRefused(t, t.Context(), pages, g.logId, errRecordPayloadBusy)
	if empty, count, err := pages.DisplayPage(t.Context(), g.logId, 0, 0); !errors.Is(err, errRecordPayloadBusy) || empty != nil || count != 0 {
		t.Fatal("exposed the count of a pending generation")
	}
	blob.store = old
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	after, total, err := pages.DisplayPage(t.Context(), g.logId, 2, 1)
	if err != nil || total != 5 || len(after) != 1 || after[0].State != RecordEntryDeferred || after[0].Body != nil ||
		rows[1].State != RecordEntryWithheld || len(rows[0].Body) == 0 {
		t.Fatalf("display retry changed a prior page: %v", err)
	}
}

// A wrapped note displays only its validated inner bytes. A valid
// zero-length note still has a present, empty body.
func TestRecordPayloadDisplayWrapped(t *testing.T) {
	args, streams := testPayloadWithdrawalSource(t)
	world := streams.world
	logId := world.auth.logId
	env := testRecordSealEnv(t, world.writerId, world.key, nil)
	input := testRecordNoteArgs(logId, "inner")
	input.AgentSign = newTestRecordAgentSigner().sign
	for i, note := range []*RecordSealArgs{input, testRecordNoteArgs(logId, "")} {
		entry, err := RecordSeal(env, note)
		if err != nil {
			t.Fatal(err)
		}
		streams.notes[i] = entry
	}
	streams.slot.Rows = []*RecordSlotRow{streams.notes[0].SlotRow(0), streams.notes[1].SlotRow(1), streams.notes[0].SlotRow(2)}
	want, err := proto.Marshal(input.Body)
	if err != nil {
		t.Fatal(err)
	}
	g, err := newRecordPayloadGeneration(t.Context(), args, logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.close() })
	if len(g.rows) != 2 || !g.rows[0].wrapped || g.rows[0].committed == nil ||
		g.rows[0].committed.Size() <= int64(len(want)) || g.rows[1].bodySize != 0 {
		t.Fatal("missing wrapped or empty note")
	}
	pages := enrolledRecordPages{reader: g.reader}
	rows, total, err := pages.DisplayPage(t.Context(), logId, 0, 2)
	if err != nil || total != 2 || len(rows) != 2 || !bytes.Equal(rows[0].Body, want) ||
		rows[1].Body == nil || len(rows[1].Body) != 0 {
		t.Fatalf("wrong displayed body selection: %v", err)
	}
}
