//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"io"
	"math"
	"testing"
	"unsafe"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Use the real private archive and pin session. The vault has context,
// an inline note, one withheld session header, and an inline policy.
func testDisplayAdmission(t *testing.T, mode StorageMode, allowance, envelopes int64) (*Sidecar, *recordPayloadGeneration, *testPayloadArchiveStreams, enrolledRecordPages) {
	t.Helper()
	host, g, streams, _ := testPinPayloadWithLimits(t, mode, recordPayloadArchiveLimits{
		rows: 2, bytes: 8192, notePageBytes: envelopes, displayBytes: allowance,
	})
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(g.rows) != 4 || g.rows[1].entry.Kind() != RecordKindNote || g.rows[1].bodySize <= 0 ||
		g.rows[2].entry.State != RecordEntryWithheld || g.rows[2].bodySize >= 0 ||
		g.archive.displayBudget == nil || g.archive.displayBudget.left.Load() != allowance {
		t.Fatal("unexpected initial vault or admission")
	}
	return host, g, streams, enrolledRecordPages{reader: g.reader}
}

func testDisplayAllowance(t *testing.T) int64 {
	t.Helper()
	body, err := proto.Marshal(&protocol.CoordinationBody{Text: "keep"})
	if err != nil {
		t.Fatal(err)
	}
	return recordDisplayFrameBytes + recordDisplayRowBytes + int64(len(body))
}

// Even Size is a source operation. A denied request must reach none.
type testDisplayCountSource struct {
	BlobSource
	calls int
}

func (self *testDisplayCountSource) Size() int64 {
	self.calls++
	return self.BlobSource.Size()
}

func (self *testDisplayCountSource) ReadAt(p []byte, off int64) (int, error) {
	self.calls++
	return self.BlobSource.ReadAt(p, off)
}

func TestRecordDisplayAdmissionBounds(t *testing.T) {
	exact := testDisplayAllowance(t)
	for _, allowance := range []int64{recordDisplayRowBytes - 1, recordDisplayRowBytes, exact - 1, exact} {
		_, g, _, pages := testDisplayAdmission(t, StorageModeHosted, allowance, 0)
		view := &testDisplayCountSource{BlobSource: g.rows[1].inner}
		g.rows[1].inner = view
		if exact != recordDisplayFrameBytes+recordDisplayRowBytes+int64(g.rows[1].bodySize) {
			t.Fatal("wrong note size")
		}
		rows, count, err := pages.DisplayPage(t.Context(), g.logId, 1, 1)
		if allowance < exact {
			if err != ErrBlobTooLarge || rows != nil || count != 0 || view.calls != 0 {
				t.Fatalf("opened an oversize page: %v, calls %d", err, view.calls)
			}
		} else if err != nil || len(rows) != 1 || count != 4 || len(rows[0].Body) == 0 || view.calls != 2 {
			t.Fatalf("missed exact fit: %v, calls %d", err, view.calls)
		}
		rows, count, err = pages.DisplayPage(t.Context(), g.logId, 2, 1)
		if allowance < recordDisplayRowBytes {
			if err != ErrBlobTooLarge || rows != nil || count != 0 {
				t.Fatal("uncharged metadata row")
			}
		} else if err != nil || len(rows) != 1 || count != 4 || rows[0].Body != nil {
			t.Fatalf("metadata row took a storage frame: %v", err)
		}
		rows, count, err = pages.DisplayPage(t.Context(), g.logId, math.MaxInt, math.MaxInt)
		if err != nil || rows == nil || len(rows) != 0 || count != 4 || g.archive.displayBudget.left.Load() != allowance {
			t.Fatalf("empty selection or reservation leak: %v", err)
		}
	}
}

// One actual enrolled call blocks in a compact envelope read. A second
// call needing a frame must fail before asking its own source for a size.
// A metadata-only page still fits, and the full amount returns on exit.
func TestRecordDisplayAdmissionParallel(t *testing.T) {
	const allowance = recordDisplayFrameBytes + 128*1024
	_, g, streams, pages := testDisplayAdmission(t, StorageModeIsland, allowance, 8192)
	budget := g.archive.displayBudget
	note := &g.rows[1]
	header, err := streams.more[0].Header()
	if err != nil || note.displayHeader == 0 || note.displayHeader != recordDisplayHeaderCharge(header) ||
		note.entry.Header != g.reader.readLog(g.logId).notes.header {
		t.Fatalf("missing verified compact charge: %v", err)
	}
	size := int64(len(streams.more[0].Signed))
	peak := recordDisplayFrameBytes + recordDisplayRowBytes + int64(note.displayHeader) + int64(note.bodySize) +
		recordDisplayParseBytes + 2*size + size/2*int64(unsafe.Sizeof([]byte(nil))) +
		size/(2*recordIdByteCount+recordHashByteCount)*3*int64(unsafe.Sizeof(error(nil)))
	if peak >= allowance-recordDisplayRowBytes || allowance-peak >= recordDisplayFrameBytes {
		t.Fatal("fixture cannot discriminate concurrent page charges")
	}
	view := &testDisplayCountSource{BlobSource: g.rows[0].inner}
	g.rows[0].inner = view
	started, resume := make(chan struct{}), make(chan struct{})
	blob, old := note.headers, note.headers.store
	blob.store = &testPinNoteStore{SidecarStore: old, after: func() {
		close(started)
		<-resume
	}}
	result := make(chan error, 1)
	go func() {
		rows, count, err := pages.DisplayPage(t.Context(), g.logId, 1, 1)
		if err == nil && (count != 4 || len(rows) != 1 || len(rows[0].Body) == 0 || rows[0].Header.LeafHash() != streams.more[0].Leaf) {
			err = errors.New("incomplete admitted note")
		}
		result <- err
	}()
	select {
	case <-started:
	case err := <-result:
		t.Fatalf("never reached the envelope: %v", err)
	}
	before := budget.left.Load()
	rows, count, blocked := pages.DisplayPage(t.Context(), g.logId, 0, 1)
	meta, total, metaErr := pages.DisplayPage(t.Context(), g.logId, 2, 1)
	after := budget.left.Load()
	close(resume)
	err = <-result
	blob.store = old
	if err != nil || before != allowance-peak || after != before || budget.left.Load() != allowance ||
		blocked != errRecordPayloadBusy || rows != nil || count != 0 || view.calls != 0 ||
		metaErr != nil || len(meta) != 1 || total != 4 {
		t.Fatalf("concurrent display outcome: %v, %v, %v, %d/%d bytes", err, blocked, metaErr, before, after)
	}
	if page, count, err := pages.DisplayPage(t.Context(), g.logId, 0, 1); err != nil || count != 4 || len(page) != 1 || view.calls == 0 {
		t.Fatalf("credit unavailable after release: %v", err)
	}
	streams.version = 2
	if err := g.sync(t.Context()); err != nil || g.archive.displayBudget != budget || budget.left.Load() != allowance {
		t.Fatalf("changed admission across refresh: %v", err)
	}
}

// Release even on panic, but only after the owner has drained a local
// withdrawal or a synchronous host stop and cleared rejected bytes.
func TestRecordDisplayAdmissionRelease(t *testing.T) {
	for _, stop := range []string{"read", "cancel", "withdraw", "cleanup", "close", "panic"} {
		exact := testDisplayAllowance(t)
		host, g, _, pages := testDisplayAdmission(t, StorageModeNetwork, exact, 0)
		budget := g.archive.displayBudget
		reader, id := g.reader, g.logId
		note := &g.rows[1]
		blob := note.committed
		ctx, cancel := context.WithCancel(t.Context())
		fault := errors.New("private display operation")
		removed := 0
		if stop == "withdraw" || stop == "cleanup" || stop == "close" {
			files := &testPinFetchSourceStore{SidecarStore: blob.store, close: func() {
				removed++
				if budget.left.Load() != 0 {
					t.Fatal("returned credit before finishing scratch removal")
				}
			}}
			if stop == "cleanup" {
				files.fault = fault
			}
			blob.store = files
		}
		want := ErrSidecarStoreFailed
		if stop == "withdraw" || stop == "cleanup" {
			want = errRecordPayloadBusy
		} else if stop == "cancel" {
			want = context.Canceled
		} else if stop == "close" {
			want = ErrBlobClosed
		}
		source := &testDisplayBody{BlobSource: note.inner, after: func(n int) (int, error) {
			if budget.left.Load() != 0 {
				t.Fatal("body read without full credit")
			}
			switch stop {
			case "read":
				return n, fault
			case "cancel":
				cancel()
			case "withdraw", "cleanup":
				reader.noteErased(id, []Id{note.entry.EntryId}, nil)
			case "close":
				testPinPayloadStop(t, host)
			case "panic":
				panic(fault)
			}
			return n, nil
		}}
		note.inner = source
		func() {
			if stop == "panic" {
				defer func() {
					if recover() != fault {
						t.Fatal("lost source panic")
					}
				}()
			}
			rows, count, err := pages.DisplayPage(ctx, id, 1, 1)
			if err != want || count != 0 || rows != nil {
				t.Fatalf("%s: exposed a failed page or wrong error: %v", stop, err)
			}
		}()
		cancel()
		source.cleared(t)
		if budget.left.Load() != exact {
			t.Fatalf("%s: retained staging credit", stop)
		}
		if stop == "withdraw" || stop == "cleanup" || stop == "close" {
			if removed != 1 || !blob.closed.Load() {
				t.Fatalf("%s: cleanup did not drain the payload", stop)
			}
		}
		if stop == "cleanup" {
			if err := g.close(); !errors.Is(err, fault) {
				t.Fatalf("lost local cleanup fault: %v", err)
			}
		}
	}
}

func TestRecordDisplayAdmissionEnvelope(t *testing.T) {
	const allowance = 1 << 20
	for _, headers := range []int64{1, 8192} {
		_, g, _, pages := testDisplayAdmission(t, StorageModeIsland, allowance, headers)
		blob := g.rows[1].headers
		calls := 0
		blob.store = &testNoteHeaderStore{SidecarStore: blob.store, before: func() { calls++ }}
		if headers == 8192 {
			// An unrepresentable captured charge never becomes free.
			g.rows[1].displayHeader = 0
		}
		rows, count, err := pages.DisplayPage(t.Context(), g.logId, 1, 1)
		if err != ErrBlobTooLarge || count != 0 || rows != nil || calls != 0 || g.archive.displayBudget.left.Load() != allowance {
			t.Fatalf("unaccounted envelope: %v, %d opens", err, calls)
		}
	}
}

func TestRecordDisplayAdmissionWindow(t *testing.T) {
	const allowance = recordDisplayFrameBytes + 128*1024
	_, g, _, pages := testDisplayAdmission(t, StorageModeIsland, allowance, 8192)
	budget := g.archive.displayBudget
	seen := int64(0)
	body := &testDisplayBody{BlobSource: g.rows[0].inner, after: func(n int) (int, error) {
		seen = allowance - budget.left.Load()
		return n, nil
	}}
	g.rows[0].inner = body
	rows, total, err := pages.DisplayPage(t.Context(), g.logId, 0, math.MaxInt)
	if err != nil || total != 4 || len(rows) != 4 || seen <= recordDisplayFrameBytes || seen >= 2*recordDisplayFrameBytes ||
		len(rows[0].Body) == 0 || len(rows[1].Body) == 0 || len(rows[3].Body) == 0 || budget.left.Load() != allowance {
		t.Fatalf("wrong shared frame charge %d: %v", seen, err)
	}
	body.after = func(n int) (int, error) { return n - 1, io.EOF }
	testDisplayRefused(t, t.Context(), pages, g.logId, io.ErrUnexpectedEOF)
	body.cleared(t)
	if budget.left.Load() != allowance {
		t.Fatal("short read held credit")
	}
}

func TestRecordDisplayAdmissionArithmetic(t *testing.T) {
	left := int64(math.MaxInt64)
	if recordDisplayFits(&left, math.MaxInt64, 2) || recordDisplayFits(&left, -1, 1) ||
		recordDisplayFits(&left, 1, 0) || left != math.MaxInt64 {
		t.Fatal("invalid product changed the allowance")
	}
	if !recordDisplayFits(&left, math.MaxInt64/2, 2) || left != 1 ||
		recordDisplayFits(&left, 2, 1) || !recordDisplayFits(&left, 1, 1) || left != 0 {
		t.Fatal("incorrect checked charge")
	}
	args, streams := testPayloadWithdrawalSource(t)
	// A real stored header with repeated content and an unknown field
	// must retain the capacities of each nested object and byte field.
	world := streams.world
	env := testRecordSealEnv(t, world.writerId, world.key, nil)
	input := testRecordNoteArgs(world.auth.logId, "references")
	content := &protocol.ContentRef{
		RepoId: world.auth.logId.Bytes(), ObjectId: world.writerId.Bytes(), Commitment: make([]byte, recordHashByteCount),
	}
	content.ProtoReflect().SetUnknown([]byte{0x98, 0x06, 0x01})
	input.Content = []*protocol.ContentRef{content, content}
	entry, err := RecordSeal(env, input)
	if err != nil {
		t.Fatal(err)
	}
	header, err := entry.Header()
	if err != nil || len(header.Header.Content) != 2 {
		t.Fatalf("missing stored references: %v", err)
	}
	extra := int64(cap(header.Header.Content)) * int64(unsafe.Sizeof(content))
	for _, item := range header.Header.Content {
		extra += int64(unsafe.Sizeof(*item)) + int64(cap(item.RepoId)+cap(item.ObjectId)+cap(item.Commitment)+cap(item.ProtoReflect().GetUnknown()))
	}
	full := recordDisplayHeaderCharge(header)
	header.Header.Content = nil
	if int64(full)-int64(recordDisplayHeaderCharge(header)) != extra {
		t.Fatal("nested header storage escaped accounting")
	}
	g, err := newRecordPayloadOwner(args, streams.world.auth.logId, &recordPayloadArchiveLimits{displayBytes: -1})
	if err != ErrBlobTooLarge || g != nil {
		t.Fatalf("accepted a negative display allowance: %v", err)
	}
}
