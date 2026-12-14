//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The reader already holds the rows. Count each real Sync and allow it
// to fail before the caller can observe those rows.
type testRunEntriesStreams struct {
	testRecordBodySink
	calls int
	err   error
}

func (self *testRunEntriesStreams) Streams(ctx context.Context, logId Id) ([]*RecordStreamHead, error) {
	self.calls++
	return nil, self.err
}

func testRunEntriesReader(t *testing.T) (*RecordEraser, *recordReadLog, *testRunEntriesStreams) {
	t.Helper()
	world := newTestRecordBodyWorld()
	streams := &testRunEntriesStreams{}
	reader := NewRecordReader(&RecordReaderArgs{
		SidecarId: world.writerId, Store: evsTestDiskStore(t),
		Auth:    func() RecordAuthView { return world.auth },
		Streams: func() RecordStreams { return streams },
	})
	return &RecordEraser{record: &SidecarRecord{reader: reader}}, reader.readLog(world.auth.logId), streams
}

func TestRecordRunEntriesProjection(t *testing.T) {
	eraser, log, streams := testRunEntriesReader(t)
	run := Id{7}
	row := func(id byte, kind RecordKind, state RecordEntryState, run Id) {
		log.ordered = append(log.ordered, &RecordReadEntry{
			LogId: log.logId, EntryId: Id{id}, State: state,
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
				Kind: uint32(kind), RunId: run.Bytes(), LogId: log.logId.Bytes(), WriterSidecarId: eraser.record.reader.sidecarId.Bytes(),
			}},
		})
	}
	row(9, RecordKindNote, RecordEntryLive, run)
	row(3, RecordKindSessionBlob, RecordEntryDeferred, run)
	row(8, RecordKindSessionEntry, RecordEntryArchived, run)
	row(6, RecordKindSessionEntry, RecordEntryErased, run)
	row(7, RecordKindSessionBlob, RecordEntryExpired, run)
	row(5, RecordKindCheckpoint, RecordEntryLive, run)
	row(1, RecordKindSessionEntry, RecordEntryLive, Id{8})
	row(4, RecordKindContext, RecordEntryForked, run)
	row(3, RecordKindSessionBlob, RecordEntryDropped, run)
	row(2, RecordKindSessionEntry, RecordEntryWithheld, run)
	if got, err := eraser.RunEntries(t.Context(), log.logId, run, "other"); got != nil || !errors.Is(err, ErrRecordEraseInvalid) || streams.calls != 0 {
		t.Fatalf("unknown scope returned %v after %d syncs, error %v", got, streams.calls, err)
	}
	check := func(runId Id, scope RecordEraseRunScope, want []Id) {
		t.Helper()
		before := streams.calls
		got, err := eraser.RunEntries(t.Context(), log.logId, runId, scope)
		if err != nil || got == nil || !slices.Equal(got, want) || streams.calls != before+1 {
			t.Fatalf("scope %q got %v after %d syncs, want %v, error %v", scope, got, streams.calls-before, want, err)
		}
		clear(got)
	}
	check(run, RecordEraseRunAll, []Id{{9}, {3}, {8}, {4}, {3}, {2}})
	check(run, RecordEraseRunContext, []Id{{3}, {8}, {3}, {2}})
	check(run, RecordEraseRunBlobs, []Id{{3}, {3}})
	check(Id{99}, RecordEraseRunAll, []Id{})
	eraser.record.reader.noteErased(log.logId, []Id{{3}}, nil)
	check(run, RecordEraseRunContext, []Id{{8}, {2}})
	streams.err = errors.New("stream listing failed")
	if got, err := eraser.RunEntries(t.Context(), log.logId, run, RecordEraseRunAll); got != nil || err != streams.err || streams.calls != 6 {
		t.Fatalf("failed sync returned %v after %d syncs, error %v", got, streams.calls, err)
	}
}

// A one-entry result from a resident log of unrelated bodies. The existing
// Sync is part of the measured call. A bulk clone is the old control.
func TestRecordRunEntriesWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	eraser, log, _ := testRunEntriesReader(t)
	run := Id{7}
	for i := range 4098 {
		id := Id{8}
		if i == 4097 {
			id = run
		}
		log.ordered = append(log.ordered, &RecordReadEntry{
			EntryId: Id{byte(i >> 8), byte(i)}, State: RecordEntryLive, Body: make([]byte, 1024),
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindNote), RunId: id.Bytes()}},
		})
	}
	if err := eraser.record.reader.Sync(t.Context(), log.logId); err != nil {
		t.Fatal(err)
	}
	var ids []Id
	var err error
	growth := evsHeapGrowthWhile(t, func() { ids, err = eraser.RunEntries(t.Context(), log.logId, run, RecordEraseRunAll) })
	if err != nil || len(ids) != 1 || ids[0] != log.ordered[4097].EntryId || growth >= evsTestWorkingSetByteCount {
		t.Fatalf("got %d ids, grew %d bytes, error %v", len(ids), growth, err)
	}
	var full []*RecordReadEntry
	control := evsHeapGrowthWhile(t, func() { full = eraser.record.reader.Entries(log.logId) })
	runtime.KeepAlive(full)
	runtime.KeepAlive(eraser)
	if control <= evsTestWorkingSetByteCount {
		t.Fatalf("bulk clone grew only %d bytes", control)
	}
}
