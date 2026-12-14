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

type testSessionFetchSlots struct {
	*testRunEntriesStreams
	read func(slotId Id) (*RecordSlot, error)
}

func (self *testSessionFetchSlots) ReadSlot(ctx context.Context, logId Id, slotId Id) (*RecordSlot, error) {
	return self.read(slotId)
}

// Compare the public selector with the run-only candidate list. Then erase
// a later row during Open. Its scheduled read and error must still occur.
func TestSessionFetchRunSnapshot(t *testing.T) {
	eraser, log, listing := testRunEntriesReader(t)
	record := eraser.record
	reader := record.reader
	record.writer = &recordWriter{sidecarId: reader.sidecarId, authFunc: reader.auth}
	session := record.SessionReader()
	streams := &testSessionFetchSlots{testRunEntriesStreams: listing}
	reader.streams = func() RecordStreams { return streams }
	run := Id{} // An exact zero ID still differs from a missing or truncated field.
	add := func(id, slot byte, kind RecordKind, runId []byte) *RecordReadEntry {
		entry := &RecordReadEntry{
			LogId: log.logId, EntryId: Id{id}, State: RecordEntryDeferred, SignedBytes: []byte{id},
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
				Kind: uint32(kind), RunId: runId, WriterSidecarId: reader.sidecarId.Bytes(),
			}},
			Copies: []*RecordEntryCopy{{SlotId: Id{90}}, {SlotId: Id{slot}, BodyVersion: 1}, {SlotId: Id{91}, BodyVersion: 2}},
		}
		log.ordered = append(log.ordered, entry)
		return entry
	}
	other := add(1, 1, RecordKindSessionEntry, (Id{1}).Bytes())
	add(2, 2, RecordKindContext, run.Bytes())
	add(3, 3, RecordKindModelCall, run.Bytes())
	add(4, 4, RecordKindSessionEntry, run[:1])
	add(5, 5, RecordKindSessionBlob, nil)
	missing := add(6, 6, RecordKindSessionBlob, run.Bytes())
	missing.Copies = missing.Copies[:1]
	add(7, 7, RecordKindSessionBlob, run.Bytes()).State = RecordEntryErased
	first := add(8, 8, RecordKindSessionEntry, run.Bytes())
	duplicate := add(8, 9, RecordKindSessionBlob, run.Bytes())
	shared := add(9, 9, RecordKindSessionBlob, run.Bytes())
	erased := add(10, 10, RecordKindSessionEntry, run.Bytes())
	last := add(11, 11, RecordKindSessionEntry, run.Bytes())

	unlocked := func() {
		t.Helper()
		if !reader.stateLock.TryLock() {
			t.Fatal("callback under reader state lock")
		}
		reader.stateLock.Unlock()
		if log.syncLock.TryLock() {
			log.syncLock.Unlock()
			t.Fatal("fetch lost serialization")
		}
	}
	var seen []Id
	observe := func(entry *RecordReadEntry) bool {
		unlocked()
		seen = append(seen, entry.EntryId)
		entry.SignedBytes[0] = 0
		entry.Copies[1].SlotId = Id{}
		return false
	}
	count, err := reader.FetchBodies(t.Context(), log.logId, observe)
	if err != nil || count != 0 || !slices.Equal(seen, []Id{{1}, {2}, {3}, {4}, {5}, {8}, {8}, {9}, {10}, {11}}) {
		t.Fatalf("public selector got %v, count %d, error %v", seen, count, err)
	}
	seen = nil
	count, err = reader.fetchBodies(t.Context(), log.logId, recordBodySelection{sessionRunId: &run, selects: observe})
	if err != nil || count != 0 || !slices.Equal(seen, []Id{{8}, {8}, {9}, {10}, {11}}) ||
		first.SignedBytes[0] != 8 || first.Copies[1].SlotId != (Id{8}) {
		t.Fatalf("session candidates got %v, count %d, error %v", seen, count, err)
	}

	fault := errors.New("scheduled slot failure")
	var slots []Id
	streams.read = func(slotId Id) (*RecordSlot, error) {
		unlocked()
		slots = append(slots, slotId)
		switch slotId {
		case Id{8}:
			reader.noteErased(log.logId, []Id{erased.EntryId}, nil)
		case Id{10}:
			return nil, fault
		}
		return &RecordSlot{SlotId: slotId}, nil
	}
	view, err := session.Open(t.Context(), log.logId, run)
	if err != fault || view != nil || !slices.Equal(slots, []Id{{8}, {9}, {10}}) || listing.calls != 1 {
		t.Fatalf("open got %v, slots %v, syncs %d, error %v", view, slots, listing.calls, err)
	}
	if first.State != RecordEntryErased || duplicate.State != RecordEntryErased || shared.State != RecordEntryErased ||
		erased.State != RecordEntryErased || last.State != RecordEntryDeferred || other.State != RecordEntryDeferred {
		t.Fatal("partial completion changed")
	}
	slots = nil
	view, err = session.Open(t.Context(), log.logId, run)
	if err != nil || view.Fetched != 0 || !slices.Equal(slots, []Id{{11}}) || last.State != RecordEntryErased ||
		missing.State != RecordEntryDeferred || listing.calls != 2 {
		t.Fatalf("retry got %v, slots %v, syncs %d, error %v", view, slots, listing.calls, err)
	}
}

// Keep the callback inputs reachable through the final sample, so a
// short scan cannot hide the full deferred snapshot from the control.
func TestSessionFetchRunWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	eraser, log, _ := testRunEntriesReader(t)
	reader := eraser.record.reader
	run, other := Id{1}, Id{2}
	for i := range 4098 {
		id := other
		if i == 4097 {
			id = run
		}
		log.ordered = append(log.ordered, &RecordReadEntry{
			EntryId: Id{byte(i >> 8), byte(i)}, State: RecordEntryDeferred, SignedBytes: make([]byte, 1024),
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindSessionEntry), RunId: id.Bytes()}},
			Copies: []*RecordEntryCopy{{BodyVersion: 1}},
		})
	}
	scan := func(runId *Id, want int) uint64 {
		t.Helper()
		var rows []*RecordReadEntry
		var err error
		selection := recordBodySelection{sessionRunId: runId, selects: func(entry *RecordReadEntry) bool {
			rows = append(rows, entry)
			return false
		}}
		growth := evsHeapGrowthWhile(t, func() { _, err = reader.fetchBodies(t.Context(), log.logId, selection) })
		if err != nil || len(rows) != want {
			t.Fatalf("got %d candidates, want %d, error %v", len(rows), want, err)
		}
		runtime.KeepAlive(rows)
		return growth
	}
	growth := scan(&run, 1)
	control := scan(nil, len(log.ordered))
	runtime.KeepAlive(reader)
	if growth >= evsTestWorkingSetByteCount || control <= evsTestWorkingSetByteCount {
		t.Fatalf("session candidates grew %d bytes, full scan %d", growth, control)
	}
}
