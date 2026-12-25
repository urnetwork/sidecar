//go:build !js && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"maps"
	"runtime"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestRecordRetentionBasePathSnapshot(t *testing.T) {
	reader := &RecordReader{logs: map[Id]*recordReadLog{}}
	logId := Id{9}
	log := reader.readLog(logId)
	row := func(id byte, kind RecordKind, state RecordEntryState, copies ...*RecordEntryCopy) *RecordReadEntry {
		entry := &RecordReadEntry{
			EntryId: Id{id}, State: state, Copies: copies,
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(kind)}},
		}
		log.ordered = append(log.ordered, entry)
		return entry
	}
	file := func(stream byte, path string) *RecordEntryCopy {
		return &RecordEntryCopy{StreamSidecarId: Id{stream}, Path: path}
	}
	later := file(2, "b")
	row(1, RecordKindNote, RecordEntryExpired, file(3, "z"), later, file(1, "b"))
	row(2, RecordKindNote, RecordEntryErased, file(1, "a"), file(1, "b"), file(4, ""))
	row(3, RecordKindCheckpoint, RecordEntryErased, file(1, "checkpoint"))
	pending := row(4, RecordKindNote, RecordEntryErased, file(2, "pending"))
	live := row(5, RecordKindNote, RecordEntryLive, file(2, "live"))
	row(6, RecordKindNote, RecordEntryArchived, file(1, "archived"))
	// an ERASE that counts names each of these; the key of the last is gone with none that says why
	for _, entry := range log.ordered[:5] {
		log.erasedEntryIds[entry.EntryId] = true
	}
	row(7, RecordKindNote, RecordEntryErased, file(1, "unexplained"))
	waiting := map[Id]bool{pending.EntryId: true}
	streams := reader.retentionBasePaths(logId, waiting)
	if len(streams) != 3 {
		t.Fatalf("unexpected streams: %v", streams)
	}
	failure := errors.New("second stream unavailable")
	calls := 0
	removed, err := streams.apply(t.Context(), logId, func(ctx context.Context, id Id, stream Id, paths []string) (int, error) {
		calls++
		if id != logId || stream != (Id{byte(calls)}) {
			t.Fatalf("out of order BASE: %s in %s", stream, id)
		}
		if calls == 1 {
			if !slices.Equal(paths, []string{"a", "b"}) {
				t.Fatalf("first stream got %v", paths)
			}
			paths[0] = "changed by callback"
			if !reader.stateLock.TryLock() {
				t.Fatal("BASE called under the reader lock")
			}
			later.Path = "replacement"
			live.State = RecordEntryErased
			reader.stateLock.Unlock()
			return len(paths), nil
		}
		if !slices.Equal(paths, []string{"b"}) {
			t.Fatalf("second stream saw a later view: %v", paths)
		}
		return 1, failure
	})
	if !errors.Is(err, failure) || removed != 2 || calls != 2 {
		t.Fatalf("BASE returned %d after %d calls, error %v", removed, calls, err)
	}
	next := reader.retentionBasePaths(logId, waiting)
	if !slices.Equal(slices.Sorted(maps.Keys(next[Id{1}])), []string{"a", "b"}) ||
		!slices.Equal(slices.Sorted(maps.Keys(next[Id{2}])), []string{"live", "replacement"}) {
		t.Fatalf("incorrect next snapshot: %v", next)
	}
}

// Isolate the path projection on a resident log with one completed erasure.
func TestRecordRetentionBasePathsWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	reader := &RecordReader{logs: map[Id]*recordReadLog{}}
	logId := Id{1}
	log := reader.readLog(logId)
	for i := range 4097 {
		log.ordered = append(log.ordered, &RecordReadEntry{
			EntryId: Id{byte(i >> 8), byte(i)}, State: RecordEntryLive, Body: make([]byte, 1024),
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindNote)}},
		})
	}
	last := log.ordered[len(log.ordered)-1]
	last.State, last.Body = RecordEntryErased, nil
	log.erasedEntryIds[last.EntryId] = true
	last.Copies = []*RecordEntryCopy{{StreamSidecarId: Id{2}, Path: "a"}}
	var paths recordRetentionBasePaths
	growth := evsHeapGrowthWhile(t, func() { paths = reader.retentionBasePaths(logId, nil) })
	if _, ok := paths[Id{2}]["a"]; !ok || growth >= evsTestWorkingSetByteCount {
		t.Fatalf("got %v, grew %d bytes", paths, growth)
	}
	var entries []*RecordReadEntry
	control := evsHeapGrowthHeld(t, func() { entries = reader.Entries(logId) })
	runtime.KeepAlive(entries)
	runtime.KeepAlive(reader)
	if control <= evsTestWorkingSetByteCount {
		t.Fatalf("a full snapshot grew only %d bytes", control)
	}
}
