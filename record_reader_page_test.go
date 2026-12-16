//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"math"
	"reflect"
	"runtime"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestRecordReaderEntriesPage(t *testing.T) {
	reader := &RecordReader{logs: map[Id]*recordReadLog{}}
	logId := Id{1}
	if page, total, err := reader.EntriesPage(t.Context(), logId, 0, 1); err != nil || total != 0 || len(page) != 0 {
		t.Fatal("missing log returned a page")
	}
	log := reader.readLog(logId)
	for i, state := range []RecordEntryState{RecordEntryLive, RecordEntryArchived, RecordEntryErased, RecordEntryForked} {
		entry := &RecordReadEntry{
			LogId: logId, EntryId: Id{byte(i + 1)}, State: state, SignedBytes: []byte("signed"),
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindNote), Seq: uint64(i + 1)}},
			Copies: []*RecordEntryCopy{{Path: "a"}},
		}
		if !state.KeyGone() {
			entry.Body, entry.Sealed, entry.Salt = []byte("body"), []byte("sealed"), []byte("salt")
		}
		log.ordered = append(log.ordered, entry)
	}
	all := reader.Entries(logId)
	for _, r := range []struct{ from, limit, start, end int }{
		{from: 0, limit: 0, start: 0, end: 0},
		{from: 0, limit: 2, start: 0, end: 2},
		{from: 1, limit: 2, start: 1, end: 3},
		{from: 2, limit: math.MaxInt, start: 2, end: 4},
		{from: 3, limit: 2, start: 3, end: 4},
		{from: 4, limit: 1, start: 4, end: 4},
		{from: math.MaxInt, limit: math.MaxInt, start: 4, end: 4},
	} {
		page, total, err := reader.EntriesPage(t.Context(), logId, r.from, r.limit)
		if err != nil || total != len(all) || !reflect.DeepEqual(page, all[r.start:r.end]) {
			t.Fatalf("page %+v got %d of %d entries, error %v", r, len(page), total, err)
		}
	}
	page, _, err := reader.EntriesPage(t.Context(), logId, 1, 1)
	if err != nil || len(page) != 1 {
		t.Fatal("missing second entry")
	}
	page[0].Copies[0].Path = "changed"
	page[0].Body[0], page[0].SignedBytes[0], page[0].Sealed[0], page[0].Salt[0] = 1, 2, 3, 4
	if !reflect.DeepEqual(reader.Entries(logId), all) {
		t.Fatal("page changed the public snapshot")
	}
	owned, _, err := reader.EntriesPage(t.Context(), logId, 0, 1)
	if err != nil || len(owned) != 1 {
		t.Fatal("missing first entry")
	}
	reader.noteErased(logId, []Id{all[0].EntryId}, nil)
	after, total, err := reader.EntriesPage(t.Context(), logId, 0, 1)
	if err != nil || total != 4 || len(after) != 1 || after[0].Body != nil || !after[0].State.KeyGone() ||
		!bytes.Equal(owned[0].Body, all[0].Body) {
		t.Fatal("a later erasure changed an earlier detached page")
	}
	for _, bounds := range [][2]int{{-1, 1}, {0, -1}} {
		if page, total, err := reader.EntriesPage(t.Context(), logId, bounds[0], bounds[1]); err == nil || page != nil || total != 0 {
			t.Fatal("invalid page returned data")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if page, total, err := reader.EntriesPage(ctx, logId, 1, 2); err != context.Canceled || page != nil || total != 0 {
		t.Fatal("canceled page returned data")
	}
}

// Measure only selection from a resident log. More than the entire bound
// lives in the rows before the requested page.
func TestRecordReaderEntriesPageWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	reader := &RecordReader{logs: map[Id]*recordReadLog{}}
	logId := Id{1}
	log := reader.readLog(logId)
	for i := range 4099 {
		log.ordered = append(log.ordered, &RecordReadEntry{EntryId: Id{byte(i >> 8), byte(i)}, Body: make([]byte, 1024)})
	}
	var page []*RecordReadEntry
	var err error
	var total int
	growth := evsHeapGrowthWhile(t, func() {
		page, total, err = reader.EntriesPage(t.Context(), logId, 4097, 2)
	})
	runtime.KeepAlive(page)
	if err != nil || total != 4099 || len(page) != 2 || growth >= evsTestWorkingSetByteCount {
		t.Fatalf("page got %d of %d, grew %d bytes, error %v", len(page), total, growth, err)
	}
	var full []*RecordReadEntry
	control := evsHeapGrowthWhile(t, func() { full = reader.Entries(logId) })
	runtime.KeepAlive(full)
	runtime.KeepAlive(reader)
	if control <= evsTestWorkingSetByteCount {
		t.Fatalf("the bulk snapshot grew only %d bytes", control)
	}
}
