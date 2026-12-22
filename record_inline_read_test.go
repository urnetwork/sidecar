//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/binary"
	"runtime"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

func testInlineCostEntry(t *testing.T, kind RecordKind, seq uint64, writer Id, body proto.Message) *RecordReadEntry {
	t.Helper()
	data, err := proto.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	run := Id{5}
	var entryId Id
	binary.BigEndian.PutUint64(entryId[:], seq)
	return &RecordReadEntry{
		EntryId: entryId, State: RecordEntryLive, Body: data,
		Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
			Kind: uint32(kind), RunId: run[:], WriterSidecarId: writer[:], Seq: seq, TimeMillis: int64(seq),
		}},
	}
}

// A closed context stops even a scan that already yielded an eligible row.
// The scoped cursor borrows the original bytes, skipping unrelated kinds.
func TestRecordReaderInlineBodies(t *testing.T) {
	reader := &RecordReader{logs: map[Id]*recordReadLog{}}
	logId := Id{1}
	log := reader.readLog(logId)
	unrelated := testInlineCostEntry(t, RecordKindNote, 1, Id{2}, &protocol.CoordinationBody{Text: "note"})
	first := testInlineCostEntry(t, RecordKindCost, 2, Id{2}, &protocol.RunCostBody{MeteredBytes: 7})
	second := testInlineCostEntry(t, RecordKindCost, 3, Id{3}, &protocol.RunCostBody{MeteredBytes: 8})
	log.ordered = []*RecordReadEntry{unrelated, first, second}
	done := make(chan struct{})
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	cursor := reader.inlineBodiesWithLock(logId, done, RecordKindCost)
	row, err := cursor.next()
	if err != nil || row == nil || row.header != first.Header || len(row.body) == 0 || &row.body[0] != &first.Body[0] {
		t.Fatalf("missing first borrowed cost, error %v", err)
	}
	close(done)
	if row, err := cursor.next(); row != nil || err != context.Canceled {
		t.Fatalf("read past cancellation, error %v", err)
	}
}

type testInlineCostAuth struct {
	RecordAuthUnavailable
	t      *testing.T
	reader *RecordReader
	calls  []Id
	change func()
}

func (self *testInlineCostAuth) Member(writer Id) (Id, bool) {
	if !self.reader.stateLock.TryLock() {
		self.t.Fatal("member lookup holds the reader lock")
	}
	self.reader.stateLock.Unlock()
	if len(self.calls) == 0 {
		self.change()
	}
	self.calls = append(self.calls, writer)
	return Id{11}, writer == (Id{2})
}

func (self *testInlineCostAuth) Sponsor(writer Id) (Id, bool) {
	if !self.reader.stateLock.TryLock() {
		self.t.Fatal("sponsor lookup holds the reader lock")
	}
	self.reader.stateLock.Unlock()
	self.calls = append(self.calls, writer)
	return Id{13}, writer == (Id{3})
}

// The first member lookup erases the governing context. Every cost on this
// pass still has the earlier project and the next read sees the new one.
func TestRecordCostInlineSnapshot(t *testing.T) {
	reader := &RecordReader{logs: map[Id]*recordReadLog{}}
	logId := Id{1}
	log := reader.readLog(logId)
	auth := &testInlineCostAuth{t: t, reader: reader}
	first := testInlineCostEntry(t, RecordKindCost, 1, Id{2}, &protocol.RunCostBody{MeteredBytes: 7})
	second := testInlineCostEntry(t, RecordKindCost, 2, Id{3}, &protocol.RunCostBody{MeteredBytes: 8})
	old := testInlineCostEntry(t, RecordKindContext, 3, Id{2}, &protocol.ContextBody{Stage: 1, Project: "old"})
	next := testInlineCostEntry(t, RecordKindContext, 4, Id{2}, &protocol.ContextBody{Stage: 2, Project: "next"})
	large := testInlineCostEntry(t, RecordKindCost, 5, Id{3}, &protocol.RunCostBody{MeteredBytes: 12})
	large.BodyBlob, large.Body = BlobOf(large.Body), nil
	fork := testInlineCostEntry(t, RecordKindCost, 6, Id{2}, &protocol.RunCostBody{MeteredBytes: 34})
	fork.State = RecordEntryForked
	log.ordered = []*RecordReadEntry{first, second, old, next, large, fork}
	auth.change = func() { reader.noteErased(logId, []Id{old.EntryId}, nil) }
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	costs, err := reader.costEntries(canceled, logId, auth)
	if costs != nil || err != context.Canceled || len(auth.calls) != 0 {
		t.Fatalf("canceled projection returned %d costs, %d lookups, error %v", len(costs), len(auth.calls), err)
	}
	for i, project := range []string{"old", "next"} {
		costs, err := reader.costEntries(t.Context(), logId, auth)
		if err != nil || len(costs) != 2 || !slices.Equal(auth.calls[i*3:], []Id{{2}, {3}, {3}}) {
			t.Fatalf("projection returned %d costs, lookups %v, error %v", len(costs), auth.calls, err)
		}
		for j, cost := range costs {
			if cost.Seq != uint64(j+1) || cost.TimeMillis != int64(j+1) || cost.Project != project || cost.Body.GetMeteredBytes() != uint64(j+7) ||
				cost.MemberId == nil || *cost.MemberId != (Id{byte(11 + 2*j)}) {
				t.Fatalf("cost %d came from another snapshot: %+v", j, cost)
			}
		}
	}
}

// Isolate the projection of an already resident log. The old EntriesOfKinds
// snapshot copies more than the working set just for one run's contexts.
func TestRecordCostInlineWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	reader := &RecordReader{logs: map[Id]*recordReadLog{}}
	logId := Id{1}
	log := reader.readLog(logId)
	log.ordered = append(log.ordered, testInlineCostEntry(t, RecordKindCost, 1, Id{2}, &protocol.RunCostBody{MeteredBytes: 7}))
	body := &protocol.ContextBody{Stage: 2, Project: "first", Prompts: []string{strings.Repeat("p", 2048)}}
	for i := range 4097 {
		log.ordered = append(log.ordered, testInlineCostEntry(t, RecordKindContext, uint64(i+2), Id{2}, body))
	}
	var costs []*RecordCostEntry
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		costs, err = reader.costEntries(t.Context(), logId, RecordAuthUnavailable{})
	})
	if err != nil || len(costs) != 1 || costs[0].Project != "first" || growth >= evsTestWorkingSetByteCount {
		t.Fatalf("projection returned %d costs and grew %d bytes, error %v", len(costs), growth, err)
	}
	var entries []*RecordReadEntry
	control := evsHeapGrowthHeld(t, func() {
		entries, _ = reader.EntriesOfKinds(logId, 0, RecordKindContext, RecordKindCost)
	})
	runtime.KeepAlive(entries)
	runtime.KeepAlive(costs)
	runtime.KeepAlive(reader)
	if control <= evsTestWorkingSetByteCount {
		t.Fatalf("copying all matching entries grew %d bytes", control)
	}
}

// Two valid rows surround entries missing the outer and inner headers.
func testRecordKindHeaders(t *testing.T) (*RecordReader, *recordReadLog, *RecordReadEntry, *RecordReadEntry) {
	t.Helper()
	reader := &RecordReader{logs: map[Id]*recordReadLog{}}
	logId := Id{1}
	log := reader.readLog(logId)
	first := testInlineCostEntry(t, RecordKindCost, 1, Id{2}, &protocol.RunCostBody{MeteredBytes: 7})
	last := testInlineCostEntry(t, RecordKindCost, 4, Id{3}, &protocol.RunCostBody{MeteredBytes: 8})
	log.ordered = []*RecordReadEntry{
		first,
		{Body: first.Body},
		{Header: &StoredRecordHeader{}, Body: last.Body},
		last,
	}
	return reader, log, first, last
}

// Missing metadata cannot match kind zero or shorten the resume position.
func TestRecordReaderKindHeadersCopied(t *testing.T) {
	reader, log, first, last := testRecordKindHeaders(t)
	logId := log.logId
	kinds := []RecordKind{RecordKindUnspecified, RecordKindCost}
	entries, next := reader.EntriesOfKinds(logId, 0, kinds...)
	if len(entries) != 2 || next != len(log.ordered) {
		t.Fatalf("read %d entries, next %d", len(entries), next)
	}
	for i, want := range []*RecordReadEntry{first, last} {
		got := entries[i]
		if got.EntryId != want.EntryId || !slices.Equal(got.Body, want.Body) || &got.Body[0] == &want.Body[0] {
			t.Fatalf("wrong copied entry at %d", i)
		}
	}
	entries, resumed := reader.EntriesOfKinds(logId, 1, kinds...)
	if len(entries) != 1 || entries[0].EntryId != last.EntryId || resumed != next {
		t.Fatalf("resumed with %d entries, next %d", len(entries), resumed)
	}
}

// The cursor still borrows both valid bodies in the original order.
func TestRecordReaderKindHeadersBorrowed(t *testing.T) {
	reader, log, first, last := testRecordKindHeaders(t)
	logId := log.logId
	kinds := []RecordKind{RecordKindUnspecified, RecordKindCost}
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	cursor := reader.inlineBodiesWithLock(logId, t.Context().Done(), kinds...)
	for i, want := range []*RecordReadEntry{first, last} {
		row, err := cursor.next()
		if err != nil || row == nil || row.header != want.Header || len(row.body) == 0 || &row.body[0] != &want.Body[0] {
			t.Fatalf("wrong borrowed entry at %d, error %v", i, err)
		}
	}
	if row, err := cursor.next(); row != nil || err != nil {
		t.Fatalf("expected the end of the snapshot, error %v", err)
	}
}
