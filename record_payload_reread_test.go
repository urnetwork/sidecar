//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
)

// No journal storage or erasure method participates in these reads.
func testPayloadRereadInput(logId Id) *recordEraseJournal {
	return &recordEraseJournal{
		LogId: logId, EntryIds: []Id{{2}, {4}, {1}, {90}, {6}, {7}, {1}},
		Missing: []Id{{7}, {90}, {2}, {6}, {1}}, Erased: []Id{{4}},
		Erases: []*recordEraseJournalPush{
			{Keys: []*RecordSlotKey{{SlotId: Id{50}, KeyIndex: 3}}},
			{Keys: []*RecordSlotKey{{SlotId: Id{50}, KeyIndex: 3}}},
		},
	}
}

func testPayloadRereadSnapshot(reader *RecordReader, log *recordReadLog, journal *recordEraseJournal, limits recordPayloadArchiveLimits, done <-chan struct{}) (*recordPayloadJournalMetadata, error) {
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	query := recordPayloadJournalQuery{read: recordPayloadJournalReread, journal: journal}
	return query.rereadWithLock(log, limits, done)
}

func TestRecordPayloadRereadOrder(t *testing.T) {
	reader, log := testPayloadJournalRows()
	j := testPayloadRereadInput(log.logId)
	limits := recordPayloadArchiveLimits{rereadIds: 13, rereadPushes: 2, journalCopies: 14}
	got, err := testPayloadRereadSnapshot(reader, log, j, limits, nil)
	if err != nil || got == nil || len(got.reread) != len(j.EntryIds) {
		t.Fatalf("incomplete reread, error %v", err)
	}
	held, ordinary := map[RecordSlotKey]bool{}, map[RecordSlotKey]bool{}
	for _, key := range j.keys() {
		held[*key], ordinary[*key] = true, true
	}
	var next, resident []*RecordSlotKey
	var found []Id
	for i, point := range got.reread {
		id := j.EntryIds[i]
		entry, ok := reader.Entry(j.LogId, id)
		if point.resident != nil || point.found != ok {
			t.Fatalf("wrong point %d", i)
		}
		if !point.found {
			continue
		}
		found = append(found, id)
		if len(point.keys) != len(entry.Copies) {
			t.Fatal("lost locations before filtering")
		}
		for n, copy := range entry.Copies {
			if point.keys[n] != (RecordSlotKey{SlotId: copy.SlotId, KeyIndex: copy.KeyIndex}) {
				t.Fatal("different copy order")
			}
		}
		next = point.appendKeys(next, held)
		resident = (recordEraseRereadPoint{found: true, resident: entry.Copies}).appendKeys(resident, ordinary)
	}
	if !slices.Equal(found, []Id{{2}, {4}, {1}, {6}, {7}, {1}}) || !reflect.DeepEqual(next, resident) || len(next) != 4 {
		t.Fatal("changed first-match ordering, headerless or copyless presence")
	}
	// The second occurrence of ID 1 in the log has a distinct key.
	// Both requests still take the first occurrence.
	got.reread[2].keys[2].KeyIndex = 99
	if got.reread[6].keys[2].KeyIndex != 2 || log.ordered[0].Copies[2].KeyIndex != 2 {
		t.Fatal("returned a live or shared key slice")
	}
	for i, n := range []uint32{1, 6, 2, 8} {
		if *next[i] != (RecordSlotKey{SlotId: Id{50}, KeyIndex: n}) {
			t.Fatal("changed zero, duplicate, held or cross-entry filtering")
		}
	}
	if !reflect.DeepEqual(j, testPayloadRereadInput(log.logId)) {
		t.Fatal("read modified the journal")
	}
}

func TestRecordPayloadRereadLimits(t *testing.T) {
	reader, log := testPayloadJournalRows()
	j := testPayloadRereadInput(log.logId)
	// Two held keys plus 2, 1, 4, 0, 1, 0 and 4 keys in request order.
	// The one-short copy allowance fails on the last repeated ID.
	for _, limits := range []recordPayloadArchiveLimits{
		{rereadIds: 12, rereadPushes: 2, journalCopies: 14},
		{rereadIds: 13, rereadPushes: 1, journalCopies: 14},
		{rereadIds: 13, rereadPushes: 2, journalCopies: 13},
		{rereadIds: 13, rereadPushes: 2, journalCopies: 1},
	} {
		got, err := testPayloadRereadSnapshot(reader, log, j, limits, nil)
		if got != nil || err != ErrBlobTooLarge || errors.Is(err, ErrRecordEraseTooLarge) ||
			errors.Is(err, ErrRecordEraseInvalid) || !reflect.DeepEqual(j, testPayloadRereadInput(log.logId)) {
			t.Fatalf("partial or permanent result, error %v", err)
		}
	}
	limits := recordPayloadArchiveLimits{rereadIds: 13, rereadPushes: 2, journalCopies: 14}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := testPayloadRereadSnapshot(reader, log, j, limits, ctx.Done()); got != nil || err != context.Canceled {
		t.Fatalf("canceled projection returned metadata, error %v", err)
	}
}

// The existing synthetic vault holds a compact note and rejects all
// envelope opens. Keep the body counters installed through the read.
func testPayloadRereadEnrolled(t *testing.T, copies int) (*testPayloadCard, *testNoticeOwner, func() *recordEraseJournal) {
	t.Helper()
	w := testEnrolledCard(t, "")
	b, g := w.binding, w.binding.owner
	streams := b.record.writer.boundStreams().(*testNoticeOwner)
	streams.events = nil
	a, note := g.rows[0].entry, g.rows[5].entry
	log := g.reader.readLog(g.logId)
	if log.notes == nil || note.Header != log.notes.header || len(a.Copies) != 1 || len(note.Copies) != 1 {
		t.Fatal("unexpected source layout")
	}
	g.lock.Lock()
	l := &g.archive.limits
	l.rereadIds, l.rereadPushes, l.journalCopies = 7, 1, copies
	g.lock.Unlock()
	return w, streams, func() *recordEraseJournal {
		return &recordEraseJournal{
			LogId: g.logId, EntryIds: []Id{note.EntryId, Id{99}, a.EntryId, note.EntryId},
			Missing: []Id{a.EntryId, note.EntryId, Id{99}},
			Erases: []*recordEraseJournalPush{{Keys: []*RecordSlotKey{
				{SlotId: a.Copies[0].SlotId, KeyIndex: a.Copies[0].KeyIndex},
			}}},
		}
	}
}

func TestRecordPayloadRereadSelected(t *testing.T) {
	w, streams, input := testPayloadRereadEnrolled(t, 4)
	j := input()
	points, err := w.binding.record.Eraser().rereadPoints(t.Context(), j)
	if err != nil || len(points) != 4 || !points[0].found || points[1].found ||
		!points[2].found || !points[3].found || !slices.Equal(streams.events, []string{"sync"}) {
		t.Fatalf("selected read changed order or refresh count, error %v", err)
	}
	held := map[RecordSlotKey]bool{*j.keys()[0]: true}
	var keys []*RecordSlotKey
	for _, point := range points {
		keys = point.appendKeys(keys, held)
	}
	note := w.binding.owner.rows[5].entry.Copies[0]
	if len(keys) != 1 || *keys[0] != (RecordSlotKey{SlotId: note.SlotId, KeyIndex: note.KeyIndex}) ||
		!reflect.DeepEqual(j, input()) {
		t.Fatal("changed prior keys, note attribution or journal")
	}
	w.calls(t)
}

func TestRecordPayloadRereadFailure(t *testing.T) {
	w, streams, input := testPayloadRereadEnrolled(t, 3)
	j := input()
	eraser, g := w.binding.record.Eraser(), w.binding.owner
	points, err := eraser.rereadPoints(t.Context(), j)
	if points != nil || err != ErrBlobTooLarge || !reflect.DeepEqual(j, input()) ||
		!slices.Equal(streams.events, []string{"sync"}) {
		t.Fatalf("partial projection on the last key, error %v", err)
	}
	if err := g.acquire(); err != nil {
		t.Fatal(err)
	}
	points, err = eraser.rereadPoints(t.Context(), j)
	if release := g.release(); release != nil {
		t.Fatal(release)
	}
	if points != nil || err != errRecordPayloadBusy || !reflect.DeepEqual(j, input()) ||
		!slices.Equal(streams.events, []string{"sync"}) {
		t.Fatalf("busy owner changed the journal or refreshed again, error %v", err)
	}
	w.calls(t)
}

func TestRecordPayloadRereadRoute(t *testing.T) {
	f, _, _, other := testPayloadMultiLogWorld(t)
	b, local := testPayloadMultiLog(t, f)
	streams := &testPayloadJournalRouteStreams{testPayloadIngestStreams: local}
	b.record.Bind(streams, nil)
	eraser := b.record.Eraser()
	vault := b.owner.logId
	if vault == other {
		t.Fatal("need two distinct readable vaults")
	}
	for _, id := range []Id{other, vault} {
		j := &recordEraseJournal{LogId: id}
		points, err := eraser.rereadPoints(t.Context(), j)
		if err != nil || len(points) != 0 || (points != nil) != (id == vault) ||
			!reflect.DeepEqual(*j, recordEraseJournal{LogId: id}) {
			t.Fatalf("wrong empty read for %s, error %v", id, err)
		}
	}
	if !slices.Equal(streams.logs, []Id{other, vault}) || len(streams.listed) != 0 ||
		b.record.reader.logs[other].payloadReserved || !b.record.reader.logs[vault].payloadReserved {
		t.Fatal("redirected a journal or listed deposits")
	}
}
