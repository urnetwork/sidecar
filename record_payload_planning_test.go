//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"reflect"
	"slices"
	"testing"
)

// Read only the local first-match metadata. The deposit observations
// are synthetic inputs, and no call runs the journal or issues a write.
func testPayloadPlanningInput(id Id) *recordEraseJournal {
	return &recordEraseJournal{
		LogId: id, EntryIds: []Id{{2}, {4}, {1}, {90}, {6}, {7}, {1}, {91}},
	}
}

func TestRecordPayloadPlanningOrder(t *testing.T) {
	reader, log := testPayloadJournalRows()
	j := testPayloadPlanningInput(log.logId)
	limits := recordPayloadArchiveLimits{rereadIds: 8, journalCopies: 12}
	got, err := testPayloadRereadSnapshot(reader, log, j, limits, nil)
	if err != nil || got == nil || len(got.reread) != len(j.EntryIds) {
		t.Fatalf("incomplete points, error %v", err)
	}
	// ID 90 was seen in a deposit only. ID 91 is still missing.
	// ID 1 has a second distinct row that must not contribute a key.
	found, ordinary := map[Id]bool{{90}: true}, map[Id]bool{{90}: true}
	var keys, expected []*RecordSlotKey
	for i, id := range j.EntryIds {
		keys = got.reread[i].planningKeys(id, found, keys)
		entry, ok := reader.Entry(log.logId, id)
		if !ok {
			continue
		}
		ordinary[id] = true
		for _, location := range entry.Copies {
			key := &RecordSlotKey{SlotId: location.SlotId, KeyIndex: location.KeyIndex}
			if !slices.ContainsFunc(expected, func(held *RecordSlotKey) bool { return *held == *key }) {
				expected = append(expected, key)
			}
		}
	}
	if !reflect.DeepEqual(found, ordinary) || len(found) != 6 || !found[Id{7}] || !found[Id{90}] ||
		found[Id{91}] || !reflect.DeepEqual(keys, expected) || len(keys) != 6 {
		t.Fatal("lost a deposit, a copyless match or first-row key order")
	}
	got.reread[2].keys[0].KeyIndex = 99
	for i, n := range []uint32{1, 3, 6, 0, 2, 8} {
		slot := Id{50}
		if n == 0 {
			slot = Id{}
		}
		if *keys[i] != (RecordSlotKey{SlotId: slot, KeyIndex: n}) {
			t.Fatal("zero, repeated or headerless key lost, changed or borrowed")
		}
	}
	if !reflect.DeepEqual(j, testPayloadPlanningInput(log.logId)) {
		t.Fatal("read changed the journal")
	}
}

func TestRecordPayloadPlanningLimits(t *testing.T) {
	reader, log := testPayloadJournalRows()
	j := testPayloadPlanningInput(log.logId)
	// The repeated request pays for all four copies again. The missing
	// IDs still count toward the staging allowance.
	for _, limits := range []recordPayloadArchiveLimits{
		{rereadIds: 7, journalCopies: 12},
		{rereadIds: 8, journalCopies: 11},
	} {
		got, err := testPayloadRereadSnapshot(reader, log, j, limits, nil)
		if got != nil || err != ErrBlobTooLarge || errors.Is(err, ErrRecordEraseInvalid) ||
			errors.Is(err, ErrRecordEraseTooLarge) || !reflect.DeepEqual(j, testPayloadPlanningInput(log.logId)) {
			t.Fatalf("partial or permanent refusal, error %v", err)
		}
	}
}

func testPayloadPlanningEnrolled(t *testing.T, copies int) (*testPayloadCard, *testNoticeOwner, *recordEraseJournal) {
	t.Helper()
	w, streams, input := testPayloadRereadEnrolled(t, copies)
	ids := input().EntryIds
	g := w.binding.owner
	g.lock.Lock()
	g.archive.limits.rereadIds, g.archive.limits.rereadPushes = len(ids), 0
	g.lock.Unlock()
	return w, streams, &recordEraseJournal{LogId: g.logId, EntryIds: ids}
}

func TestRecordPayloadPlanningSelected(t *testing.T) {
	w, streams, j := testPayloadPlanningEnrolled(t, 3)
	ids := slices.Clone(j.EntryIds)
	points, err := w.binding.record.Eraser().rereadPoints(t.Context(), j)
	if err != nil || len(points) != len(ids) || !slices.Equal(streams.events, []string{"sync"}) {
		t.Fatalf("selected read or refresh count, error %v", err)
	}
	found := map[Id]bool{{99}: true}
	var keys []*RecordSlotKey
	for i, id := range ids {
		keys = points[i].planningKeys(id, found, keys)
	}
	g := w.binding.owner
	if !reflect.DeepEqual(*j, recordEraseJournal{LogId: g.logId, EntryIds: ids}) ||
		len(found) != 3 || !found[ids[0]] || !found[Id{99}] || !found[ids[2]] || len(keys) != 2 {
		t.Fatal("changed deposit observation, repeated note or journal")
	}
	for i, row := range []int{5, 0} {
		location := g.rows[row].entry.Copies[0]
		if *keys[i] != (RecordSlotKey{SlotId: location.SlotId, KeyIndex: location.KeyIndex}) {
			t.Fatal("target order lost")
		}
	}
	w.calls(t)
}

func TestRecordPayloadPlanningFailure(t *testing.T) {
	w, streams, j := testPayloadPlanningEnrolled(t, 2)
	want := recordEraseJournal{LogId: j.LogId, EntryIds: slices.Clone(j.EntryIds)}
	points, err := w.binding.record.Eraser().rereadPoints(t.Context(), j)
	if points != nil || err != ErrBlobTooLarge || !reflect.DeepEqual(*j, want) ||
		!slices.Equal(streams.events, []string{"sync"}) {
		t.Fatalf("last duplicate exposed earlier points or caused a fallback, error %v", err)
	}
	w.calls(t)
}
