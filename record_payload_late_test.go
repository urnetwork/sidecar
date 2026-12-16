//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"
	"testing"
)

// Exercise just the read seam, with local metadata and no journal,
// index, signing, erasure or writer operation after fixture setup.
func TestRecordPayloadLateOrder(t *testing.T) {
	w, ordinary, ids := testPayloadDocuments(t)
	b := w.binding
	g, writer := b.owner, b.record.writer
	if err := recordEraseAdmin(writer.auth(), writer.sidecarId, g.logId); err != nil {
		t.Fatal(err)
	}
	scan, err := b.record.Eraser().lateRead(t.Context(), g.logId, false)
	if err != nil {
		t.Fatal(err)
	}
	resident, err := ordinary.lateRead(t.Context(), g.logId, false)
	if err != nil {
		t.Fatal(err)
	}
	// The snapshot belongs after the intervening reads. The second
	// occurrence contributes a new key. A different stream and entry
	// share the first slot key but cannot claim it again.
	for _, reader := range []*RecordReader{b.record.reader, ordinary.record.reader} {
		reader.stateLock.Lock()
		log := reader.logs[g.logId]
		log.ordered[1].Copies = []*RecordEntryCopy{{StreamSidecarId: Id{10}, SlotId: Id{1}, KeyIndex: 5}}
		log.ordered[4].Copies = append(log.ordered[4].Copies, &RecordEntryCopy{
			StreamSidecarId: Id{11}, SlotId: Id{1}, KeyIndex: 1,
		})
		log.searchChangedWithLock()
		reader.stateLock.Unlock()
	}
	g.lock.Lock()
	g.archive.limits.journalCopies = 8
	g.lock.Unlock()
	a, z := Id{20}, Id{21}
	named := map[Id]Id{ids[0]: a, ids[2]: z, ids[4]: z, ids[5]: Id{22}}
	journaled := map[Id]bool{Id{22}: true}
	held := map[RecordSlotKey]bool{{SlotId: Id{1}, KeyIndex: 2}: true}
	want, err := resident(named, journaled, maps.Clone(held))
	if err != nil {
		t.Fatal(err)
	}
	got, err := scan(named, journaled, held)
	if err != nil || !reflect.DeepEqual(got, want) || len(got.keys) != 2 || len(got.keys[a]) != 4 ||
		len(got.keys[z]) != 1 || *got.keys[z][0] != (RecordSlotKey{SlotId: Id{2}, KeyIndex: 7}) ||
		!slices.Equal(got.entries[a], []Id{ids[0]}) || !slices.Equal(got.entries[z], []Id{ids[4]}) {
		t.Fatalf("different ordered late groups, error %v", err)
	}
	for i, index := range []uint32{1, 3, 4, 5} {
		if *got.keys[a][i] != (RecordSlotKey{SlotId: Id{1}, KeyIndex: index}) {
			t.Fatal("changed first slot order")
		}
	}
	got.keys[a][0].KeyIndex = 90
	got.entries[a][0] = Id{90}
	again, err := scan(named, journaled, held)
	if err != nil || !reflect.DeepEqual(again, want) || len(held) != 1 {
		t.Fatal("retained a reader or result alias")
	}
	// A repeated slot on the final row counts before filtering. Neither
	// previously matched group can escape on a capacity failure.
	g.lock.Lock()
	g.archive.limits.journalCopies--
	g.lock.Unlock()
	if partial, err := scan(named, journaled, held); partial != nil || err != ErrBlobTooLarge ||
		errors.Is(err, ErrRecordEraseInvalid) || errors.Is(err, ErrRecordEraseTooLarge) {
		t.Fatalf("partial groups or permanent refusal, error %v", err)
	}
}

func TestRecordPayloadLateRefresh(t *testing.T) {
	f, team, _, _ := testPayloadMultiLogWorld(t)
	b, local := testPayloadMultiLog(t, f)
	streams := &testPayloadJournalRouteStreams{testPayloadIngestStreams: local}
	b.record.Bind(streams, nil)
	writer := b.record.writer
	eraser, state := b.record.Eraser(), b.record.erasingState()
	for _, id := range []Id{team, b.owner.logId} {
		if err := recordEraseAdmin(writer.auth(), writer.sidecarId, id); err != nil {
			t.Fatal(err)
		}
		for _, refresh := range []bool{true, false} {
			scan, err := eraser.lateRead(t.Context(), id, refresh)
			if err != nil {
				t.Fatal(err)
			}
			groups, err := scan(nil, nil, map[RecordSlotKey]bool{})
			if err != nil || len(groups.keys) != 0 || len(groups.entries) != 0 {
				t.Fatalf("wrong empty prefix, error %v", err)
			}
			state.stateLock.Lock()
			marked := state.lateLogIds[id]
			delete(state.lateLogIds, id)
			state.stateLock.Unlock()
			if marked != refresh {
				t.Fatal("scheduled read re-marked the log or refresh lost the mark")
			}
		}
	}
	if !slices.Equal(streams.logs, []Id{team, b.owner.logId}) || len(streams.listed) != 0 ||
		b.record.reader.logs[team].payloadReserved || !b.record.reader.logs[b.owner.logId].payloadReserved {
		t.Fatal("changed the refresh schedule, selected log or deposit discovery")
	}
}

func TestRecordPayloadLateLifetime(t *testing.T) {
	w, streams, _ := testPayloadRereadEnrolled(t, 2)
	b := w.binding
	g, writer := b.owner, b.record.writer
	if err := recordEraseAdmin(writer.auth(), writer.sidecarId, g.logId); err != nil {
		t.Fatal(err)
	}
	eraser := b.record.Eraser()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	scan, err := eraser.lateRead(ctx, g.logId, false)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if got, err := scan(nil, nil, nil); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled look returned metadata, error %v", err)
	}
	scan, err = eraser.lateRead(t.Context(), g.logId, false)
	if err != nil {
		t.Fatal(err)
	}
	b.release()
	if got, err := scan(nil, nil, nil); got != nil || err == nil || len(streams.events) != 0 {
		t.Fatalf("retired owner served or refreshed a look, error %v", err)
	}
	w.calls(t)
}
