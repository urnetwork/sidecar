//go:build !ios_extension && !sidecar_http && !js

package sidecar

// How a redaction shows an erasure that a late copy opened again, and who goes on with the index's part of one.

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A redaction's erasure ended, by the one key it had to say so with, and a late copy opened it again. An older build's
// erasure of the same entry then names the late copy's key too, and ends: nothing is left to say the first one's end
// with, so the other's stands for both. While that other is open, so is the first.
func TestRecordErasuresOpenAfterALateCopy(t *testing.T) {
	reader := NewRecordReader(&RecordReaderArgs{SidecarId: NewId(), Store: evsTestDiskStore(t)})
	logId, redactionId, personId := NewId(), NewId(), NewId()
	first, late, own := &RecordSlotKey{SlotId: NewId()}, &RecordSlotKey{SlotId: NewId()}, &RecordSlotKey{SlotId: NewId()}
	log := reader.readLog(logId)
	for i, step := range []struct {
		erasure *RecordStreamErasure
		open    int
	}{
		{erasure: &RecordStreamErasure{ErasureId: redactionId, Keys: []*RecordSlotKey{first}}, open: 1},
		{erasure: &RecordStreamErasure{ErasureId: redactionId, Keys: []*RecordSlotKey{first}, Complete: true, Completion: true}, open: 0},
		{erasure: &RecordStreamErasure{ErasureId: redactionId, Keys: []*RecordSlotKey{late}}, open: 1},
		{erasure: &RecordStreamErasure{ErasureId: personId, Keys: []*RecordSlotKey{late, own}}, open: 2},
		{erasure: &RecordStreamErasure{ErasureId: personId, Keys: []*RecordSlotKey{own}, Complete: true, Completion: true}, open: 0},
	} {
		body := &protocol.ErasureBody{ErasureId: step.erasure.ErasureId.Bytes(), Reason: uint32(RecordErasureReasonPerson), EntryIds: [][]byte{NewId().Bytes()}}
		if step.erasure.ErasureId == redactionId {
			body.Reason = uint32(RecordErasureReasonRedaction)
		}
		reader.stateLock.Lock()
		log.takeErasureWithLock(step.erasure, body)
		reader.stateLock.Unlock()
		if open := reader.erasuresOpen(logId); len(open) != step.open {
			t.Fatalf("after ERASE %d, %d erasures are open, want %d", i, len(open), step.open)
		}
	}
	if taken := reader.redactionsTaken(logId); len(taken) != 1 || taken[0] != redactionId {
		t.Fatalf("the redactions' erasures read: %v", taken)
	}
}

// Who goes on with the search index's part of an erasure, as the person reads it: its eraser while that one may erase, and
// each device that may once the eraser is gone or may no more, on a device that goes on itself as on any other.
func TestRedactionWaitsForWhoGoesOnWithAnErasure(t *testing.T) {
	laptop, desktop, phone, gone := NewId(), NewId(), NewId(), NewId()
	holders := []scrubHolder{{id: laptop, admin: true}, {id: desktop, admin: true}, {id: phone}}
	for _, step := range []struct {
		eraserId Id
		waits    []Id
	}{
		{eraserId: laptop, waits: []Id{laptop}},
		{eraserId: gone, waits: []Id{laptop, desktop}},
		{eraserId: phone, waits: []Id{laptop, desktop}},
	} {
		for _, deviceId := range []Id{laptop, phone} {
			progress := &RedactionProgress{}
			progress.waits([]recordOpenErasure{{erasureId: NewId(), eraserId: step.eraserId, redaction: true}}, holders, deviceId)
			waits := []Id{}
			for _, holder := range progress.WaitingFor {
				if !holder.Indexing {
					t.Fatalf("the person reads of %s without the search index", holder.SidecarId)
				}
				waits = append(waits, holder.SidecarId)
			}
			if !slices.Equal(waits, step.waits) || progress.NoneErases {
				t.Fatalf("the redaction waits for %v, want %v", waits, step.waits)
			}
		}
	}
}
