//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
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
		{&RecordStreamErasure{ErasureId: redactionId, Keys: []*RecordSlotKey{first}}, 1},
		{&RecordStreamErasure{ErasureId: redactionId, Keys: []*RecordSlotKey{first}, Complete: true, Completion: true}, 0},
		{&RecordStreamErasure{ErasureId: redactionId, Keys: []*RecordSlotKey{late}}, 1},
		{&RecordStreamErasure{ErasureId: personId, Keys: []*RecordSlotKey{late, own}}, 2},
		{&RecordStreamErasure{ErasureId: personId, Keys: []*RecordSlotKey{own}, Complete: true, Completion: true}, 0},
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
