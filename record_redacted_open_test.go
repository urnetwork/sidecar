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

// Which erasures end an entry, so that no replacement stands for it: a person's, or an expiry, of the entry's own log, and
// for an entry a vault merge brought also one of the log it came from. A redaction's ends none, and an erasure of another
// log that came with a merge says nothing of this log's own entries. One that ended stays so where a redaction's follows, as
// that of a device which had not read the first.
func TestRecordErasureEndsAnEntry(t *testing.T) {
	logId, sourceLogId, otherLogId := NewId(), NewId(), NewId()
	person, redaction := uint32(RecordErasureReasonPerson), recordErasureReasonRedaction
	for _, step := range []struct {
		// the log that the entry was written in, and that of the erasure
		entryLogId   Id
		erasureLogId Id
		reason       uint32
		// that of a further erasure from the same log, none where 0
		then  uint32
		ended bool
	}{
		{entryLogId: logId, erasureLogId: logId, reason: person, ended: true},
		{entryLogId: logId, erasureLogId: logId, reason: recordErasureReasonExpiry, ended: true},
		{entryLogId: logId, erasureLogId: logId, reason: redaction},
		{entryLogId: logId, erasureLogId: sourceLogId, reason: person},
		{entryLogId: sourceLogId, erasureLogId: logId, reason: person, ended: true},
		{entryLogId: sourceLogId, erasureLogId: sourceLogId, reason: person, ended: true},
		{entryLogId: sourceLogId, erasureLogId: sourceLogId, reason: recordErasureReasonExpiry, ended: true},
		{entryLogId: sourceLogId, erasureLogId: sourceLogId, reason: redaction},
		{entryLogId: sourceLogId, erasureLogId: otherLogId, reason: person},
		{entryLogId: logId, erasureLogId: logId, reason: person, then: redaction, ended: true},
		{entryLogId: logId, erasureLogId: logId, reason: recordErasureReasonExpiry, then: redaction, ended: true},
		{entryLogId: logId, erasureLogId: logId, reason: redaction, then: recordErasureReasonExpiry, ended: true},
		{entryLogId: sourceLogId, erasureLogId: sourceLogId, reason: person, then: redaction, ended: true},
		{entryLogId: sourceLogId, erasureLogId: sourceLogId, reason: recordErasureReasonExpiry, then: redaction, ended: true},
		{entryLogId: sourceLogId, erasureLogId: sourceLogId, reason: redaction, then: recordErasureReasonExpiry, ended: true},
	} {
		// with no authorization state each eraser would read as removed as compromised, whose erasure only hides
		reader := NewRecordReader(&RecordReaderArgs{
			SidecarId: NewId(), Store: evsTestDiskStore(t), Auth: func() RecordAuthView { return mergeReaderAuth{} },
		})
		log := reader.readLog(logId)
		read := func(kind RecordKind, writtenIn Id, body []byte) *RecordReadEntry {
			return &RecordReadEntry{LogId: logId, EntryId: NewId(), State: RecordEntryLive, Body: body, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
				Kind: uint32(kind), LogId: writtenIn.Bytes(), WriterSidecarId: NewId().Bytes(),
			}}}
		}
		entry := read(RecordKindNote, step.entryLogId, []byte("a note"))
		log.ordered = append(log.ordered, entry)
		for _, reason := range []uint32{step.reason, step.then} {
			if reason == 0 {
				continue
			}
			reader.applyErasureEntry(log, read(RecordKindErasure, step.erasureLogId, testConfigMarshal(t, &protocol.ErasureBody{
				ErasureId: NewId().Bytes(), Reason: reason, EntryIds: [][]byte{entry.EntryId.Bytes()},
			})))
		}
		reader.stateLock.Lock()
		ended := log.endedWithLock(entry)
		reader.stateLock.Unlock()
		if ended != step.ended {
			t.Errorf("an entry of %s, an erasure of %s for reason %d, then %d: ended %t", step.entryLogId, step.erasureLogId, step.reason, step.then, ended)
		}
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
