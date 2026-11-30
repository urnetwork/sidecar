//go:build !ios_extension && !sidecar_http

// An added event's UID (DESIGN-COMPUTE §23.8's UIDs row; DESIGN AU4; MAILCAL-M13-05): `<32 hex digits>@ur.io`, the
// digits the first 16 bytes of
//
//	SHA-256( "urnetwork-compute-v1/calendar-uid" || u16be(len key) || key || u16be(2) || u16be(index) )
//
// over the write's key and the event's index in the call as made, each field after its u16be length in §23.8's order
// (QD-1236, compute-plan-calendar-target-bytes, option 1). A person's selection never renumbers an index, so a retry of
// the same write derives the same UIDs, and CalDAV's If-None-Match: * refuses a second copy. The same digits are
// Google's client-chosen event id, which takes base32hex's lowercase letters a to v and digits (hex's are among them),
// and Graph's transactionId, which it holds against a retried create.
//
// The key is the call's action id (RecordToolActionId over its run and its tool call's id), for an outward write as
// for one at W: §23.8 names the use's effect key for an outward write, but that key hashes the action's id
// (ApprovalEffectKey), and the action carries each addition's UID, so a UID cannot come from it (raised as
// mailcal-m13-03-o-write-uid-key; built to its recommendation meanwhile). A retried tool call is a new call and so new
// UIDs, which the duplicate check, the same title and start already there, answers exists before anything is written.

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
)

// The UID's names: identifiers of the format.
const (
	calendarEventUidLabel = "urnetwork-compute-v1/calendar-uid"
	// What every UID the daemon makes ends in.
	calendarEventUidDomain = "@ur.io"
	// The digits' bytes: half of the SHA-256.
	calendarEventUidByteCount = 16
	// The index's own length in the hash, a u16be.
	calendarEventUidIndexByteCount = 2
)

// A UID asked for with no key, or an index past a u16.
var ErrCalendarEventUid = errors.New("calendar: no UID derives from that key and index")

// An added event's UID: see the file header.
type CalendarEventUid struct {
	// 32 lowercase hex digits.
	Digits string
}

// The UID of the event at index of a write keyed by key.
func NewCalendarEventUid(key []byte, index int) (*CalendarEventUid, error) {
	if len(key) == 0 || math.MaxUint16 < len(key) || index < 0 || math.MaxUint16 < index {
		return nil, ErrCalendarEventUid
	}
	hash := sha256.New()
	hash.Write([]byte(calendarEventUidLabel))
	hash.Write(binary.BigEndian.AppendUint16(nil, uint16(len(key))))
	hash.Write(key)
	hash.Write(binary.BigEndian.AppendUint16(nil, calendarEventUidIndexByteCount))
	hash.Write(binary.BigEndian.AppendUint16(nil, uint16(index)))
	return &CalendarEventUid{Digits: hex.EncodeToString(hash.Sum(nil)[:calendarEventUidByteCount])}, nil
}

// The write's key: the call's action id, over its run and its tool call's id (see the file header).
func CalendarWriteKey(runId Id, toolCallId string) ([]byte, error) {
	actionId, err := RecordToolActionId(runId, toolCallId)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCalendarEventUid, err)
	}
	return actionId[:], nil
}

// The event's iCalendar UID.
func (self *CalendarEventUid) Uid() string {
	return self.Digits + calendarEventUidDomain
}

// Google's client-chosen event id: the same digits, base32hex's alphabet holding hex's.
func (self *CalendarEventUid) GoogleId() string {
	return self.Digits
}

// Graph's transactionId: the same digits.
func (self *CalendarEventUid) GraphTransactionId() string {
	return self.Digits
}

// The digits a UID the daemon made carries, false for any other UID.
func CalendarEventUidDigits(uid string) (string, bool) {
	digits, ok := strings.CutSuffix(uid, calendarEventUidDomain)
	if !ok || len(digits) != 2*calendarEventUidByteCount {
		return "", false
	}
	if _, err := hex.DecodeString(digits); err != nil || strings.ToLower(digits) != digits {
		return "", false
	}
	return digits, true
}
