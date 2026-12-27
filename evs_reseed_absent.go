// What a re-seeded version came back without (DESIGN §11.13's re-seed row; D-EVS-17, D-EVS-63): a store that lost its
// site takes a history from a mirror that no longer holds everything, and keeps with each version which of its content
// is absent and under which DROP, as the last item of the version's batch record, a seal's for a push in parts
// (evs_batch.go). It is the store's own word, unsealed and unsigned, written with the record, so it commits with the
// version or not at all, and it lasts as the record does:
//
//	segments  each segment the push's versions name that seg/ did not hold: one it introduces, or one an earlier version
//	          that came back without it introduced. Beside it, the push id of the DROP the call showed for it; none for
//	          versionless content no DROP took
//	elided    the DROPs that took the entry versions that came as zeros, whose record shows which those are
//	unlisted  past EvsReseedAbsentMaxSegmentCount or the record's room: who judges the version asks seg/ instead
//
// The version's window entry says that its record holds one (bit 6), and the ref's head where the first such version is
// (EvsHead.absent_from). evs judges it: evsservice/reseed_absent.go.
//
// On every leg. Safe for concurrent use: every function works on its arguments alone.

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// An EvsReseedAbsent's layout and bounds (EVS-FORMAT.md).
const (
	// the record header's byte that says whether an EvsReseedAbsent ends its body
	evsBatchRecordAbsentByte = 2
	// the most segments one lists
	EvsReseedAbsentMaxSegmentCount = 2048
	// the most losses one answer names (EvsReseedLosses)
	EvsReseedLossesMaxCount = 1000
	// the bytes of one that says only that it lists nothing
	evsReseedAbsentUnlistedByteCount = 2
)

// An EvsReseedAbsent's deterministic bytes, held to its shape, within room bytes: the unlisted form for one past its
// bounds, which every record a client built has room for (evsBatchPushFramingByteCount).
func EncodeEvsReseedAbsent(absent *protocol.EvsReseedAbsent, room int) ([]byte, error) {
	encode := func(absent *protocol.EvsReseedAbsent) ([]byte, error) {
		if err := checkEvsReseedAbsent(absent); err != nil {
			return nil, err
		}
		return proto.MarshalOptions{Deterministic: true}.Marshal(absent)
	}
	if len(absent.GetSegments()) <= EvsReseedAbsentMaxSegmentCount {
		encoded, err := encode(absent)
		if err != nil {
			return nil, err
		}
		if len(encoded) <= room {
			return encoded, nil
		}
	}
	return encode(&protocol.EvsReseedAbsent{Unlisted: true})
}

// An EvsReseedAbsent from its bytes, held to its shape.
func DecodeEvsReseedAbsent(absentBytes []byte) (*protocol.EvsReseedAbsent, error) {
	absent := &protocol.EvsReseedAbsent{}
	if err := proto.Unmarshal(absentBytes, absent); err != nil {
		return nil, fmt.Errorf("%w: a record's absent content that does not parse", ErrEvsPushInvalid)
	}
	if err := checkEvsReseedAbsent(absent); err != nil {
		return nil, err
	}
	return absent, nil
}

// The shape: unlisted alone, or at least one segment or DROP, each id whole and named once.
func checkEvsReseedAbsent(absent *protocol.EvsReseedAbsent) error {
	refuse := func(detail string) error {
		return fmt.Errorf("%w: a record's absent content: %s", ErrEvsPushInvalid, detail)
	}
	if absent.GetUnlisted() {
		if len(absent.GetSegments()) != 0 || len(absent.GetElidedDrops()) != 0 {
			return refuse("unlisted beside a list")
		}
		return nil
	}
	if len(absent.GetSegments()) == 0 && len(absent.GetElidedDrops()) == 0 {
		return refuse("nothing")
	}
	if EvsReseedAbsentMaxSegmentCount < len(absent.GetSegments()) {
		return refuse("more segments than one lists")
	}
	named := map[string]bool{}
	for _, segment := range absent.GetSegments() {
		if len(segment.GetSegmentId()) != sha256.Size || named[string(segment.GetSegmentId())] {
			return refuse("a segment id cut short or named twice")
		}
		if len(segment.GetDropPushId()) != 0 && len(segment.GetDropPushId()) != len(Id{}) {
			return refuse("a DROP's push id")
		}
		named[string(segment.GetSegmentId())] = true
	}
	drops := map[string]bool{}
	for _, dropPushId := range absent.GetElidedDrops() {
		if len(dropPushId) != len(Id{}) || drops[string(dropPushId)] {
			return refuse("a DROP's push id cut short or named twice")
		}
		drops[string(dropPushId)] = true
	}
	return nil
}

// A record's absent content held to its shape and to its record: a version's own, a seal's or a reseed's. Nil bytes
// name none.
func checkEvsRecordAbsent(recordType protocol.EvsBatchRecordType, absentBytes []byte) error {
	if len(absentBytes) == 0 {
		return nil
	}
	if recordType != protocol.EvsBatchRecordType_EVS_BATCH_SEAL && recordType != protocol.EvsBatchRecordType_EVS_BATCH_RESEED {
		return fmt.Errorf("%w: absent content in a %s record", ErrEvsPushInvalid, recordType)
	}
	_, err := DecodeEvsReseedAbsent(absentBytes)
	return err
}

// Splits the item that names a record's absent content off the end of its body, held to its shape.
func splitEvsBatchRecordAbsent(recordType protocol.EvsBatchRecordType, body []byte) ([]byte, []byte, error) {
	last := -1
	for at := 0; at < len(body); {
		if len(body)-at < evsBatchItemLengthByteCount {
			return nil, nil, fmt.Errorf("%w: a record item's length cut short", ErrEvsPushInvalid)
		}
		length := int(binary.BigEndian.Uint32(body[at : at+evsBatchItemLengthByteCount]))
		if len(body)-at-evsBatchItemLengthByteCount < length {
			return nil, nil, fmt.Errorf("%w: a record item past its body", ErrEvsPushInvalid)
		}
		last = at
		at += evsBatchItemLengthByteCount + length
	}
	if last < 0 || last+evsBatchItemLengthByteCount == len(body) {
		return nil, nil, fmt.Errorf("%w: a record that names no absent content where its header says so", ErrEvsPushInvalid)
	}
	absent := body[last+evsBatchItemLengthByteCount:]
	if err := checkEvsRecordAbsent(recordType, absent); err != nil {
		return nil, nil, err
	}
	return body[:last], absent, nil
}

// One version of a file that a re-seed brought back without its content, with nothing that explains it.
type EvsReseedLost struct {
	// The ref version that wrote it, and the file's own version.
	Version     uint64
	PathVersion uint64
	// The file's path, empty where this device cannot name it, and the token path evs knows it by.
	Path      string
	PathEpoch uint64
	TokenPath EvsTokenPath
	Reason    protocol.EvsLossReason
}

// Why the version is lost, in words.
func (self *EvsReseedLost) Words() string {
	switch self.Reason {
	case protocol.EvsLossReason_EVS_LOSS_DROP_MISSING:
		return "the deletion that took it did not come back"
	case protocol.EvsLossReason_EVS_LOSS_DROP_CANCELLED:
		return "the deletion that took it was called off or refused"
	}
	return "no device that sent this history holds it"
}
