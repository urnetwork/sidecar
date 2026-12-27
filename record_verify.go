// RECORD.md section 5.5's per-entry checks, on every leg, and record_alarm's one sink, RecordAlarm: every alarm the
// record raises, from the reader, the ingester and the writer, is one RecordAlarm, which the Sidecar turns into §5.4's
// record_alarm event (plan-RECORD-alarm-kinds).
//
// A reader verifies an entry in stream order: the push carrying it verifies by §11.8's replay, which the RecordStreams
// binding does before it returns a version (RECORD-M3-12, EVS1-M2-23's EvsVerifier), so a version reaching here has
// passed step 1. VerifyRecordEntry runs steps 2 and 3, the header's signature over its received bytes under the
// writer's identity key, and the writer's right where the entry came in; the chain (step 4) is record_pins.go's, and
// the body and kind (steps 5 and 6) record_reader.go's.
//
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One alarm the record raises.
type RecordAlarm struct {
	Reason SidecarRecordAlarm
	// The log it concerns.
	LogId Id
	// The writer or signer it names, nil where none is known.
	SidecarId *Id
	// The other device whose signed word SidecarId's entries contradict (record_judged_word.go), nil for none.
	WordSidecarId *Id
}

// An entry fails section 5.5's header or right step: a reader ignores it and alarms bad_entry, an ingester consumes
// it unrecorded.
var ErrRecordEntryRefused = errors.New("record entry refused")

// Where an entry came in, which decides where its writer's right is judged (RECORD.md section 5.5's right step).
type RecordEntryArrival struct {
	// The stream holding it: its writer's own, or an ingester's.
	StreamSidecarId Id
	// The pin the push holding it declared.
	PushPin *bridge.AuthPin
	// A position before what the state retains is judged at the state itself, a push pin's chain value taken as §11.9's
	// first pin (RecordReaderArgs.UnretainedAtHead); false refuses such an entry. An entry whose writer or ingester
	// holds no right at the state is refused with ErrRecordAuthNotRetained beside it: it was not judged where it was
	// made, so it counts against no one (QD-1178, QD-1196).
	UnretainedAtHead bool
	// A pin before what the state retains is judged by the state's rows, which may leave the writer's right unchecked
	// (record_unchecked.go): the answer's RightUnchecked says so. False refuses such an entry.
	RowsPastRetention bool
}

// The header of an entry that passed steps 2 and 3, with its stored Signed.
type RecordVerifiedHeader struct {
	Header *StoredRecordHeader
	Signed *bridge.Signed
	// The Signed's bytes as stored, which header_sha256 covers.
	SignedBytes []byte
	// Its writer's right at a pin before what the state retains is not checked (record_unchecked.go).
	RightUnchecked bool
	// The device whose merge entry vouches for its writer, zero for one the state's own key verified
	// (record_merge_vouched.go).
	VouchedBy Id
	// what the rows say of its writer at its position, nil for an entry a retained state judged
	past *recordPastEntry
}

// Steps 2 and 3 of RECORD.md section 5.5 for one entry of logId, given the state now: the header's Signed verifies
// under the writer's identity key, as signed by writer_sidecar_id, for this log; and the writer could write or
// deposit here where the entry came in. In the writer's own stream that is the push's pin, at which it writes. In an
// ingester's stream it is the position policy_version names, which may not pass the ingester's pin, at which it
// writes or deposits, the ingester having judged the deposit's own pin (section 5.4's right step); the ingester itself
// writes at its push's pin. Either way no compromise revocation of the writer from a since_n at or before that
// position stands. ErrRecordAuthAhead is a pin this state has not reached: the caller waits, rather than judges. A pin
// before what the state retains is refused, unless arrival asks for it to be judged at the state itself or by its rows.
func VerifyRecordEntry(auth RecordAuthView, logId Id, signedBytes []byte, arrival *RecordEntryArrival) (*RecordVerifiedHeader, error) {
	return verifyRecordEntry(auth, logId, signedBytes, arrival, nil)
}

// VerifyRecordEntry, taking the signature's check from checked where that covers these bytes under the writer's key.
func verifyRecordEntry(auth RecordAuthView, logId Id, signedBytes []byte, arrival *RecordEntryArrival, checked *recordCheckedSignature) (*RecordVerifiedHeader, error) {
	header, signed, err := recordSignedHeader(signedBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRecordEntryRefused, err)
	}
	if signed.GetType() != uint32(bridge.SignedType_SIGNED_RECORD_HEADER) {
		return nil, fmt.Errorf("%w: a Signed of type %#x", ErrRecordEntryRefused, signed.GetType())
	}
	writerId := recordIdOf(header.Header.GetWriterSidecarId())
	if !bytes.Equal(signed.GetSignerId(), writerId[:]) {
		return nil, fmt.Errorf("%w: signed by another than its writer", ErrRecordEntryRefused)
	}
	if !bytes.Equal(header.Header.GetLogId(), logId[:]) {
		return nil, fmt.Errorf("%w: an entry of another log", ErrRecordEntryRefused)
	}
	if arrival == nil || arrival.PushPin == nil {
		return nil, fmt.Errorf("%w: no push pin", ErrRecordEntryRefused)
	}
	judged, position, atHead, err := judgeRecordRight(auth, logId, writerId, header.Header.GetPolicyVersion(), arrival)
	var past *recordPastEntry
	if errors.Is(err, ErrRecordAuthNotRetained) && arrival.RowsPastRetention {
		var pastErr error
		past, pastErr = judgeRecordPast(auth, logId, writerId, header.Header.GetPolicyVersion(), arrival)
		if past != nil {
			judged, position, atHead, err = auth, past.position, false, nil
		} else if !errors.Is(pastErr, ErrRecordAuthNotRetained) {
			err = pastErr
		}
	}
	if err != nil {
		return nil, recordAuthRefusal(err)
	}
	if since, compromised := auth.CompromisedSince(writerId); compromised && since <= position {
		return nil, fmt.Errorf("%w: its writer's compromise revocation reaches it", ErrRecordEntryRefused)
	}
	key := judged.IdentityKey(writerId)
	if len(key) == 0 {
		return nil, fmt.Errorf("%w: no identity key for its writer", ErrRecordEntryRefused)
	}
	if !checked.covers(signedBytes, key) {
		if err := verifyRecordSignature(signed, key); err != nil {
			return nil, fmt.Errorf("%w: its signature: %v", ErrRecordEntryRefused, err)
		}
	}
	if header.Kind().privateRedaction() {
		// Never accept an agent's word. The check of the own stream below holds each to its member's vault, so no
		// deposit is one, and its writer to one of the member's devices: at the push's pin, or for a pin from before
		// this reader's log at the state it holds, as every other entry of the vault. A phone that started again would
		// else read what a redaction took out of its own history as gone, and ask again about what its person decided.
		row := header.Header
		source := RecordSource(row.GetSource())
		// one whose writer's right nobody here can judge is no person's word either (record_unchecked.go)
		if past != nil && past.unchecked || len(row.GetAgentId()) != 0 || row.GetAgentSource() != 0 || len(row.GetActionId()) != 0 ||
			source != RecordSourceObserved && (source != RecordSourceApprover || header.Kind() == RecordKindRedactionConfirm) {
			return nil, ErrRecordEntryRefused
		}
	}
	if recordProgramKind(header.Kind()) {
		vaultId, ok := recordOwnStreamVault(judged, writerId, header.Kind())
		if past != nil {
			vaultId, ok = logId, past.ownVault == recordPastYes
		}
		if !ok && recordProgramRunnerHeader(header) {
			_, vaultId, ok = recordProgramRunnerVault(judged, writerId)
			header.programRunner = ok
		}
		if !ok || vaultId != logId || arrival.StreamSidecarId != writerId {
			return nil, recordUnjudged(atHead, fmt.Errorf("%w: a program record outside its member's own vault stream", ErrRecordEntryRefused))
		}
	}
	verified := &RecordVerifiedHeader{Header: header, Signed: signed, SignedBytes: bytes.Clone(signedBytes)}
	if past != nil {
		verified.RightUnchecked, verified.past = past.unchecked, past
	}
	return verified, nil
}

// A refusal for a right missing now, atHead where the position itself is not judged.
func recordUnjudged(atHead bool, err error) error {
	if atHead {
		return fmt.Errorf("%w: %w", err, ErrRecordAuthNotRetained)
	}
	return err
}

// Step 3's right where a state the reader keeps judges it: that state, the position it judged and whether the state now
// stood in for one no longer kept, or the state's own refusal of the pin.
func judgeRecordRight(auth RecordAuthView, logId Id, writerId Id, policyVersion uint64, arrival *RecordEntryArrival) (RecordAuthView, uint64, bool, error) {
	atHead := false
	pushView, err := auth.At(arrival.PushPin)
	if errors.Is(err, ErrRecordAuthNotRetained) && arrival.UnretainedAtHead {
		// a position older than the reader's retention point: judged by the history the state keeps, as §16.11's
		// repo file row judges one, rather than refused at every device that started after it
		pushView, err, atHead = auth, nil, true
	}
	if err != nil {
		return nil, 0, false, err
	}
	if arrival.StreamSidecarId == writerId {
		if !pushView.Writes(logId, writerId) {
			return nil, 0, atHead, recordUnjudged(atHead, fmt.Errorf("%w: its writer writes no stream here", ErrRecordEntryRefused))
		}
		return pushView, arrival.PushPin.GetVersion(), atHead, nil
	}
	if !pushView.Writes(logId, arrival.StreamSidecarId) {
		return nil, 0, atHead, recordUnjudged(atHead, fmt.Errorf("%w: its ingester writes no stream here", ErrRecordEntryRefused))
	}
	if arrival.PushPin.GetVersion() < policyVersion {
		return nil, 0, atHead, fmt.Errorf("%w: policy_version past the ingester's pin", ErrRecordEntryRefused)
	}
	judged, err := auth.AtPosition(policyVersion)
	if errors.Is(err, ErrRecordAuthNotRetained) && arrival.UnretainedAtHead {
		judged, err, atHead = auth, nil, true
	}
	if err != nil {
		return nil, 0, false, err
	}
	if !judged.Writes(logId, writerId) && !judged.Deposits(logId, writerId) {
		return nil, 0, atHead, recordUnjudged(atHead, fmt.Errorf("%w: its writer neither writes nor deposits here at its policy_version", ErrRecordEntryRefused))
	}
	return judged, policyVersion, atHead, nil
}

// A state's refusal to judge a pin: ahead waits, and every other one refuses the entry.
func recordAuthRefusal(err error) error {
	if errors.Is(err, ErrRecordAuthAhead) || errors.Is(err, ErrRecordEntryRefused) {
		return err
	}
	return fmt.Errorf("%w: %v", ErrRecordEntryRefused, err)
}
