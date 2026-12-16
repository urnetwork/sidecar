//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"errors"
	"math"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The cap totals saturate on both an individually oversized commitment and a later row.
func TestSessionCapVaultCounterBoundary(t *testing.T) {
	id := NewId()
	log := &recordReadLog{}
	reader := &RecordReader{logs: map[Id]*recordReadLog{id: log}}
	entry := &RecordReadEntry{
		SignedBytes: []byte{1, 2, 3},
		Header:      &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindSessionBlob)}},
		BodyApart:   true, State: RecordEntryDeferred,
		Copies: []*RecordEntryCopy{{BodyVersion: 1, BodyByteCount: math.MaxUint64}},
	}
	log.ordered = []*RecordReadEntry{entry, entry}
	if size := sessionEntryByteCount(entry); size != math.MaxInt64 {
		t.Fatalf("individual size %d", size)
	}
	totals, err := sessionVaultTotals(reader, id)
	if err != nil || totals.history != math.MaxInt64 || totals.vault != math.MaxInt64 || totals.publish != nil {
		t.Fatalf("vault %d, history %d, error %v", totals.vault, totals.history, err)
	}
	log.payloadReserved = true
	if _, err := sessionVaultTotals(reader, id); !errors.Is(err, errRecordPayloadMode) {
		t.Fatalf("unbound reserved reader returned %v", err)
	}
	cause := errors.New("private scratch location")
	log.sessionTotalsWithLock = func(*RecordReader, *recordReadLog) (recordSessionTotals, error) { return recordSessionTotals{}, cause }
	_, err = sessionVaultTotals(reader, id)
	exposed := &sessionCapReadError{cause: err}
	if !errors.Is(exposed, cause) || exposed.Error() != "session caps could not read the current vault totals" {
		t.Fatalf("unexpected public error %v", exposed)
	}
}
