//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Keep the same occurrences and read order as the original export, independently of the decoded run's node order
// and the last occurrence of each blob in the view.
func TestSessionPiExportIds(t *testing.T) {
	storage, log := testSessionHoldStorage()
	reader := storage.record.reader
	run, other := Id{1}, Id{2}
	args := &RecordExportArgs{
		LogId: log.logId, RunId: &run, Kinds: []RecordKind{RecordKindSessionEntry, RecordKindSessionBlob},
		Bodies: true, Format: RecordExportFormatPi, Confirmed: true,
	}
	add := func(id byte, kind RecordKind, runId Id, state RecordEntryState) *RecordReadEntry {
		entry := &RecordReadEntry{
			LogId: log.logId, EntryId: Id{id}, State: state,
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{RunId: runId.Bytes(), Kind: uint32(kind)}},
		}
		log.ordered = append(log.ordered, entry)
		return entry
	}
	add(1, RecordKindSessionEntry, other, RecordEntryLive)
	add(2, RecordKindModelCall, run, RecordEntryLive)
	add(3, RecordKindSessionEntry, run, RecordEntryLive).Header.Header.TimeMillis = -1
	add(4, RecordKindSessionBlob, run, RecordEntryLive).Header.Header.RunId = run[:1]
	first := add(5, RecordKindSessionBlob, run, RecordEntryDeferred)
	add(6, RecordKindSessionEntry, run, RecordEntryErased)
	add(7, RecordKindSessionBlob, run, RecordEntryExpired)
	add(5, RecordKindSessionBlob, run, RecordEntryForked)
	add(8, RecordKindSessionEntry, run, RecordEntryLive).BodyInvalid = true
	var want []Id
	for _, entry := range reader.Entries(log.logId) {
		if args.takes(entry) {
			want = append(want, entry.EntryId)
		}
	}
	ids, err := reader.sessionPiExportIds(args)
	if err != nil {
		t.Fatal(err)
	}
	first.EntryId = Id{9}
	add(10, RecordKindSessionEntry, run, RecordEntryLive)
	if !slices.Equal(ids, want) || !slices.Equal(ids, []Id{{5}, {6}, {7}, {5}, {8}}) {
		t.Fatalf("receipt IDs changed after selection, got %v, want %v", ids, want)
	}
	log.payloadReserved = true
	if got, err := reader.sessionPiExportIds(args); !errors.Is(err, errRecordPayloadMode) || got != nil {
		t.Fatalf("took IDs from a reserved log, got %v, %v", got, err)
	}
	args.LogId = NewId()
	if got, err := reader.sessionPiExportIds(args); err != nil || len(got) != 0 {
		t.Fatalf("missing log returned %v, %v", got, err)
	}
}

type testSessionPiReceiptAuth struct {
	RecordAuthView
}

func (self *testSessionPiReceiptAuth) Deposits(logId Id, sidecarId Id) bool {
	return true
}

func (self *testSessionPiReceiptAuth) ReceiptOnly(logId Id, sidecarId Id) bool {
	return true
}

// The disclosure path still rechecks authorization without asking for receipt IDs. An empty receipt-only selection
// does no deposit. A refused deposit still stops the export.
func TestSessionPiExportReceiptOrder(t *testing.T) {
	storage, log := testSessionHoldStorage()
	record := storage.record
	export := &RecordExport{record: record}
	auth := &testSessionPiReceiptAuth{RecordAuthView: record.writer.auth()}
	checks := 0
	record.writer.authFunc = func() RecordAuthView {
		checks++
		if checks == 1 {
			return RecordAuthUnavailable{}
		}
		return auth
	}
	args := &RecordExportArgs{LogId: log.logId, Format: RecordExportFormatPi, Bodies: true, Confirmed: true}
	only, err := export.recordExportIds(t.Context(), args, 1, func(index int) Id {
		t.Fatal("disclosure requested receipt IDs")
		return Id{}
	})
	if only || !errors.Is(err, ErrRecordDisclosureNoRecord) || checks != 2 {
		t.Fatalf("disclosure recheck returned %v, %v after %d lookups", only, err, checks)
	}
	if only, err := export.recordExport(t.Context(), args, nil); !only || err != nil || checks != 3 {
		t.Fatalf("empty selection returned %v, %v after %d lookups", only, err, checks)
	}
	// A missing repo is rejected before the receipt code touches storage.
	record.receipts = &RecordReceipts{}
	args.LogId = Id{}
	var order []int
	only, err = export.recordExportIds(t.Context(), args, 3, func(index int) Id {
		if checks != 4 {
			t.Fatal("receipt IDs requested before authorization")
		}
		order = append(order, index)
		return Id{byte(index + 1)}
	})
	if !only || !errors.Is(err, ErrRecordReceiptInvalid) || !slices.Equal(order, []int{0, 1, 2}) {
		t.Fatalf("receipt error or order changed, got %v, %v, %v", only, err, order)
	}
}
