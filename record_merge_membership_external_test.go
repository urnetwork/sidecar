//go:build !js && !ios_extension && !sidecar_http

package sidecar_test

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Exercise the public operation with the real sealed disk store, zero Blob budget and single-row runs.
// The source has an entry in a stream and a waiting deposit. The destination already has a different leaf.
func TestRecordMergeMembershipDiskTransfer(t *testing.T) {
	ctx := t.Context()
	merge := newTestRecordMerge(t)
	writer, depositor := merge.source.device(true), merge.source.device(false)
	merge.know(writer, depositor)
	write := func(record *sidecar.SidecarRecord, text string) {
		t.Helper()
		testRecordAppend(t, record, testRecordNote(nil, text))
		if err := record.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		merge.advance(time.Second)
	}
	write(writer.open(), "filed")
	write(depositor.open(), "waiting")
	write(merge.destination.device(true).open(), "local")
	args := merge.transferArgs()
	args.Store = sidecar.RecordMergeMembershipStoreForTest(t)
	result, err := sidecar.RecordMergeVault(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	if result.Deposited != 2 || result.Filed != 2 || result.HeaderOnly != 0 || result.Refused != 0 || result.Held != 0 || result.Version == 0 || merge.standing() != 0 {
		t.Fatalf("merge returned %+v", result)
	}
	reader := merge.destination.newReader(nil, nil)
	entries := reader.sync(t, merge.destination)
	transferred := testRecordMerged(entries, merge.source.vaultId)
	if len(reader.reasons()) != 0 || len(entries) != 3 || len(transferred) != 2 ||
		testRecordMergeText(t, transferred[0]) != "filed" || testRecordMergeText(t, transferred[1]) != "waiting" {
		t.Fatal("unexpected destination contents")
	}
	again, err := sidecar.RecordMergeVault(ctx, args)
	if err != nil || again.Deposited != 0 || again.Filed != 0 || again.Version != result.Version {
		t.Fatalf("retry returned %+v, %v", again, err)
	}
}
