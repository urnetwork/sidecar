//go:build !sidecar_http && !ios_extension

// Session text that is not in the source vault when a second device's sessions are merged: what the device itself holds
// back at a cap goes along, and the rest is named, so that no comparing pass answers 0 and 0 while text is only at home.
// External, as record_merge_test.go.

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The driver as a writer of the source vault, a store of its own under its record, which the merge is then given.
func (self *testRecordMerge) driverAtHome() *testRecordDevice {
	self.t.Helper()
	home := self.driver.in(self.source)
	home.files, home.spool, home.settings = sidecartest.NewFakeStore(), newTestRecordSpool(), sidecar.DefaultSidecarSettings().Record
	store, err := home.files.Root().Directory("record", "record")
	if err != nil {
		self.t.Fatal(err)
	}
	home.store, self.sourceRecord = store, store
	home.tap = &testRecordStreamsTap{RecordStreams: self.source.streams.For(home.sidecarId)}
	repo := self.source.fixture.Repos[self.source.vaultId]
	repo.Writers = append(repo.Writers, home.sidecarId)
	repo.Consented = append(repo.Consented, home.sidecarId)
	if err := self.source.streams.Grant(self.source.vaultId, home.sidecarId, sidecartest.RecordStreamsScope{Read: true, Write: true, Deposit: true}); err != nil {
		self.t.Fatal(err)
	}
	self.source.publish()
	return home
}

// Files drafts in the source as device does at a cap: their headers go, and their bodies stay with it.
func (self *testRecordMerge) holdBack(device *testRecordDevice, drafts ...*sidecar.RecordDraft) *sidecar.SidecarRecord {
	self.t.Helper()
	record := device.open()
	record.SetBodyHold(func(sidecar.Id) bool { return true })
	for _, draft := range drafts {
		testRecordAppend(self.t, record, draft)
	}
	if err := record.Flush(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	if held, err := record.HeldBodies(self.source.vaultId); err != nil || len(held) != len(drafts) {
		self.t.Fatalf("%d bodies held back of %d, %v", len(held), len(drafts), err)
	}
	return record
}

// Whether result leaves behind one entry of each of writers and nothing else.
func testRecordMergeBehind(result *sidecar.RecordVaultMergeResult, writers ...*testRecordDevice) bool {
	writerIds := []sidecar.Id{}
	for _, writer := range writers {
		writerIds = append(writerIds, writer.sidecarId)
	}
	slices.SortFunc(writerIds, sidecar.Id.Cmp)
	return slices.EqualFunc(result.Behind, writerIds, func(behind *sidecar.RecordMergeBehind, writerId sidecar.Id) bool {
		return behind.WriterSidecarId == writerId && behind.EntryCount == 1
	})
}

// The text that this device holds back goes over with its entries, a small one from its document and a large one from
// its file. A merge that isn't given the record's directory names them instead.
func TestVaultMergeTakesTheTextThisDeviceHoldsBack(t *testing.T) {
	merge := newTestRecordMerge(t)
	merge.vouch()
	home := merge.driverAtHome()
	runId := sidecar.NewId()
	large := bytes.Repeat([]byte("a piece "), 256*1024)
	partSha256 := sha256.Sum256(large)
	merge.holdBack(home, testSessionDraft(&runId, "held back"), &sidecar.RecordDraft{
		Kind: sidecar.RecordKindSessionBlob, Source: sidecar.RecordSourceObserved, RunId: &runId,
		Body:        &protocol.SessionBlobBody{PartSha256: partSha256[:], Index: 0, Count: 1},
		BodyContent: sidecar.BlobOf(large),
	})
	record := merge.sourceRecord
	merge.sourceRecord = nil
	if result, err := merge.leaveBehind(true); err != nil || result.Missing != 0 || len(result.Behind) != 1 || result.Behind[0].EntryCount != 2 {
		t.Fatalf("without the record's directory: %+v, %v", result, err)
	}
	merge.sourceRecord = record
	if result, err := merge.leaveBehind(true); err != nil || result.Missing != 2 || len(result.Behind) != 0 {
		t.Fatalf("before the merge: %+v, %v", result, err)
	}
	if result, err := merge.leaveBehind(false); err != nil || result.Filed != 2 || result.HeaderOnly != 0 || len(result.Behind) != 0 {
		t.Fatalf("the merge did %+v, %v", result, err)
	}
	if result, err := merge.leaveBehind(true); err != nil || result.Missing != 0 || result.Held != 2 || len(result.Behind) != 0 {
		t.Fatalf("after the merge: %+v, %v", result, err)
	}
	reader := merge.destination.newReader(nil, nil)
	merged := testRecordMerged(reader.sync(t, merge.destination), merge.source.vaultId)
	if !slices.Equal(testSessionStates(merged), []sidecar.RecordEntryState{sidecar.RecordEntryLive, sidecar.RecordEntryLive}) {
		t.Fatalf("the merged entries read %v", testSessionStates(merged))
	}
	for _, entry := range merged {
		if entry.BodyInvalid || entry.BodySource() == nil {
			t.Errorf("entry %d came without its text", entry.Header.Header.GetSeq())
		}
	}
	if reasons := reader.reasons(); len(reasons) != 0 {
		t.Errorf("alarms %v", reasons)
	}
}

// A held body that is damaged on the disk leaves its entry behind, named, and the rest goes over.
func TestVaultMergeNamesADamagedHeldBody(t *testing.T) {
	merge := newTestRecordMerge(t)
	merge.vouch()
	home := merge.driverAtHome()
	runId := sidecar.NewId()
	merge.holdBack(home, testSessionDraft(&runId, "damaged"), testSessionDraft(&runId, "whole"))
	files, err := home.store.List("bodies/")
	if err != nil || len(files) != 2 {
		t.Fatalf("%d held bodies, %v", len(files), err)
	}
	writer, err := home.store.Create(files[0].Name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	if result, err := merge.leaveBehind(false); err != nil || result.Filed != 1 || result.HeaderOnly != 0 || !testRecordMergeBehind(result, home) {
		t.Fatalf("the merge did %+v, %v", result, err)
	}
	if result, err := merge.leaveBehind(true); err != nil || result.Missing+len(result.Behind) == 0 {
		t.Fatalf("the comparing pass says %+v, %v", result, err)
	}
}

// Text that another device holds back and text that this device can't read stay behind, named by their writers, at every
// comparing pass. Text that was dropped for good holds up nothing: its header goes.
func TestVaultMergeNamesTheTextItCannotTake(t *testing.T) {
	merge := newTestRecordMerge(t)
	source := merge.source
	holder, dropper, newer := source.device(true), source.device(true), source.device(true)
	merge.know(holder, dropper, newer)
	merge.vouch()
	runId, droppedRunId := sidecar.NewId(), sidecar.NewId()
	merge.holdBack(holder, testSessionDraft(&runId, "with its writer"))
	record := merge.holdBack(dropper, testSessionDraft(&droppedRunId, "dropped"))
	if dropped, err := record.DropHeldBodies(source.vaultId, []uint64{1}); err != nil || len(dropped) != 1 {
		t.Fatalf("dropped %v, %v", dropped, err)
	}
	gap, err := sidecar.RecordCoverageGap(sidecar.RecordCoverageGapSpoolDrop, 1)
	if err != nil {
		t.Fatal(err)
	}
	testRecordAppend(t, record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindCoverage, Source: sidecar.RecordSourceObserved, RunId: &droppedRunId,
		Body: &protocol.Coverage{RunId: droppedRunId.Bytes(), Sources: []string{sidecar.RecordCoverageSourceHarness}, Gaps: []string{gap},
			BodiesDropped: []*protocol.SeqRange{{First: 1, Last: 1}}},
	})
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	pastItsCap := testDirectoryReaderRequest()
	pastItsCap.Reason = strings.Repeat("r", sidecar.DirectoryReasonByteCount+1)
	newer.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{
		newer.handChain().sealBody(sidecar.RecordKindRequest, testDirectoryReaderMarshal(t, pastItsCap)),
	}, nil)

	if result, err := merge.leaveBehind(true); err != nil || result.Missing != 2 || !testRecordMergeBehind(result, holder, newer) {
		t.Fatalf("before the merge: %+v, %v", result, err)
	}
	if result, err := merge.leaveBehind(false); err != nil || result.Filed != 2 || result.HeaderOnly != 1 || !testRecordMergeBehind(result, holder, newer) {
		t.Fatalf("the merge did %+v, %v", result, err)
	}
	if result, err := merge.leaveBehind(true); err != nil || result.Missing != 0 || result.Held != 2 || !testRecordMergeBehind(result, holder, newer) {
		t.Fatalf("after the merge: %+v, %v", result, err)
	}
}

// A run whose filing refused something leaves the stream open, and the next one closes it.
func TestVaultMergeThatRefusedAnEntryClosesNothing(t *testing.T) {
	merge := newTestRecordMerge(t)
	writer := merge.source.device(true)
	merge.know(writer)
	merge.notes(writer, "one")
	merge.depositForeign()
	if _, err := merge.run(nil); err == nil || errors.Is(err, sidecar.ErrStorageMergeRefused) {
		t.Fatalf("a run whose filing refused an entry: %v", err)
	}
	if head := merge.head(); head == nil || head.Moved != nil {
		t.Fatalf("the stream after it: %+v", head)
	}
	if result, err := merge.run(nil); err != nil || result.Refused != 0 || result.Version == 0 {
		t.Fatalf("the next run did %+v, %v", result, err)
	}
	if head := merge.head(); head == nil || head.Moved == nil {
		t.Fatalf("the stream after the next run: %+v", head)
	}
}
