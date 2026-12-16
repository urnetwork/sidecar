//go:build !ios_extension && !sidecar_http

// support_erase.go's person's erasure of a deleted support item's record (QD-1761; AN-48; DESIGN-COMPUTE §28.12;
// RECORD.md section 8) on sidecartest's streams: the item's kind-30 entries, its sent message joined by client_ref to
// their acknowledgment, erased to done in the vault while another item's stay; an item not deleted, an unconfirmed
// call and a harness's descendant refused with nothing erased; a deleted event in the vault standing for another
// device's Delete; a Team's row kept in the team record and said so; and an erasure whose ERASE answer was lost
// waiting in the eraser's journal and done once a restarted device resumes it. External, on record_writer_test.go's and
// record_team_test.go's worlds. Synthetic values only.

package sidecar_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A client_ref of the test's, its 16 bytes all fill.
func testSupportEraseClientRef(fill byte) []byte {
	return bytes.Repeat([]byte{fill}, 16)
}

// A message as it left, before the service named its item.
func testSupportEraseSent(clientRef []byte, text string) *sidecar.RecordDraft {
	return &sidecar.RecordDraft{Kind: sidecar.RecordKindSupportMessage, Source: sidecar.RecordSourceApprover, NoSession: true, Body: &protocol.SupportMessageBody{
		Direction: 1, Product: sidecar.SupportProductUrnetwork, Type: 1, Tier: 1, ClientRef: clientRef, Text: text, DisclosureVersion: 2,
	}}
}

// An event of entry received: an acknowledgment where clientRef names the message, type 1 submitted, 4 note or 9
// deleted.
func testSupportEraseReceived(entry string, seq uint32, eventType uint32, clientRef []byte, text string) *sidecar.RecordDraft {
	return &sidecar.RecordDraft{Kind: sidecar.RecordKindSupportMessage, Source: sidecar.RecordSourceObserved, NoSession: true, Body: &protocol.SupportMessageBody{
		Direction: 2, Product: sidecar.SupportProductUrnetwork, Entry: entry, Seq: seq, Type: eventType, ClientRef: clientRef, Text: text,
	}}
}

// The vault's entry of draft, appended by record.
func testSupportEraseAppend(t *testing.T, record *sidecar.SidecarRecord, vaultId sidecar.Id, draft *sidecar.RecordDraft) sidecar.Id {
	t.Helper()
	for _, ref := range testRecordAppendAll(t, record, draft) {
		if ref.LogId == vaultId {
			return ref.EntryId
		}
	}
	t.Fatal("no vault entry of the draft")
	return sidecar.Id{}
}

// An eraser over record and a support store of its own.
func newTestSupportEraser(t *testing.T, record *sidecar.SidecarRecord, store sidecar.SidecarStore, clock sidecar.Clock) *sidecar.SupportRecordEraser {
	t.Helper()
	eraser, err := sidecar.NewSupportRecordEraser(&sidecar.SupportRecordEraserArgs{
		Record: func() (*sidecar.SidecarRecord, error) { return record, nil },
		Store:  func() (sidecar.SidecarStore, error) { return store, nil },
		Clock:  clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return eraser
}

// A support store, as the support client's directory.
func newTestSupportEraseStore(t *testing.T) sidecar.SidecarStore {
	t.Helper()
	store, err := sidecartest.NewFakeStore().Root().Directory("support", "support")
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// Whether every one of entryIds reads erased by reader, and none of liveIds does.
func testSupportEraseReads(t *testing.T, reader *sidecar.RecordReader, logId sidecar.Id, entryIds []sidecar.Id, liveIds []sidecar.Id) {
	t.Helper()
	for _, entryId := range entryIds {
		if !reader.Erased(logId, entryId) {
			t.Errorf("entry %s reads live", entryId)
		}
	}
	for _, entryId := range liveIds {
		if reader.Erased(logId, entryId) {
			t.Errorf("entry %s of another item reads erased", entryId)
		}
	}
}

// The item's kind-30 entries, its first message joined by client_ref to its acknowledgment, a follow-up and a reply,
// are erased to done once the item is deleted, a person's erasure with its erasure entry; another item's stay; the
// refusals before it erase nothing; a second call finds nothing left; and a deleted event in the vault stands for a
// Delete on another device.
func TestSupportEraseRecordErasesADeletedItemsEntries(t *testing.T) {
	ctx := t.Context()
	world := newTestRecordWorld(t)
	eraserDevice, _ := world.eraserDevice()
	other := world.device(true)
	record := eraserDevice.open()
	otherRecord := other.open()
	vaultId := world.vaultId
	first := testSupportEraseClientRef(0x11)
	followUp := testSupportEraseClientRef(0x12)
	elsewhere := testSupportEraseClientRef(0x21)
	itemIds := []sidecar.Id{
		testSupportEraseAppend(t, record, vaultId, testSupportEraseSent(first, "the VPN drops after sleep")),
		testSupportEraseAppend(t, record, vaultId, testSupportEraseReceived("100171", 1, 1, first, "")),
		testSupportEraseAppend(t, record, vaultId, testSupportEraseReceived("100171", 2, 4, nil, "Thanks: we are looking at it.")),
	}
	followUpDraft := testSupportEraseSent(followUp, "it happened again")
	followUpDraft.Body.(*protocol.SupportMessageBody).Entry = "100171"
	followUpDraft.Body.(*protocol.SupportMessageBody).Type = 5
	itemIds = append(itemIds, testSupportEraseAppend(t, record, vaultId, followUpDraft))
	liveIds := []sidecar.Id{
		testSupportEraseAppend(t, record, vaultId, testSupportEraseSent(elsewhere, "the bridge drops")),
		testSupportEraseAppend(t, record, vaultId, testSupportEraseReceived("100172", 1, 1, elsewhere, "")),
	}
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	store := newTestSupportEraseStore(t)
	eraser := newTestSupportEraser(t, record, store, world.clock)

	// not yet deleted, unconfirmed, under a harness, or no entry: each refused, nothing erased
	if _, err := eraser.Erase(ctx, &sidecar.SupportEraseRecordArgs{Entry: "100171", Confirmed: true}); !errors.Is(err, sidecar.ErrSupportEraseNotDeleted) {
		t.Fatalf("an item not deleted: %v", err)
	}
	if err := eraser.NoteDeleted("100171"); err != nil {
		t.Fatal(err)
	}
	for _, args := range []*sidecar.SupportEraseRecordArgs{
		{Entry: "100171"},
		{Entry: "100171", Confirmed: true, HarnessAncestor: true},
	} {
		if _, err := eraser.Erase(ctx, args); !errors.Is(err, sidecar.ErrRecordEraseUnconfirmed) {
			t.Fatalf("%+v: %v", args, err)
		}
	}
	var refusal *sidecar.SupportRefusalError
	if _, err := eraser.Erase(ctx, &sidecar.SupportEraseRecordArgs{Entry: "not an entry", Confirmed: true}); !errors.As(err, &refusal) {
		t.Fatalf("a malformed entry: %v", err)
	}
	testSupportEraseReads(t, record.Reader(), vaultId, nil, append(append([]sidecar.Id{}, itemIds...), liveIds...))

	erasure, err := eraser.Erase(ctx, &sidecar.SupportEraseRecordArgs{Entry: "100171", Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	if erasure.State != sidecar.SupportEraseStateDone || erasure.Entry != "100171" || erasure.EntryCount != 4 || erasure.ErasedCount != 4 ||
		erasure.LogId != vaultId || erasure.TeamKeepsRow || erasure.UnreadCount != 0 || erasure.Error != "" {
		t.Fatalf("the erasure answered %+v", erasure)
	}
	testSupportEraseReads(t, record.Reader(), vaultId, itemIds, liveIds)
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	bodies := testEraseBodies(t, testEraseStored(world, eraserDevice.sidecarId))
	if len(bodies) != 1 || bodies[0].GetReason() != uint32(sidecar.RecordErasureReasonPerson) || len(bodies[0].GetEntryIds()) != 4 {
		t.Fatalf("the erasure entries: %v", bodies)
	}
	// another device of the person reads the same at its next sync
	if err := otherRecord.Reader().Sync(ctx, vaultId); err != nil {
		t.Fatal(err)
	}
	testSupportEraseReads(t, otherRecord.Reader(), vaultId, itemIds, liveIds)

	progress, err := eraser.Progress(ctx, erasure.ErasureId)
	if err != nil || progress.State != sidecar.SupportEraseStateDone || progress.ErasedCount != 4 {
		t.Fatalf("the progress: %+v, %v", progress, err)
	}
	if _, err := eraser.Progress(ctx, sidecar.NewId()); !errors.Is(err, sidecar.ErrSupportEraseUnknown) {
		t.Fatalf("an erasure never begun: %v", err)
	}
	again, err := eraser.Erase(ctx, &sidecar.SupportEraseRecordArgs{Entry: "100171", Confirmed: true})
	if err != nil || again.State != sidecar.SupportEraseStateDone || again.EntryCount != 0 {
		t.Fatalf("erasing the item again: %+v, %v", again, err)
	}

	// deleted on another device: the service's deleted event in the vault stands for this device's mark
	deletedElsewhere := []sidecar.Id{
		testSupportEraseAppend(t, record, vaultId, testSupportEraseReceived("100173", 1, 4, nil, "A reply.")),
		testSupportEraseAppend(t, record, vaultId, testSupportEraseReceived("100173", 2, 9, nil, "")),
	}
	erasure, err = eraser.Erase(ctx, &sidecar.SupportEraseRecordArgs{Entry: "100173", Confirmed: true})
	if err != nil || erasure.State != sidecar.SupportEraseStateDone || erasure.EntryCount != 2 {
		t.Fatalf("an item deleted on another device: %+v, %v", erasure, err)
	}
	testSupportEraseReads(t, record.Reader(), vaultId, deletedElsewhere, liveIds)
}

// In a Team the person's erasure reaches their vault alone: the answer says the team record keeps its row, and the
// team record's deposit of the item's projection still opens.
func TestSupportEraseRecordInATeamKeepsTheTeamsRow(t *testing.T) {
	ctx := t.Context()
	world := newTestTeamWorld(t)
	device, _ := world.eraserDevice()
	team := world.fixture.Repos[world.teamRecordId]
	team.Depositors = append(team.Depositors, device.sidecarId)
	if err := world.streams.Grant(world.teamRecordId, device.sidecarId, sidecartest.RecordStreamsScope{Deposit: true}); err != nil {
		t.Fatal(err)
	}
	world.publish()
	admin := world.adminDevice()
	record := device.open()
	vaultId := world.vaultId
	acknowledged := testSupportEraseAppend(t, record, vaultId, testSupportEraseReceived("100171", 1, 1, testSupportEraseClientRef(0x31), ""))
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	eraser := newTestSupportEraser(t, record, newTestSupportEraseStore(t), world.clock)
	if err := eraser.NoteDeleted("100171"); err != nil {
		t.Fatal(err)
	}
	erasure, err := eraser.Erase(ctx, &sidecar.SupportEraseRecordArgs{Entry: "100171", Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	if erasure.State != sidecar.SupportEraseStateDone || !erasure.TeamKeepsRow || erasure.EntryCount != 1 || erasure.LogId != vaultId {
		t.Fatalf("the Team's erasure answered %+v", erasure)
	}
	testSupportEraseReads(t, record.Reader(), vaultId, []sidecar.Id{acknowledged}, nil)
	rows := 0
	for _, deposited := range world.teamDeposits(device.sidecarId, admin.sidecarId) {
		if deposited.header.Kind() == sidecar.RecordKindSupportMessage && deposited.body != nil {
			rows += 1
		}
	}
	if rows != 1 {
		t.Fatalf("the team record holds %d rows of the item", rows)
	}
}

// An erasure whose ERASE committed and whose answer was lost waits, journaled; the device restarts, its eraser resumes
// the erasure, and Progress then reads done on the new process.
func TestSupportEraseRecordResumesAfterARestart(t *testing.T) {
	ctx := t.Context()
	world := newTestRecordWorld(t)
	device, tap := world.eraserDevice()
	record := device.open()
	vaultId := world.vaultId
	clientRef := testSupportEraseClientRef(0x41)
	itemIds := []sidecar.Id{
		testSupportEraseAppend(t, record, vaultId, testSupportEraseSent(clientRef, "the daemon restarts")),
		testSupportEraseAppend(t, record, vaultId, testSupportEraseReceived("100171", 1, 1, clientRef, "")),
	}
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	store := newTestSupportEraseStore(t)
	eraser := newTestSupportEraser(t, record, store, world.clock)
	if err := eraser.NoteDeleted("100171"); err != nil {
		t.Fatal(err)
	}
	tap.set(false, true)
	erasure, err := eraser.Erase(ctx, &sidecar.SupportEraseRecordArgs{Entry: "100171", Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	if erasure.State != sidecar.SupportEraseStateWaiting || erasure.Step == "" || erasure.NextTryMillis == 0 || erasure.Error == "" || erasure.EntryCount != 2 {
		t.Fatalf("the erasure whose answer was lost answered %+v", erasure)
	}

	restarted := device.open()
	resumed := newTestSupportEraser(t, restarted, store, world.clock)
	waiting, err := resumed.Progress(ctx, erasure.ErasureId)
	if err != nil || waiting.State != sidecar.SupportEraseStateWaiting || waiting.Step == "" {
		t.Fatalf("the progress before the resume: %+v, %v", waiting, err)
	}
	if err := restarted.Eraser().Resume(ctx); err != nil {
		t.Fatal(err)
	}
	done, err := resumed.Progress(ctx, erasure.ErasureId)
	if err != nil || done.State != sidecar.SupportEraseStateDone || done.ErasedCount != 2 || done.Error != "" {
		t.Fatalf("the progress after the resume: %+v, %v", done, err)
	}
	testSupportEraseReads(t, restarted.Reader(), vaultId, itemIds, nil)
	// the answer as the apps read it
	encoded, err := json.Marshal(done)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"erasure_id":`, `"state":"done"`, `"entry_count":2`, `"erased_count":2`, `"team_keeps_row":false`} {
		if !bytes.Contains(encoded, []byte(field)) {
			t.Errorf("the answer lacks %s: %s", field, encoded)
		}
	}
}
