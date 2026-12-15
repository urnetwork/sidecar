//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"runtime"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Exercise Mirror through the enrolled record, including a cancellation
// after Sync published the rows. The statement is already in the vault.
func TestRecordAccountingEnrolledStatements(t *testing.T) {
	world := newTestRecordBodyWorld()
	vault := world.auth.logId
	host, reader, _ := testPinSession(t, vault)
	t.Cleanup(host.Close)
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	world.writerId, world.auth.writerId = reader.sidecarId, reader.sidecarId
	streams := &testInlineStreams{
		world: world, store: &testInlineStore{SidecarStore: scratchStoreOf(reader.store)}, slot: RecordSlot{SlotId: NewEvsSlotId()},
	}
	events := []*RecordAccountingEvent{
		{Kind: SidecarEventMemberAdded, MemberId: &world.auth.memberId, StatementSha256: bytes.Repeat([]byte{1}, 32)},
		{Kind: SidecarEventKeyChanged, MemberId: &world.auth.memberId, StatementSha256: bytes.Repeat([]byte{2}, 32)},
	}
	env := testRecordSealEnv(t, world.writerId, world.key, slices.Concat(testRecordSealedFixture().randoms...))
	for _, event := range events {
		kind, body, err := recordAccountingBody(event, world.auth.memberId)
		if err != nil {
			t.Fatal(err)
		}
		entry, err := RecordSeal(env, &RecordSealArgs{
			LogId: vault, Kind: kind, Source: RecordSourceObserved, TimeMillis: 1762387200000, PolicyVersion: 7, Body: body,
		})
		if err != nil {
			t.Fatal(err)
		}
		streams.notes = append(streams.notes, entry)
	}
	streams.slot.Rows = []*RecordSlotRow{streams.notes[0].SlotRow(0), streams.notes[1].SlotRow(1), streams.notes[0].SlotRow(2)}
	record.Bind(streams, func() RecordAuthView { return world.auth })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	syncs := 0
	reader.addSyncHook(func(context.Context, Id) {
		syncs++
		cancel()
	})
	accounting := record.Accounting()
	if ref, err := accounting.Mirror(ctx, events[0]); ref != nil || err != nil || ctx.Err() != context.Canceled || syncs != 1 {
		t.Fatalf("membership duplicate after publication: %v, %v, syncs %d", ref, err, syncs)
	}
	if ref, err := accounting.Mirror(t.Context(), events[1]); ref != nil || err != nil || syncs != 2 {
		t.Fatalf("key duplicate: %v, %v, syncs %d", ref, err, syncs)
	}
	if accounting.reader != reader || reader.pinSession != host.records.pinSession || reader.readLog(vault).pinIndex == nil {
		t.Fatal("accounting used another reader")
	}

	// Neither an unrelated event nor a deposit-only route can use this read.
	other := NewId()
	unrelated := *events[0]
	unrelated.MemberId = &other
	if ref, err := accounting.Mirror(t.Context(), &unrelated); ref != nil || err != nil || syncs != 2 {
		t.Fatalf("another member reached the vault: %v, %v", ref, err)
	}
	kind, body, err := recordAccountingBody(events[0], world.auth.memberId)
	if err != nil {
		t.Fatal(err)
	}
	depositor := &testRecordDepositorAuth{testRecordVaultAuth: world.auth}
	if accounting.held(t.Context(), depositor, kind, body) || syncs != 2 {
		t.Fatal("a depositor used the vault read")
	}

	// A failed refresh cannot rely on the previously visible statement.
	record.Bind(RecordStreamsUnavailable{}, nil)
	if accounting.held(t.Context(), world.auth, kind, body) || syncs != 2 {
		t.Fatal("a failed refresh reused the previous match")
	}
	record.Bind(streams, nil)
	reader.noteErased(vault, []Id{streams.notes[0].EntryId}, nil)
	if accounting.held(t.Context(), world.auth, kind, body) || syncs != 3 {
		t.Fatal("an erased entry still suppressed a mirror")
	}
}

// The old scan tested kind and inline bytes only. A fork with readable
// bytes participates. A blob-only body, a malformed row and a sealed
// envelope all lack a readable inline message.
func TestRecordAccountingStatementVisibility(t *testing.T) {
	reader := &RecordReader{logs: map[Id]*recordReadLog{}}
	vault := Id{9}
	log := reader.readLog(vault)
	statement := bytes.Repeat([]byte{5}, 32)
	body, err := proto.Marshal(&protocol.MembershipBody{Event: 2, StatementSha256: statement})
	if err != nil {
		t.Fatal(err)
	}
	row := func(kind RecordKind, data []byte) *RecordReadEntry {
		return &RecordReadEntry{
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(kind)}},
			State:  RecordEntryLive, Body: data,
		}
	}
	matches := func(id Id, event uint32, digest []byte) bool {
		return reader.holdsAccountingStatement(id, RecordKindMembership, event, digest)
	}
	large := row(RecordKindMembership, nil)
	blob := BlobOf(body)
	defer blob.Close()
	large.BodyBlob = blob
	generic := row(RecordKindMembership, nil)
	generic.BodyGeneric, generic.Sealed = true, body
	log.ordered = []*RecordReadEntry{
		row(RecordKindKey, body), row(RecordKindMembership, []byte{0xff}), large, generic,
	}
	if matches(vault, 2, statement) {
		t.Fatal("a different kind or unavailable body sufficed")
	}
	fork := row(RecordKindMembership, bytes.Clone(body))
	fork.State = RecordEntryForked
	log.ordered = append(log.ordered, fork)
	if matches(NewId(), 2, statement) || matches(vault, 1, statement) || matches(vault, 2, statement[:31]) {
		t.Fatal("a different vault, event or statement matched")
	}
	if !matches(vault, 2, statement) || !bytes.Equal(fork.Body, body) {
		t.Fatal("lost or changed an opened body on a fork")
	}
}

// Isolate the extra snapshot cost of checking one missing statement.
func TestRecordAccountingStatementWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	reader := &RecordReader{logs: map[Id]*recordReadLog{}}
	vault := Id{9}
	log := reader.readLog(vault)
	for range 4097 {
		log.ordered = append(log.ordered, &RecordReadEntry{
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindNote)}},
			Body:   make([]byte, 2048),
		})
	}
	var match bool
	statement := bytes.Repeat([]byte{3}, 32)
	growth := evsHeapGrowthWhile(t, func() {
		match = reader.holdsAccountingStatement(vault, RecordKindMembership, 1, statement)
	})
	if match || growth >= evsTestWorkingSetByteCount {
		t.Fatalf("unrelated entries matched %t and grew %d bytes", match, growth)
	}
	var control []*RecordReadEntry
	copied := evsHeapGrowthWhile(t, func() {
		control = reader.Entries(vault)
	})
	runtime.KeepAlive(control)
	runtime.KeepAlive(reader)
	if copied <= evsTestWorkingSetByteCount {
		t.Fatalf("copying the vault grew %d bytes", copied)
	}
}
