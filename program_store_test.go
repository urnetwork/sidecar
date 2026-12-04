//go:build !ios_extension && !sidecar_http

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

func testOpenProgramStore(t *testing.T, record *sidecar.SidecarRecord) *sidecar.ProgramStore {
	t.Helper()
	store, err := sidecar.NewProgramStore(record, nil)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func testVaultProgram() *sidecar.Program {
	return &sidecar.Program{
		Id: sidecar.NewId(), Kind: sidecar.ProgramKindPrompt, Name: "Example", Entry: "entry", Trusted: true,
		Agents: []sidecar.ProgramAgent{{Spec: sidecar.HarnessAgentSpec{
			Name: "entry", Model: "example-model", Profile: sidecar.HarnessProfileLocal,
			Instructions: "  Review an example.\n",
		}, Role: "Reviewer"}},
	}
}

func testPutVaultProgram(t *testing.T, store *sidecar.ProgramStore, program *sidecar.Program, replaces *sidecar.Id,
	source sidecar.RecordSource) *sidecar.RecordEntryRef {
	t.Helper()
	ref, err := store.Put(t.Context(), &sidecar.ProgramPutArgs{
		Program: program, Replaces: replaces, Source: source, Confirmed: source == sidecar.RecordSourceApprover,
	})
	if err != nil || ref.Spooled || ref.EntryId == (sidecar.Id{}) {
		t.Fatalf("write program: %+v, %v", ref, err)
	}
	return ref
}

func TestProgramStoreVersionsNewestHolds(t *testing.T) {
	world := newTestRecordWorld(t)
	first, second := world.device(true), world.device(true)
	firstRecord, secondRecord := first.open(), second.open()
	firstStore, secondStore := testOpenProgramStore(t, firstRecord), testOpenProgramStore(t, secondRecord)
	initial := testVaultProgram()
	initialRef := testPutVaultProgram(t, firstStore, initial, nil, sidecar.RecordSourceObserved)
	if err := firstRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(time.Second)
	left, right := *initial, *initial
	left.Name, right.Name = "First device's version", "Second device's version"
	leftRef := testPutVaultProgram(t, firstStore, &left, &initialRef.EntryId, sidecar.RecordSourceApprover)
	if err := firstRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(time.Second)
	rightRef := testPutVaultProgram(t, secondStore, &right, &initialRef.EntryId, sidecar.RecordSourceApprover)
	if err := secondRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if leftRef.Seq <= rightRef.Seq {
		t.Fatal("the older push must have the larger sequence to test cross-writer ordering")
	}
	version, err := firstStore.Get(t.Context(), initial.Id)
	if err != nil || version.EntryId != rightRef.EntryId || version.Program.Name != right.Name ||
		version.Replaces == nil || *version.Replaces != initialRef.EntryId ||
		version.Program.Agents[0].Spec.Instructions != initial.Agents[0].Spec.Instructions {
		t.Fatalf("newest version: %+v, %v", version, err)
	}
	entries, _ := firstRecord.Reader().EntriesOfKinds(world.vaultId, 0, sidecar.RecordKindProgram)
	if len(entries) != 3 {
		t.Errorf("history keeps %d of 3 versions", len(entries))
	}
	for _, entry := range entries {
		content := entry.Header.Header.GetContent()
		if entry.EntryId == initialRef.EntryId {
			if len(content) != 0 {
				t.Error("the first version names a predecessor")
			}
		} else if len(content) != 1 || !bytes.Equal(content[0].GetRepoId(), world.vaultId[:]) ||
			!bytes.Equal(content[0].GetObjectId(), initialRef.EntryId[:]) ||
			!bytes.Equal(content[0].GetCommitment(), initialRef.Commitment[:]) {
			t.Errorf("the successor's signed content ref does not bind the predecessor: %v", content)
		}
	}
	current, err := firstStore.List(t.Context())
	if err != nil || len(current) != 1 || current[0].EntryId != rightRef.EntryId {
		t.Fatalf("list: %+v, %v", current, err)
	}
}

func TestProgramStoreSourceApproverForPersonsActs(t *testing.T) {
	world := newTestRecordWorld(t)
	record := world.device(true).open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	program.Name = ""
	first, err := store.Put(t.Context(), &sidecar.ProgramPutArgs{
		Program: program, Source: sidecar.RecordSourceObserved, FirstPrompt: "A first prompt\nExtra context",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	observed, err := store.Get(t.Context(), program.Id)
	if err != nil || observed.Source != sidecar.RecordSourceObserved || observed.Program.Name != "A first prompt" {
		t.Fatalf("observed first version: %+v, %v", observed, err)
	}
	favorite := *observed.Program
	favorite.Favorite = true
	for _, source := range []sidecar.RecordSource{sidecar.RecordSourceObserved, sidecar.RecordSourceApprover} {
		if _, err := store.Put(t.Context(), &sidecar.ProgramPutArgs{
			Program: &favorite, Replaces: &first.EntryId, Source: source,
		}); !errors.Is(err, sidecar.ErrProgramConfirmationRequired) {
			t.Errorf("person's act without confirmation on %s: %v", source, err)
		}
	}
	ref := testPutVaultProgram(t, store, &favorite, &first.EntryId, sidecar.RecordSourceApprover)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	saved, err := store.Get(t.Context(), program.Id)
	if err != nil || saved.Source != sidecar.RecordSourceApprover || !saved.Program.Favorite || saved.EntryId != ref.EntryId {
		t.Fatalf("saved favorite: %+v, %v", saved, err)
	}
	entries, _ := record.Reader().EntriesOfKinds(world.vaultId, 0, sidecar.RecordKindProgram)
	if len(entries) != 2 || len(entries[0].Header.Header.GetRunId()) != 0 || len(entries[1].Header.Header.GetRunId()) != 0 {
		t.Errorf("expected two versions with no run binding: %v", entries)
	}
}

func TestProgramStoreChecksQueuedPredecessors(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	writer, otherView := testOpenProgramStore(t, record), testOpenProgramStore(t, record)
	program := testVaultProgram()
	initial := testPutVaultProgram(t, writer, program, nil, sidecar.RecordSourceObserved)
	duplicate := *program
	duplicate.Trusted = false
	for _, put := range []*sidecar.ProgramPutArgs{
		{Program: &duplicate, Source: sidecar.RecordSourceObserved},
		{Program: &duplicate, Source: sidecar.RecordSourceApprover, Confirmed: true},
		{Program: testVaultProgram(), Replaces: &initial.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true},
	} {
		if _, err := otherView.Put(t.Context(), put); !errors.Is(err, sidecar.ErrProgramVersionConflict) {
			t.Errorf("conflicting queued version: %v", err)
		}
	}
	changedKind := *program
	changedKind.Kind = sidecar.ProgramKindImported
	if _, err := otherView.Put(t.Context(), &sidecar.ProgramPutArgs{
		Program: &changedKind, Replaces: &initial.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true,
	}); !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Errorf("predecessor of a different kind: %v", err)
	}
	favorite := *program
	favorite.Favorite = true
	device.tap.setDown(true)
	approved := testPutVaultProgram(t, otherView, &favorite, &initial.EntryId, sidecar.RecordSourceApprover)
	if _, err := writer.Put(t.Context(), &sidecar.ProgramPutArgs{
		Program: &duplicate, Source: sidecar.RecordSourceObserved,
	}); !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Errorf("observation after a queued confirmed edit: %v", err)
	}
	device.tap.setDown(false)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{approved}); err != nil {
		t.Fatal(err)
	}
	version, err := writer.Get(t.Context(), program.Id)
	if err != nil || version.EntryId != approved.EntryId || !version.Program.Favorite || !version.Program.Trusted {
		t.Fatalf("ordered queued successor: %+v, %v", version, err)
	}
}

func TestProgramStoreWaitsForDirectJournalBeforeAcceptingRoot(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	device.setLocked(true)
	if _, err := store.Put(t.Context(), &sidecar.ProgramPutArgs{
		Program: program, Source: sidecar.RecordSourceObserved,
	}); !errors.Is(err, sidecar.ErrProgramJournalUnavailable) {
		t.Errorf("program root without a direct journal: %v", err)
	}
	if len(device.spool.waiting) != 0 {
		t.Fatal("an unidentified program version entered the spool")
	}
	device.setLocked(false)
	if err := record.DrainSpool(t.Context()); err != nil {
		t.Fatal(err)
	}
	ref := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{ref}); err != nil {
		t.Fatal(err)
	}
	saved, err := store.Get(t.Context(), program.Id)
	if err != nil || saved.EntryId != ref.EntryId {
		t.Errorf("program root did not recover after unlock: %+v, %v", saved, err)
	}
}

func TestProgramStoreRefusesAnOfflineRootAfterReopen(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	program := testVaultProgram()
	first := testPutVaultProgram(t, testOpenProgramStore(t, record), program, nil, sidecar.RecordSourceObserved)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{first}); err != nil {
		t.Fatal(err)
	}
	// The reconciled writer can journal, but the fresh reader has not seen the acknowledged entry.
	reopened := device.open()
	store := testOpenProgramStore(t, reopened)
	repeated := *program
	repeated.Trusted = false
	put := &sidecar.ProgramPutArgs{Program: &repeated, Source: sidecar.RecordSourceObserved}
	device.tap.setDown(true)
	if ref, err := store.Put(t.Context(), put); ref != nil || !errors.Is(err, sidecar.ErrProgramVaultUnavailable) ||
		!errors.Is(err, errTestRecordEvsDown) {
		t.Errorf("reopened offline root: %+v, %v", ref, err)
	}
	device.tap.setDown(false)
	if ref, err := store.Put(t.Context(), put); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Errorf("reopened online duplicate: %+v, %v", ref, err)
	}
	if version, err := store.Get(t.Context(), program.Id); err != nil || version.EntryId != first.EntryId || !version.Program.Trusted {
		t.Errorf("replay changed the acknowledged definition: %+v, %v", version, err)
	}
}

func TestProgramStoreRefusesARootWhileHistoryAwaitsAnAuthPin(t *testing.T) {
	world := newTestRecordWorld(t)
	writer, reader := world.device(true), world.device(true)
	stale := world.auth.Tip()
	world.publish()
	writerRecord := writer.open()
	program := testVaultProgram()
	first := testPutVaultProgram(t, testOpenProgramStore(t, writerRecord), program, nil, sidecar.RecordSourceObserved)
	if err := writerRecord.Land(t.Context(), []*sidecar.RecordEntryRef{first}); err != nil {
		t.Fatal(err)
	}
	readerRecord := reader.cold()
	readerRecord.Bind(nil, func() sidecar.RecordAuthView { return stale })
	if err := readerRecord.PrepareDirectWrites(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := readerRecord.Reader().Sync(t.Context(), world.vaultId); err != nil {
		t.Fatal(err)
	}
	if _, complete := readerRecord.Reader().Streams(world.vaultId); complete {
		t.Fatal("the fixture read a push past its authorized position")
	}
	store := testOpenProgramStore(t, readerRecord)
	put := &sidecar.ProgramPutArgs{Program: program, Source: sidecar.RecordSourceObserved}
	if ref, err := store.Put(t.Context(), put); ref != nil || !errors.Is(err, sidecar.ErrProgramVaultUnavailable) {
		t.Errorf("root while its predecessor push is unjudged: %+v, %v", ref, err)
	}
	readerRecord.Bind(nil, world.auth.Tip)
	if ref, err := store.Put(t.Context(), put); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Errorf("root after authorization catches up: %+v, %v", ref, err)
	}
}

func TestProgramStoreRejectsAJournalCopyOfAVerifiedFork(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	first := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	entries, err := sidecar.NewRecordChainStore(device.store, device.sidecarId).Pending(world.vaultId)
	if err != nil || len(entries) != 1 || entries[0].EntryId != first.EntryId {
		t.Fatalf("expected the pending program entry: %v", err)
	}
	defer entries[0].Clear()
	hand := device.handChain()
	other := hand.seal("The first accepted entry at this sequence.")
	defer other.Clear()
	device.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{other}, nil)
	put := &sidecar.ProgramPutArgs{
		Program: program, Replaces: &first.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true,
	}
	if ref, err := store.Put(t.Context(), put); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Errorf("accepted a successor to a pending entry at the verified sequence: %+v, %v", ref, err)
	}

	// The reader first verifies the fork during Put, after Put has captured its local pending copy.
	device.pushHand([]uint64{2}, entries, nil)
	if ref, err := store.Put(t.Context(), put); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Errorf("accepted a successor to a forked pending entry: %+v, %v", ref, err)
	}
	if entry, ok := record.Reader().Entry(world.vaultId, first.EntryId); !ok || entry.State != sidecar.RecordEntryForked {
		t.Fatal("the signed entry did not read as a fork")
	}
}

func TestProgramStoreIgnoresVersionsOutsideTheFirstRoot(t *testing.T) {
	world := newTestRecordWorld(t)
	record := world.device(true).open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	first := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	other := testPutVaultProgram(t, store, testVaultProgram(), nil, sidecar.RecordSourceObserved)
	favorite := *program
	favorite.Favorite = true
	approved := testPutVaultProgram(t, store, &favorite, &first.EntryId, sidecar.RecordSourceApprover)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{approved}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(t.Context(), program.Id); err != nil {
		t.Fatal(err)
	}
	initial, ok := record.Reader().Entry(world.vaultId, first.EntryId)
	if !ok {
		t.Fatal("missing first program entry")
	}
	unlinked := &protocol.ProgramBody{}
	if err := proto.Unmarshal(initial.Body, unlinked); err != nil {
		t.Fatal(err)
	}
	unlinked.Trusted, unlinked.Name = false, "Repeated observation"
	unlinkedRef := testRecordAppend(t, record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindProgram, Source: sidecar.RecordSourceObserved, NoSession: true, Body: unlinked,
	})
	for _, predecessor := range []sidecar.Id{unlinkedRef.EntryId, other.EntryId} {
		child := proto.Clone(unlinked).(*protocol.ProgramBody)
		child.Replaces = predecessor.Bytes()
		testRecordAppend(t, record, &sidecar.RecordDraft{
			Kind: sidecar.RecordKindProgram, Source: sidecar.RecordSourceApprover, NoSession: true, Body: child,
		})
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	version, err := store.Get(t.Context(), program.Id)
	if err != nil || version.EntryId != approved.EntryId || !version.Program.Favorite || !version.Program.Trusted {
		t.Fatalf("unlinked versions changed the program: %+v, %v", version, err)
	}
}

func TestProgramStoreChecksSignedPredecessorReferences(t *testing.T) {
	world := newTestRecordWorld(t)
	record := world.device(true).open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	first := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	other := testPutVaultProgram(t, store, testVaultProgram(), nil, sidecar.RecordSourceObserved)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{first, other}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(t.Context(), program.Id); err != nil {
		t.Fatal(err)
	}
	entry, ok := record.Reader().Entry(world.vaultId, first.EntryId)
	if !ok {
		t.Fatal("missing first program entry")
	}
	body := &protocol.ProgramBody{}
	if err := proto.Unmarshal(entry.Body, body); err != nil {
		t.Fatal(err)
	}
	body.Name, body.Replaces = "Readable body-only predecessor", first.EntryId.Bytes()
	readable := testRecordAppend(t, record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindProgram, Source: sidecar.RecordSourceApprover, NoSession: true, Body: body,
	})
	ref := sidecar.RecordContentRef{LogId: world.vaultId, EntryId: readable.EntryId, Commitment: readable.Commitment}
	wrongCommitment, wrongLog, missing := ref, ref, ref
	wrongCommitment.Commitment[0] ^= 0xff
	wrongLog.LogId = sidecar.NewId()
	missing.EntryId = sidecar.NewId()
	otherRef := sidecar.RecordContentRef{LogId: world.vaultId, EntryId: other.EntryId, Commitment: other.Commitment}
	for _, test := range []struct {
		name     string
		replaces sidecar.Id
		content  *sidecar.RecordContentRef
	}{
		{"Disagrees with body", first.EntryId, &ref},
		{"Different commitment", readable.EntryId, &wrongCommitment},
		{"Different log", readable.EntryId, &wrongLog},
		{"Missing predecessor", missing.EntryId, &missing},
		{"Different program", other.EntryId, &otherRef},
	} {
		next := proto.Clone(body).(*protocol.ProgramBody)
		next.Name, next.Replaces, next.Trusted = test.name, test.replaces.Bytes(), false
		testRecordAppend(t, record, &sidecar.RecordDraft{
			Kind: sidecar.RecordKindProgram, Source: sidecar.RecordSourceApprover, NoSession: true, Body: next,
			Content: []*sidecar.RecordContentRef{test.content},
		})
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	version, err := store.Get(t.Context(), program.Id)
	if err != nil || version.EntryId != readable.EntryId || !version.Program.Trusted {
		t.Errorf("the readable body-only link or its trusted definition changed: %+v, %v", version, err)
	}
}

func TestProgramStoreKeepsSuccessorAfterErasure(t *testing.T) {
	world := newTestRecordWorld(t)
	device, _ := world.eraserDevice()
	record := device.open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	first := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	middle := testPutVaultProgram(t, store, program, &first.EntryId, sidecar.RecordSourceApprover)
	favorite := *program
	favorite.Favorite = true
	last := testPutVaultProgram(t, store, &favorite, &middle.EntryId, sidecar.RecordSourceApprover)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{last}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(t.Context(), program.Id); err != nil {
		t.Fatal(err)
	}
	entry, ok := record.Reader().Entry(world.vaultId, first.EntryId)
	if !ok {
		t.Fatal("missing first program entry")
	}
	duplicate := &protocol.ProgramBody{}
	if err := proto.Unmarshal(entry.Body, duplicate); err != nil {
		t.Fatal(err)
	}
	duplicate.Trusted = false
	losingRoot := testRecordAppend(t, record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindProgram, Source: sidecar.RecordSourceObserved, NoSession: true, Body: duplicate,
	})
	losingTail := losingRoot
	for range 2 {
		duplicate.Replaces = losingTail.EntryId.Bytes()
		losingTail = testRecordAppend(t, record, &sidecar.RecordDraft{
			Kind: sidecar.RecordKindProgram, Source: sidecar.RecordSourceApprover, NoSession: true, Body: duplicate,
			Content: []*sidecar.RecordContentRef{{
				LogId: losingTail.LogId, EntryId: losingTail.EntryId, Commitment: losingTail.Commitment,
			}},
		})
	}
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{losingTail}); err != nil {
		t.Fatal(err)
	}
	reader := world.device(true)
	for _, id := range []sidecar.Id{first.EntryId, middle.EntryId} {
		if _, err := record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
			LogId: world.vaultId, EntryIds: []sidecar.Id{id}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
		}); err != nil {
			t.Fatal(err)
		}
		reopened := reader.open()
		view := testOpenProgramStore(t, reopened)
		version, err := view.Get(t.Context(), program.Id)
		if err != nil || version.EntryId != last.EntryId || !version.Program.Favorite || !version.Program.Trusted {
			t.Fatalf("erasure changed the surviving version: %+v, %v", version, err)
		}
		if entry, ok := reopened.Reader().Entry(world.vaultId, id); !ok || entry.State != sidecar.RecordEntryErased || entry.Body != nil {
			t.Fatal("the erased version did not retain just its signed header")
		}
		if ref, err := view.Put(t.Context(), &sidecar.ProgramPutArgs{
			Program: program, Source: sidecar.RecordSourceObserved,
		}); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
			t.Errorf("erasure let an observed root replace the surviving definition: %+v, %v", ref, err)
		}
	}
	reopened := reader.open()
	view := testOpenProgramStore(t, reopened)
	favorite.Name = "Continued favorite"
	updated := testPutVaultProgram(t, view, &favorite, &last.EntryId, sidecar.RecordSourceApprover)
	if err := reopened.Land(t.Context(), []*sidecar.RecordEntryRef{updated}); err != nil {
		t.Fatal(err)
	}
	if version, err := view.Get(t.Context(), program.Id); err != nil || version.EntryId != updated.EntryId {
		t.Errorf("erasure interrupted the surviving lineage: %+v, %v", version, err)
	}
}

func TestProgramStoreKeepsSuccessorAfterRetention(t *testing.T) {
	world := newTestRecordWorld(t)
	device, _ := world.eraserDevice()
	record := device.open()
	store := testOpenProgramStore(t, record)
	testRetentionSet(t, record, &sidecar.RecordRetentionSetArgs{
		LogId: world.vaultId, Class: sidecar.RecordClassAction, KeepDays: 30, Confirmed: true,
	})
	program := testVaultProgram()
	first := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	middle := testPutVaultProgram(t, store, program, &first.EntryId, sidecar.RecordSourceApprover)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{middle}); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(29 * testRetentionDay)
	favorite := *program
	favorite.Favorite = true
	last := testPutVaultProgram(t, store, &favorite, &middle.EntryId, sidecar.RecordSourceApprover)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{last}); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(2 * testRetentionDay)
	result, err := record.Retention().Expire(t.Context(), &sidecar.RecordRetentionExpireArgs{LogId: world.vaultId})
	if err != nil || len(result.Expired) != 2 || !slices.Contains(result.Expired, first.EntryId) ||
		!slices.Contains(result.Expired, middle.EntryId) {
		t.Fatalf("retention pass on predecessors: %+v, %v", result, err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	reopened := world.device(true).open()
	versions, err := testOpenProgramStore(t, reopened).List(t.Context())
	if err != nil || len(versions) != 1 || versions[0].EntryId != last.EntryId || !versions[0].Program.Favorite {
		t.Fatalf("retention changed the surviving version: %+v, %v", versions, err)
	}
	for _, id := range []sidecar.Id{first.EntryId, middle.EntryId} {
		if entry, ok := reopened.Reader().Entry(world.vaultId, id); !ok || entry.State != sidecar.RecordEntryExpired || entry.Body != nil {
			t.Errorf("predecessor %s did not expire", id)
		}
	}
}

func TestProgramRecordUsesItsAuthenticatedPushPin(t *testing.T) {
	world := newTestRecordWorld(t)
	writer, reader := world.device(true), world.device(true)
	writerRecord, readerRecord := writer.open(), reader.open()
	program := testVaultProgram()
	written := testPutVaultProgram(t, testOpenProgramStore(t, writerRecord), program, nil, sidecar.RecordSourceObserved)
	world.publish()
	pushPin := world.auth.Tip().Pin()
	if err := writerRecord.Land(t.Context(), []*sidecar.RecordEntryRef{written}); err != nil {
		t.Fatal(err)
	}
	world.auth.RetainFrom(pushPin.GetVersion())
	repo := world.fixture.Repos[world.vaultId]
	repo.Writers = slices.DeleteFunc(repo.Writers, func(id sidecar.Id) bool { return id == writer.sidecarId })
	repo.Consented = slices.DeleteFunc(repo.Consented, func(id sidecar.Id) bool { return id == writer.sidecarId })
	repo.ReceiptOnly = append(repo.ReceiptOnly, writer.sidecarId)
	world.publish()
	version, err := testOpenProgramStore(t, readerRecord).Get(t.Context(), program.Id)
	if err != nil || version.EntryId != written.EntryId {
		t.Errorf("later permission changes hid an authenticated program push: %+v, %v", version, err)
	}
}

func TestProgramRecordRefusesAnotherMembersVault(t *testing.T) {
	world := newTestRecordWorld(t)
	writer := world.device(true)
	record := writer.open()
	written := testPutVaultProgram(t, testOpenProgramStore(t, record), testVaultProgram(), nil, sidecar.RecordSourceObserved)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{written}); err != nil {
		t.Fatal(err)
	}
	stored := world.storedEntries(writer.sidecarId)
	if len(stored) != 1 {
		t.Fatalf("got %d program entries", len(stored))
	}
	signed, err := proto.Marshal(stored[0].entry.GetHeader())
	if err != nil {
		t.Fatal(err)
	}
	otherid, otherVault := sidecar.NewId(), sidecar.NewId()
	world.fixture.Members[writer.sidecarId] = otherid
	world.fixture.Vaults[otherid] = otherVault
	world.fixture.Repos[otherVault] = &sidecartest.FakeRecordRepoAuth{
		Consented: []sidecar.Id{writer.sidecarId},
		Writers:   []sidecar.Id{writer.sidecarId},
	}
	world.publish()
	auth := world.auth.Tip()
	if _, err := sidecar.VerifyRecordEntry(auth, world.vaultId, signed, &sidecar.RecordEntryArrival{
		StreamSidecarId: writer.sidecarId, PushPin: auth.Pin(),
	}); !errors.Is(err, sidecar.ErrRecordEntryRefused) {
		t.Errorf("program entry admitted in another member's vault: %v", err)
	}
}

func TestProgramStoreWritesNoTeamCopy(t *testing.T) {
	world := newTestTeamWorld(t)
	device := world.memberDevice(true)
	record := device.open()
	store := testOpenProgramStore(t, record)
	ref := testPutVaultProgram(t, store, testVaultProgram(), nil, sidecar.RecordSourceObserved)
	if ref.LogId != world.vaultId {
		t.Fatalf("program went to %s outside vault %s", ref.LogId, world.vaultId)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	streams, err := world.streams.For(world.readerId).Streams(t.Context(), world.teamRecordId)
	if err != nil || len(streams) != 0 || len(device.tap.deposits) != 0 {
		t.Errorf("team streams %v and deposits %d: %v", streams, len(device.tap.deposits), err)
	}
}

func TestProgramStoreDoesNotDepositAfterWritePermissionEnds(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	ref := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)

	repo := world.fixture.Repos[world.vaultId]
	repo.Writers = slices.DeleteFunc(repo.Writers, func(id sidecar.Id) bool { return id == device.sidecarId })
	repo.Depositors = append(repo.Depositors, device.sidecarId)
	if err := world.streams.Grant(world.vaultId, device.sidecarId, sidecartest.RecordStreamsScope{Read: true, Deposit: true}); err != nil {
		t.Fatal(err)
	}
	world.publish()
	refs := []*sidecar.RecordEntryRef{ref}
	if err := record.Land(t.Context(), refs); !errors.Is(err, sidecar.ErrRecordNotLanded) {
		t.Fatalf("program without write permission: %v", err)
	}
	if len(device.tap.deposits) != 0 || len(device.tap.pushes) != 0 {
		t.Fatalf("program left via deposit or push after losing write permission")
	}
	if _, err := store.Put(t.Context(), &sidecar.ProgramPutArgs{
		Program: testVaultProgram(), Source: sidecar.RecordSourceObserved,
	}); !errors.Is(err, sidecar.ErrProgramVaultUnavailable) {
		t.Errorf("deposit-only device filed a program: %v", err)
	}

	repo.Writers = append(repo.Writers, device.sidecarId)
	if err := world.streams.Grant(world.vaultId, device.sidecarId, sidecartest.RecordStreamsScope{Read: true, Write: true}); err != nil {
		t.Fatal(err)
	}
	world.publish()
	if err := record.Land(t.Context(), refs); err != nil {
		t.Fatal(err)
	}
	if len(device.tap.deposits) != 0 || len(device.tap.pushes) != 1 {
		t.Fatalf("program recovered with %d deposits and %d pushes", len(device.tap.deposits), len(device.tap.pushes))
	}
	version, err := store.Get(t.Context(), program.Id)
	if err != nil || version.EntryId != ref.EntryId {
		t.Errorf("queued program did not recover: %+v, %v", version, err)
	}
}

func TestProgramStoreSkipsUnreadableVersion(t *testing.T) {
	world := newTestRecordWorld(t)
	record := world.device(true).open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	ref := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	testRecordAppend(t, record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindProgram, Source: sidecar.RecordSourceApprover, NoSession: true,
		Body: &protocol.ProgramBody{
			ProgramId: program.Id.Bytes(), Replaces: ref.EntryId.Bytes(), Kind: 1, Name: "Invalid version",
			ManifestSha256: make([]byte, 32),
		},
	})
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	saved, err := store.Get(t.Context(), program.Id)
	if err != nil || saved.EntryId != ref.EntryId {
		t.Errorf("unreadable version replaced the previous one: %+v, %v", saved, err)
	}
}

func TestProgramStoreListenerReadsSyncedVersion(t *testing.T) {
	world := newTestRecordWorld(t)
	writer, reader := world.device(true).open(), world.device(true).open()
	writerStore, readerStore := testOpenProgramStore(t, writer), testOpenProgramStore(t, reader)
	program := testVaultProgram()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	updates := make(chan error, 1)
	remove, err := readerStore.AddListener(func() {
		_, err := readerStore.Get(ctx, program.Id)
		select {
		case updates <- err:
		default:
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	testPutVaultProgram(t, writerStore, program, nil, sidecar.RecordSourceObserved)
	if err := writer.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-updates:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
