//go:build !ios_extension && !sidecar_http

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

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
