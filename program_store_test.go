//go:build !ios_extension && !sidecar_http

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

func testOpenProgramStore(t *testing.T, record *sidecar.SidecarRecord) *sidecar.ProgramStore {
	t.Helper()
	store, err := sidecar.NewProgramStore(record, nil)
	if err != nil {
		t.Fatal(err)
	}
	sidecar.ConfirmProgramSavesForTest(t, store)
	return store
}

// Writes a version as the views that save one do, each naming what it saves. A browser refuses a version whose save
// nobody names (TestProgramSaveUndeclaredIsRefusedInABrowser).
func testProgramPut(ctx context.Context, store *sidecar.ProgramStore, args *sidecar.ProgramPutArgs) (*sidecar.RecordEntryRef, error) {
	return store.Put(ctx, args.DeclaredForTest())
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
	ref, err := testProgramPut(t.Context(), store, &sidecar.ProgramPutArgs{
		Program: program, Replaces: replaces, Source: source, Confirmed: source == sidecar.RecordSourceApprover,
	})
	if err != nil || ref.Spooled || ref.EntryId == (sidecar.Id{}) {
		t.Fatalf("write program: %+v, %v", ref, err)
	}
	return ref
}

func testReadProgramBody(t *testing.T, record *sidecar.SidecarRecord, vaultId, id sidecar.Id) *protocol.ProgramBody {
	t.Helper()
	if err := record.Reader().Sync(t.Context(), vaultId); err != nil {
		t.Fatal(err)
	}
	entry, ok := record.Reader().Entry(vaultId, id)
	if !ok || len(entry.Body) == 0 {
		t.Fatal("missing program entry")
	}
	body := &protocol.ProgramBody{}
	if err := proto.Unmarshal(entry.Body, body); err != nil {
		t.Fatal(err)
	}
	return body
}

func testProgramUnavailable(t *testing.T, store *sidecar.ProgramStore, program *sidecar.Program) {
	t.Helper()
	if version, err := store.Get(t.Context(), program.Id); version != nil || !errors.Is(err, sidecar.ErrProgramNotFound) {
		t.Errorf("Get returned an unresolved lineage: %+v, %v", version, err)
	}
	versions, err := store.List(t.Context())
	if err != nil || slices.ContainsFunc(versions, func(version *sidecar.ProgramVersion) bool { return version.Program.Id == program.Id }) {
		t.Errorf("List returned an unresolved lineage: %+v, %v", versions, err)
	}
	for _, source := range []sidecar.RecordSource{sidecar.RecordSourceObserved, sidecar.RecordSourceApprover} {
		if ref, err := testProgramPut(t.Context(), store, &sidecar.ProgramPutArgs{
			Program: program, Source: source, Confirmed: source == sidecar.RecordSourceApprover,
		}); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
			t.Errorf("%s started a new root for an occupied program: %+v, %v", source, ref, err)
		}
	}
}

// What a program's settings answer after: the person's other device, and the next run, read the version at once. One the
// vault did not take is told as such.
func TestProgramStorePutLandedIsReadAtOnce(t *testing.T) {
	world := newTestRecordWorld(t)
	device, other := world.device(true), world.device(true)
	store, reader := testOpenProgramStore(t, device.open()), testOpenProgramStore(t, other.open())
	args := &sidecar.ProgramPutArgs{Program: testVaultProgram(), Source: sidecar.RecordSourceApprover, Confirmed: true}
	if err := store.PutLanded(t.Context(), args.DeclaredForTest()); err != nil {
		t.Fatal(err)
	}
	version, err := reader.Get(t.Context(), args.Program.Id)
	if err != nil || version == nil || version.Program.Name != args.Program.Name {
		t.Fatalf("the other device reads %+v, %v", version, err)
	}
	// the person changes what their own device shows them, which it has read before it loses the vault
	if version, err = store.Get(t.Context(), args.Program.Id); err != nil || version == nil {
		t.Fatalf("the device reads its own version: %+v, %v", version, err)
	}
	renamed := *args.Program
	renamed.Name = "Renamed"
	device.tap.setDown(true)
	err = store.PutLanded(t.Context(), (&sidecar.ProgramPutArgs{Program: &renamed, Replaces: &version.EntryId,
		Source: sidecar.RecordSourceApprover, Confirmed: true}).DeclaredForTest())
	if !errors.Is(err, sidecar.ErrRecordNotLanded) {
		t.Fatalf("a version the vault did not take: %v", err)
	}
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

// Reads landed definitions across two devices and orders subsequent snapshots within the same store.
func TestProgramStoreDefinitionSnapshotOrdersVerifiedVersions(t *testing.T) {
	world := newTestRecordWorld(t)
	first, second := world.device(true), world.device(true)
	firstRecord, secondRecord := first.open(), second.open()
	firstStore, secondStore := testOpenProgramStore(t, firstRecord), testOpenProgramStore(t, secondRecord)
	empty, err := firstStore.DefinitionSnapshot(t.Context())
	if err != nil || empty == nil || len(empty.Versions) != 0 {
		t.Fatalf("authorized empty catalog: %+v, %v", empty, err)
	}

	firstProgram, secondProgram := testVaultProgram(), testVaultProgram()
	firstRef := testPutVaultProgram(t, firstStore, firstProgram, nil, sidecar.RecordSourceObserved)
	secondRef := testPutVaultProgram(t, secondStore, secondProgram, nil, sidecar.RecordSourceObserved)
	if err := firstRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := secondRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	initial, err := firstStore.DefinitionSnapshot(t.Context())
	if err != nil || initial == nil || len(initial.Versions) != 2 {
		t.Fatalf("catalog from both writers: %+v, %v", initial, err)
	}
	if initial.Versions[0].Program.Id.Cmp(initial.Versions[1].Program.Id) >= 0 ||
		!slices.ContainsFunc(initial.Versions, func(version *sidecar.ProgramVersion) bool {
			return version.EntryId == firstRef.EntryId && version.WriterSidecarId == first.sidecarId
		}) || !slices.ContainsFunc(initial.Versions, func(version *sidecar.ProgramVersion) bool {
		return version.EntryId == secondRef.EntryId && version.WriterSidecarId == second.sidecarId
	}) {
		t.Fatal("the catalog must order both verified definitions by program id")
	}
	if order, comparable := empty.Cursor.Compare(initial.Cursor); !comparable || order >= 0 {
		t.Fatal("landing definitions did not advance the local catalog revision")
	}

	world.clock.Advance(time.Second)
	rename := *firstProgram
	rename.Name = "Renamed on the second device"
	renamedRef := testPutVaultProgram(t, secondStore, &rename, &firstRef.EntryId, sidecar.RecordSourceApprover)
	if err := secondRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	renamed, err := firstStore.DefinitionSnapshot(t.Context())
	if err != nil || renamed == nil || len(renamed.Versions) != 2 ||
		!slices.ContainsFunc(renamed.Versions, func(version *sidecar.ProgramVersion) bool {
			return version.EntryId == renamedRef.EntryId && version.Program.Id == firstProgram.Id && version.Program.Name == rename.Name
		}) {
		t.Fatalf("catalog after rename: %+v, %v", renamed, err)
	}
	if order, comparable := initial.Cursor.Compare(renamed.Cursor); !comparable || order >= 0 {
		t.Fatal("a verified rename did not advance the local catalog revision")
	}
	unchanged, err := firstStore.DefinitionSnapshot(t.Context())
	if err != nil || unchanged == nil {
		t.Fatalf("unchanged catalog: %+v, %v", unchanged, err)
	}
	if order, comparable := renamed.Cursor.Compare(unchanged.Cursor); !comparable || order != 0 {
		t.Fatal("a read of the same verified history changed its revision")
	}
	otherStore, err := secondStore.DefinitionSnapshot(t.Context())
	if err != nil || otherStore == nil {
		t.Fatalf("catalog on the second reader: %+v, %v", otherStore, err)
	}
	if _, comparable := renamed.Cursor.Compare(otherStore.Cursor); comparable {
		t.Fatal("a local catalog cursor compared across readers")
	}
}

// A late predecessor must match the already retained signed successor even when the reader has every sequence.
func TestProgramStoreDefinitionSnapshotRequiresEveryWriterLink(t *testing.T) {
	for _, joins := range []bool{true, false} {
		world := newTestRecordWorld(t)
		record, other := world.device(true).open(), world.device(true)
		store := testOpenProgramStore(t, record)
		program := testVaultProgram()
		ref := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		chain := other.handChain()
		first := chain.seal("The successor's signed predecessor.")
		second := chain.seal("The early arriving successor.")
		other.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{second}, nil)
		if snapshot, err := store.DefinitionSnapshot(t.Context()); snapshot != nil || !errors.Is(err, sidecar.ErrProgramVaultUnavailable) {
			t.Fatalf("catalog while a writer sequence is missing: %+v, %v", snapshot, err)
		}
		if !joins {
			first = other.handChain().seal("A different signed predecessor.")
		}
		other.pushHand([]uint64{2}, []*sidecar.RecordSealedEntry{first}, nil)
		snapshot, err := store.DefinitionSnapshot(t.Context())
		// the reader itself marks a late predecessor its successor does not name
		states := map[sidecar.Id]sidecar.RecordEntryState{first.EntryId: sidecar.RecordEntryLive, second.EntryId: sidecar.RecordEntryLive}
		if !joins {
			states[first.EntryId] = sidecar.RecordEntryForked
		}
		for id, state := range states {
			if entry, ok := record.Reader().Entry(world.vaultId, id); !ok || entry.State != state {
				t.Fatalf("the reader must hold both signed entries before the linkage verdict: %s", id)
			}
		}
		if _, complete := record.Reader().Streams(world.vaultId); !complete {
			t.Fatal("the writer refs must be fully read before comparing their linkage")
		}
		if joins {
			if err != nil || snapshot == nil || len(snapshot.Versions) != 1 || snapshot.Versions[0].EntryId != ref.EntryId {
				t.Fatalf("catalog with a valid late predecessor: %+v, %v", snapshot, err)
			}
		} else if snapshot != nil || !errors.Is(err, sidecar.ErrProgramVaultUnavailable) {
			t.Fatalf("catalog with incompatible signed writer links: %+v, %v", snapshot, err)
		}
	}
}

// A signed definition in an unfamiliar body format makes the complete catalog unavailable.
func TestProgramStoreDefinitionSnapshotRefusesUnknownBodyVersion(t *testing.T) {
	world := newTestRecordWorld(t)
	first, second := world.device(true), world.device(true)
	firstRecord, secondRecord := first.open(), second.open()
	store, writer := testOpenProgramStore(t, firstRecord), testOpenProgramStore(t, secondRecord)
	program := testVaultProgram()
	known := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	if err := firstRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if snapshot, err := store.DefinitionSnapshot(t.Context()); err != nil || snapshot == nil ||
		len(snapshot.Versions) != 1 || snapshot.Versions[0].EntryId != known.EntryId {
		t.Fatalf("catalog with the supported definition: %+v, %v", snapshot, err)
	}

	rename := *program
	rename.Name = "Renamed by a future writer"
	future := testPutVaultProgram(t, writer, &rename, &known.EntryId, sidecar.RecordSourceApprover)
	entries, err := sidecar.NewRecordChainStore(second.store, second.sidecarId).Pending(world.vaultId)
	if err != nil || len(entries) != 1 || entries[0].EntryId != future.EntryId {
		t.Fatalf("signed pending definition: %v", err)
	}
	defer entries[0].Clear()
	// Simulate a future envelope version with the same signed header, commitment and encrypted body.
	const futureBodyVersion = 4
	entries[0].Version = futureBodyVersion
	second.pushHand([]uint64{1}, entries, nil)

	if snapshot, err := store.DefinitionSnapshot(t.Context()); snapshot != nil || !errors.Is(err, sidecar.ErrProgramVaultUnavailable) {
		t.Errorf("catalog with an unsupported definition: %+v, %v", snapshot, err)
	}
	entry, ok := firstRecord.Reader().Entry(world.vaultId, future.EntryId)
	if !ok || entry.State != sidecar.RecordEntryLive || entry.Version != futureBodyVersion ||
		entry.Kind() != sidecar.RecordKindProgram || !entry.BodyGeneric || entry.BodyInvalid ||
		entry.Body != nil || len(entry.Sealed) == 0 {
		t.Fatal("the reader must verify and open the future entry as a generic body")
	}
	if _, complete := firstRecord.Reader().Streams(world.vaultId); !complete {
		t.Fatal("the writer ref listing must be complete")
	}
	if version, err := store.Get(t.Context(), program.Id); err != nil || version == nil || version.EntryId != known.EntryId {
		t.Errorf("lookup lost the earlier proved version: %+v, %v", version, err)
	}
	if versions, err := store.List(t.Context()); err != nil || len(versions) != 1 || versions[0].EntryId != known.EntryId {
		t.Errorf("list lost the earlier proved version: %+v, %v", versions, err)
	}
}

func TestProgramStoreSourceApproverForPersonsActs(t *testing.T) {
	world := newTestRecordWorld(t)
	record := world.device(true).open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	program.Name = ""
	first, err := testProgramPut(t.Context(), store, &sidecar.ProgramPutArgs{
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
		if _, err := testProgramPut(t.Context(), store, &sidecar.ProgramPutArgs{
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
	settled := testRecordAppend(t, record, testRecordNote(nil, "An entry already in the vault."))
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{settled}); err != nil {
		t.Fatal(err)
	}
	before := testRecordAppend(t, record, testRecordNote(nil, "A journal entry before the first definition."))
	initial := testPutVaultProgram(t, writer, program, nil, sidecar.RecordSourceObserved)
	after := testRecordAppend(t, record, testRecordNote(nil, "A journal entry between definitions."))
	if before.Seq != settled.Seq+1 || initial.Seq != before.Seq+1 || after.Seq != initial.Seq+1 {
		t.Fatal("the journal did not interleave the note and program records")
	}
	duplicate := *program
	duplicate.Trusted = false
	for _, put := range []*sidecar.ProgramPutArgs{
		{Program: &duplicate, Source: sidecar.RecordSourceObserved},
		{Program: &duplicate, Source: sidecar.RecordSourceApprover, Confirmed: true},
		{Program: testVaultProgram(), Replaces: &initial.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true},
	} {
		if _, err := testProgramPut(t.Context(), otherView, put); !errors.Is(err, sidecar.ErrProgramVersionConflict) {
			t.Errorf("conflicting queued version: %v", err)
		}
	}
	changedKind := *program
	changedKind.Kind = sidecar.ProgramKindImported
	if _, err := testProgramPut(t.Context(), otherView, &sidecar.ProgramPutArgs{
		Program: &changedKind, Replaces: &initial.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true,
	}); !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Errorf("predecessor of a different kind: %v", err)
	}
	favorite := *program
	favorite.Favorite = true
	device.tap.setDown(true)
	approved := testPutVaultProgram(t, otherView, &favorite, &initial.EntryId, sidecar.RecordSourceApprover)
	if approved.Seq != after.Seq+1 {
		t.Fatal("the approved edit did not extend the pending writer chain")
	}
	if _, err := testProgramPut(t.Context(), writer, &sidecar.ProgramPutArgs{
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
	if _, err := testProgramPut(t.Context(), store, &sidecar.ProgramPutArgs{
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

// A person saves a program, and changes one, in the first moments of a start too: what was captured before the writer read
// its own stream still waits in the spool then, and is sealed ahead of the version, which needs its number at once.
func TestAProgramIsSavedJustAfterAStart(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	program := testVaultProgram()
	var replaces *sidecar.Id
	for _, what := range []string{"a new program", "a change of it"} {
		record := device.cold()
		if ref := testRecordAppend(t, record, &sidecar.RecordDraft{
			Kind: sidecar.RecordKindInventory, Source: sidecar.RecordSourceObserved, NoSession: true,
			Body: &protocol.InventoryBody{Agents: []*protocol.InventoryAgent{{AgentId: sidecar.NewId().Bytes()}}},
		}); !ref.Spooled {
			t.Fatalf("%s: a capture before the device read its stream has the number %d", what, ref.Seq)
		}
		store := testOpenProgramStore(t, record)
		ref, err := testProgramPut(t.Context(), store, &sidecar.ProgramPutArgs{
			Program: program, Replaces: replaces, Source: sidecar.RecordSourceApprover, Confirmed: true,
		})
		if err != nil {
			t.Fatalf("%s just after a start: %v", what, err)
		}
		if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{ref}); err != nil {
			t.Fatalf("land %s: %v", what, err)
		}
		if saved, err := store.Get(t.Context(), program.Id); err != nil || saved.EntryId != ref.EntryId || saved.Program.Favorite != program.Favorite {
			t.Errorf("%s reads as %+v, %v", what, saved, err)
		}
		if waiting := device.spool.waitingCount(); waiting != 0 {
			t.Errorf("%s left %d captures in the spool", what, waiting)
		}
		// the change follows in another life of the device
		changed := *program
		changed.Favorite = true
		program, replaces = &changed, &ref.EntryId
	}
}

func TestProgramStoreDrainRefusesToSignAnOldSpoolCapture(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	store := testOpenProgramStore(t, record)
	first := testPutVaultProgram(t, store, testVaultProgram(), nil, sidecar.RecordSourceObserved)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{first}); err != nil {
		t.Fatal(err)
	}
	legacyProgram := testVaultProgram()
	body := testReadProgramBody(t, record, world.vaultId, first.EntryId)
	body.ProgramId = legacyProgram.Id.Bytes()
	raw, err := proto.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	capture, err := json.Marshal(map[string]any{
		"version": 1, "kind": sidecar.RecordKindProgram, "source": sidecar.RecordSourceObserved,
		"no_session": true, "time_millis": world.clock.Now().UnixMilli(), "body": raw,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := device.spool.Append(&sidecar.SpoolRecord{
		Kind: sidecar.SpoolRecordCapture, Bytes: append([]byte("urnetwork-sidecar-v1/record-draft\x00"), capture...),
	}); err != nil {
		t.Fatal(err)
	}
	device.setLocked(true)
	if ref := testRecordAppend(t, record, testRecordNote(nil, "capture after the old draft")); !ref.Spooled {
		t.Fatal("the unrelated note did not enter the spool")
	}
	device.setLocked(false)
	if err := record.DrainSpool(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if count := device.spool.waitingCount(); count != 0 {
		t.Fatalf("the drain left %d captures", count)
	}
	if version, err := store.Get(t.Context(), legacyProgram.Id); version != nil || !errors.Is(err, sidecar.ErrProgramNotFound) {
		t.Errorf("the spool obtained a signature for a program draft: %+v, %v", version, err)
	}
	entries, _ := record.Reader().EntriesOfKinds(world.vaultId, 0, sidecar.RecordKindProgram, sidecar.RecordKindNote)
	if len(entries) != 2 || entries[0].EntryId != first.EntryId || entries[1].Kind() != sidecar.RecordKindNote {
		t.Errorf("the stream did not keep just the admitted program and the unrelated capture: %+v", entries)
	}
}

func TestProgramStoreRechecksSignedJournalAfterErasure(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	first := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{first}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(t.Context(), program.Id); err != nil {
		t.Fatal(err)
	}
	device.tap.setDown(true)
	queued := testPutVaultProgram(t, store, program, &first.EntryId, sidecar.RecordSourceApprover)
	eraser, _ := world.eraserDevice()
	if _, err := eraser.open().Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{first.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); err != nil {
		t.Fatal(err)
	}
	device.tap.setDown(false)
	reopened := device.open()
	view := testOpenProgramStore(t, reopened)
	if ref, err := testProgramPut(t.Context(), view, &sidecar.ProgramPutArgs{
		Program: program, Replaces: &queued.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true,
	}); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Errorf("a signed journal entry supplied unresolved ancestry: %+v, %v", ref, err)
	}
	if err := reopened.Land(t.Context(), []*sidecar.RecordEntryRef{queued}); err != nil {
		t.Fatal(err)
	}
	testProgramUnavailable(t, view, program)
	if landed, ok := reopened.Reader().Entry(world.vaultId, queued.EntryId); !ok || landed.Leaf != queued.Leaf {
		t.Error("the original signed journal entry did not settle verbatim")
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
	if ref, err := testProgramPut(t.Context(), store, put); ref != nil || !errors.Is(err, sidecar.ErrProgramVaultUnavailable) ||
		!errors.Is(err, errTestRecordEvsDown) {
		t.Errorf("reopened offline root: %+v, %v", ref, err)
	}
	device.tap.setDown(false)
	if ref, err := testProgramPut(t.Context(), store, put); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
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
	if snapshot, err := store.DefinitionSnapshot(t.Context()); snapshot != nil || !errors.Is(err, sidecar.ErrProgramVaultUnavailable) {
		t.Errorf("catalog while a push awaits its authorization pin: %+v, %v", snapshot, err)
	}
	put := &sidecar.ProgramPutArgs{Program: program, Source: sidecar.RecordSourceObserved}
	if ref, err := testProgramPut(t.Context(), store, put); ref != nil || !errors.Is(err, sidecar.ErrProgramVaultUnavailable) {
		t.Errorf("root while its predecessor push is unjudged: %+v, %v", ref, err)
	}
	readerRecord.Bind(nil, world.auth.Tip)
	if snapshot, err := store.DefinitionSnapshot(t.Context()); err != nil || snapshot == nil ||
		len(snapshot.Versions) != 1 || snapshot.Versions[0].EntryId != first.EntryId {
		t.Errorf("catalog after authorization catches up: %+v, %v", snapshot, err)
	}
	if ref, err := testProgramPut(t.Context(), store, put); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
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
	if ref, err := testProgramPut(t.Context(), store, put); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Errorf("accepted a successor to a pending entry at the verified sequence: %+v, %v", ref, err)
	}

	// The reader first verifies the fork during Put, after Put has captured its local pending copy.
	device.pushHand([]uint64{2}, entries, nil)
	if ref, err := testProgramPut(t.Context(), store, put); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Errorf("accepted a successor to a forked pending entry: %+v, %v", ref, err)
	}
	if entry, ok := record.Reader().Entry(world.vaultId, first.EntryId); !ok || entry.State != sidecar.RecordEntryForked {
		t.Fatal("the signed entry did not read as a fork")
	}
	if snapshot, err := store.DefinitionSnapshot(t.Context()); snapshot != nil || !errors.Is(err, sidecar.ErrProgramVaultUnavailable) {
		t.Errorf("catalog with a verified writer fork: %+v, %v", snapshot, err)
	}
}

func TestProgramStoreRejectsPendingVersionsBeyondAVerifiedFork(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	store := testOpenProgramStore(t, record)
	settled := testRecordAppend(t, record, testRecordNote(nil, "A common entry before the fork."))
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{settled}); err != nil {
		t.Fatal(err)
	}
	first := testRecordAppend(t, record, testRecordNote(nil, "The fork starts with a pending note."))
	second := testRecordAppend(t, record, testRecordNote(nil, "A pending note between the fork and the program."))
	program := testVaultProgram()
	pending := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	if first.Seq != settled.Seq+1 || second.Seq != first.Seq+1 || pending.Seq != second.Seq+1 {
		t.Fatal("the pending program is not two links beyond the fork")
	}
	hand := device.handChain()
	if _, err := hand.env.Chain.Adopt(world.vaultId, sidecar.RecordChainHead{Seq: settled.Seq, Leaf: settled.Leaf}); err != nil {
		t.Fatal(err)
	}
	verified := hand.seal("The accepted note at the fork's sequence.")
	defer verified.Clear()
	if verified.Seq != first.Seq || verified.Leaf == first.Leaf {
		t.Fatal("the competing note did not fork the writer chain")
	}
	device.pushHand([]uint64{2}, []*sidecar.RecordSealedEntry{verified}, nil)
	if ref, err := testProgramPut(t.Context(), store, &sidecar.ProgramPutArgs{
		Program: program, Replaces: &pending.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true,
	}); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Fatalf("accepted a successor beyond the verified fork: %+v, %v", ref, err)
	}
	if entry, ok := record.Reader().Entry(world.vaultId, verified.EntryId); !ok || entry.State != sidecar.RecordEntryLive {
		t.Fatal("the competing note did not verify")
	}
	if _, ok := record.Reader().Entry(world.vaultId, pending.EntryId); ok {
		t.Fatal("the pending program must remain absent at its own sequence")
	}
	if ref, err := testProgramPut(t.Context(), store, &sidecar.ProgramPutArgs{
		Program: program, Source: sidecar.RecordSourceObserved,
	}); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Errorf("started a competing root while a signed definition still occupied the ID: %+v, %v", ref, err)
	}
}

func TestProgramStoreRefusesAllNewDefinitionsOnAForkedWriterChain(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	committed := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{committed}); err != nil {
		t.Fatal(err)
	}
	first := testRecordAppend(t, record, testRecordNote(nil, "A pending note at the fork."))
	tail := testRecordAppend(t, record, testRecordNote(nil, "Another pending note on the same branch."))
	hand := device.handChain()
	if _, err := hand.env.Chain.Adopt(world.vaultId, sidecar.RecordChainHead{Seq: committed.Seq, Leaf: committed.Leaf}); err != nil {
		t.Fatal(err)
	}
	verified := hand.seal("The competing note on the verified chain.")
	defer verified.Clear()
	if verified.Seq != first.Seq || verified.Leaf == first.Leaf || tail.Seq != first.Seq+1 {
		t.Fatal("the fixture did not fork the note-only journal")
	}
	device.pushHand([]uint64{2}, []*sidecar.RecordSealedEntry{verified}, nil)
	if version, err := store.Get(t.Context(), program.Id); err != nil || version.EntryId != committed.EntryId {
		t.Fatalf("the verified program was lost at the later fork: %+v, %v", version, err)
	}
	if versions, err := store.List(t.Context()); err != nil || len(versions) != 1 || versions[0].EntryId != committed.EntryId {
		t.Errorf("the local fork interfered with the verified list: %+v, %v", versions, err)
	}
	if ref, err := testProgramPut(t.Context(), store, &sidecar.ProgramPutArgs{
		Program: testVaultProgram(), Source: sidecar.RecordSourceObserved,
	}); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Errorf("started a fresh program on the forked writer chain: %+v, %v", ref, err)
	}
	edited := *program
	edited.Favorite = true
	if ref, err := testProgramPut(t.Context(), store, &sidecar.ProgramPutArgs{
		Program: &edited, Replaces: &committed.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true,
	}); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Errorf("edited a verified program on the forked writer chain: %+v, %v", ref, err)
	}
	head, err := sidecar.NewRecordChainStore(device.store, device.sidecarId).Head(world.vaultId)
	if err != nil || head.Seq != tail.Seq || head.Leaf != tail.Leaf {
		t.Fatalf("a refused program write changed the exact journal head: %+v, %v", head, err)
	}
}

// Runs one local action at the reader's stream discovery during Put.
type testProgramJournalInterleave struct {
	sidecar.RecordStreams
	beforeRead func()
}

func (self *testProgramJournalInterleave) Streams(ctx context.Context, logId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	if action := self.beforeRead; action != nil {
		self.beforeRead = nil
		action()
	}
	return self.RecordStreams.Streams(ctx, logId)
}

// A version is signed only at the head its audit read: an entry that comes between has the store audit again.
func TestProgramStoreRechecksAuditedHeadBeforeSigning(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	first := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{first}); err != nil {
		t.Fatal(err)
	}
	// two audits in a row meet another entry of this writer's after their snapshot, as a run at work writes them
	var concurrent *sidecar.RecordEntryRef
	interleave := &testProgramJournalInterleave{RecordStreams: device.tap.RecordStreams}
	interleave.beforeRead = func() {
		concurrent = testRecordAppend(t, record, testRecordNote(nil, "A note appended after the audit snapshot."))
		interleave.beforeRead = func() {
			concurrent = testRecordAppend(t, record, testRecordNote(nil, "A note appended after the second audit's."))
		}
	}
	device.tap.RecordStreams = interleave
	edit := *program
	edit.Favorite = true
	ref, err := testProgramPut(t.Context(), store, &sidecar.ProgramPutArgs{
		Program: &edit, Replaces: &first.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true,
	})
	if err != nil {
		t.Fatalf("a person's edit was refused for the entries that came between: %v", err)
	}
	if interleave.beforeRead != nil || concurrent == nil || ref.Seq != concurrent.Seq+1 {
		t.Fatalf("signed a version at a head that changed during its audit: %+v after %+v", ref, concurrent)
	}
	head, err := sidecar.NewRecordChainStore(device.store, device.sidecarId).Head(world.vaultId)
	if err != nil || head.Seq != ref.Seq {
		t.Fatalf("the journal must end at the version: %+v, %v", head, err)
	}
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{ref}); err != nil {
		t.Fatal(err)
	}
	if version, err := store.Get(t.Context(), program.Id); err != nil || version.EntryId != ref.EntryId || !version.Program.Favorite {
		t.Fatalf("the edit does not read back: %+v, %v", version, err)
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

func TestProgramStoreKeepsOnlyProvableVersionsAfterErasure(t *testing.T) {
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
	unrelated := testVaultProgram()
	unrelatedRef := testPutVaultProgram(t, store, unrelated, nil, sidecar.RecordSourceObserved)
	duplicate := testReadProgramBody(t, record, world.vaultId, first.EntryId)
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
	if version, err := store.Get(t.Context(), program.Id); err != nil || version.EntryId != last.EntryId {
		t.Fatalf("the later root displaced the proved version before erasure: %+v, %v", version, err)
	}
	beforeErasure, err := store.DefinitionSnapshot(t.Context())
	if err != nil || beforeErasure == nil || len(beforeErasure.Versions) != 2 {
		t.Fatalf("catalog before erasure: %+v, %v", beforeErasure, err)
	}
	erase := func(id sidecar.Id) {
		t.Helper()
		if _, err := record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
			LogId: world.vaultId, EntryIds: []sidecar.Id{id}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	erase(middle.EntryId)
	afterEditErasure, err := store.DefinitionSnapshot(t.Context())
	if err != nil || afterEditErasure == nil || len(afterEditErasure.Versions) != 2 ||
		!slices.ContainsFunc(afterEditErasure.Versions, func(version *sidecar.ProgramVersion) bool {
			return version.EntryId == first.EntryId
		}) {
		t.Fatalf("catalog after erased edit: %+v, %v", afterEditErasure, err)
	}
	if order, comparable := beforeErasure.Cursor.Compare(afterEditErasure.Cursor); !comparable || order >= 0 {
		t.Fatal("erasing an edit did not advance the local catalog revision")
	}
	reopened := world.device(true).open()
	view := testOpenProgramStore(t, reopened)
	if version, err := view.Get(t.Context(), program.Id); err != nil || version.EntryId != first.EntryId || !version.Program.Trusted {
		t.Fatalf("the earlier proved definition did not survive the erased edit: %+v, %v", version, err)
	}
	if ref, err := testProgramPut(t.Context(), view, &sidecar.ProgramPutArgs{
		Program: &favorite, Replaces: &last.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true,
	}); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Errorf("edit used an unresolved predecessor: %+v, %v", ref, err)
	}
	erase(first.EntryId)
	afterRootErasure, err := store.DefinitionSnapshot(t.Context())
	if err != nil || afterRootErasure == nil || len(afterRootErasure.Versions) != 1 ||
		afterRootErasure.Versions[0].EntryId != unrelatedRef.EntryId {
		t.Fatalf("catalog after erased root: %+v, %v", afterRootErasure, err)
	}
	if order, comparable := afterEditErasure.Cursor.Compare(afterRootErasure.Cursor); !comparable || order >= 0 {
		t.Fatal("erasing an unresolved definition did not advance the local catalog revision")
	}
	reopened = world.device(true).open()
	view = testOpenProgramStore(t, reopened)
	testProgramUnavailable(t, view, program)
	for _, id := range []sidecar.Id{first.EntryId, middle.EntryId} {
		if entry, ok := reopened.Reader().Entry(world.vaultId, id); !ok || entry.State != sidecar.RecordEntryErased || entry.Body != nil {
			t.Errorf("expected only the erased header for %s", id)
		}
	}
	if versions, err := view.List(t.Context()); err != nil || len(versions) != 1 || versions[0].EntryId != unrelatedRef.EntryId {
		t.Errorf("the unresolved program affected an unrelated definition: %+v, %v", versions, err)
	}
}

func TestProgramStoreErasureCannotChangeLineageIdentity(t *testing.T) {
	testProgramStoreErasureLineageIdentity(t, "different program")
}

func TestProgramStoreErasureCannotChangeLineageIdentityKind(t *testing.T) {
	testProgramStoreErasureLineageIdentity(t, "different kind")
}

func TestProgramStoreErasureCannotChangeLineageIdentityLegacyAncestor(t *testing.T) {
	testProgramStoreErasureLineageIdentity(t, "legacy ancestor")
}

func TestProgramStoreErasureCannotChangeLineageIdentityLegacyChild(t *testing.T) {
	testProgramStoreErasureLineageIdentity(t, "legacy child")
}

func testProgramStoreErasureLineageIdentity(t *testing.T, name string) {
	t.Helper()
	world := newTestRecordWorld(t)
	device, _ := world.eraserDevice()
	record := device.open()
	store := testOpenProgramStore(t, record)
	var wrongAncestor *sidecar.RecordEntryRef
	if name != "different kind" {
		wrongAncestor = testPutVaultProgram(t, store, testVaultProgram(), nil, sidecar.RecordSourceObserved)
		if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{wrongAncestor}); err != nil {
			t.Fatal(err)
		}
		if name == "legacy ancestor" {
			legacy := testReadProgramBody(t, record, world.vaultId, wrongAncestor.EntryId)
			legacy.Replaces = wrongAncestor.EntryId.Bytes()
			wrongAncestor = testRecordAppend(t, record, &sidecar.RecordDraft{
				Kind: sidecar.RecordKindProgram, Source: sidecar.RecordSourceApprover, NoSession: true, Body: legacy,
			})
		}
	}
	world.clock.Advance(time.Second)
	program := testVaultProgram()
	first := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	favorite := *program
	favorite.Favorite = true
	approved := testPutVaultProgram(t, store, &favorite, &first.EntryId, sidecar.RecordSourceApprover)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{approved}); err != nil {
		t.Fatal(err)
	}
	invalid := testReadProgramBody(t, record, world.vaultId, first.EntryId)
	if name == "different kind" {
		wrongAncestor = first
		wrongKind := *program
		wrongKind.Kind = sidecar.ProgramKindImported
		hash, err := sidecar.ProgramManifestSha256(&wrongKind)
		if err != nil {
			t.Fatal(err)
		}
		invalid.Kind, invalid.ManifestSha256 = 2, hash[:]
	}
	invalid.Replaces, invalid.Trusted = wrongAncestor.EntryId.Bytes(), false
	draft := &sidecar.RecordDraft{Kind: sidecar.RecordKindProgram, Source: sidecar.RecordSourceApprover, NoSession: true, Body: invalid}
	if name != "legacy child" {
		draft.Content = []*sidecar.RecordContentRef{{
			LogId: wrongAncestor.LogId, EntryId: wrongAncestor.EntryId, Commitment: wrongAncestor.Commitment,
		}}
	}
	forged := testRecordAppend(t, record, draft)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{forged}); err != nil {
		t.Fatal(err)
	}
	if version, err := store.Get(t.Context(), program.Id); err != nil || version.EntryId != approved.EntryId {
		t.Fatalf("the unrelated edge changed the original definition: %+v, %v", version, err)
	}
	if _, err := record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{wrongAncestor.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); err != nil {
		t.Fatal(err)
	}
	cold := world.device(true).open()
	testProgramUnavailable(t, testOpenProgramStore(t, cold), program)
	if entry, ok := cold.Reader().Entry(world.vaultId, wrongAncestor.EntryId); !ok || entry.State != sidecar.RecordEntryErased {
		t.Error("the unrelated predecessor did not read erased")
	}
}

func TestProgramStoreKeepsImportedVersionAfterUnrelatedPromptErasure(t *testing.T) {
	world := newTestRecordWorld(t)
	device, _ := world.eraserDevice()
	record := device.open()
	store := testOpenProgramStore(t, record)
	prompt := testPutVaultProgram(t, store, testVaultProgram(), nil, sidecar.RecordSourceObserved)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{prompt}); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(time.Second)
	imported := testVaultProgram()
	imported.Kind = sidecar.ProgramKindImported
	first := testPutVaultProgram(t, store, imported, nil, sidecar.RecordSourceApprover)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{first}); err != nil {
		t.Fatal(err)
	}
	body := testReadProgramBody(t, record, world.vaultId, first.EntryId)
	body.Replaces, body.Trusted = prompt.EntryId.Bytes(), false
	wrong := testRecordAppend(t, record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindProgram, Source: sidecar.RecordSourceApprover, NoSession: true, Body: body,
		Content: []*sidecar.RecordContentRef{{LogId: prompt.LogId, EntryId: prompt.EntryId, Commitment: prompt.Commitment}},
	})
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{wrong}); err != nil {
		t.Fatal(err)
	}
	if version, err := store.Get(t.Context(), imported.Id); err != nil || version.EntryId != first.EntryId {
		t.Fatalf("the unrelated edge displaced the verified import before erasure: %+v, %v", version, err)
	}
	if entry, ok := record.Reader().Entry(world.vaultId, wrong.EntryId); !ok || entry.State != sidecar.RecordEntryLive {
		t.Fatal("the test must supply a valid record containing an ineligible program link")
	}
	if _, err := record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{prompt.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); err != nil {
		t.Fatal(err)
	}
	cold := world.device(true).open()
	view := testOpenProgramStore(t, cold)
	if version, err := view.Get(t.Context(), imported.Id); err != nil || version.EntryId != first.EntryId || !version.Program.Trusted {
		t.Fatalf("the erased Prompt header affected the verified import: %+v, %v", version, err)
	}
	if entry, ok := cold.Reader().Entry(world.vaultId, prompt.EntryId); !ok || entry.State != sidecar.RecordEntryErased ||
		entry.Body != nil || sidecar.RecordSource(entry.Header.Header.GetSource()) != sidecar.RecordSourceObserved {
		t.Fatal("the erased Prompt must retain its signed source without its definition")
	}
	if versions, err := view.List(t.Context()); err != nil || len(versions) != 1 || versions[0].EntryId != first.EntryId {
		t.Errorf("List did not keep the verified import after erasure: %+v, %v", versions, err)
	}
	if ref, err := testProgramPut(t.Context(), view, &sidecar.ProgramPutArgs{
		Program: imported, Replaces: &wrong.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true,
	}); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Errorf("the incompatible link supplied a predecessor after erasure: %+v, %v", ref, err)
	}
	imported.Favorite = true
	edit := testPutVaultProgram(t, view, imported, &first.EntryId, sidecar.RecordSourceApprover)
	if err := cold.Land(t.Context(), []*sidecar.RecordEntryRef{edit}); err != nil {
		t.Fatal(err)
	}
	if version, err := view.Get(t.Context(), imported.Id); err != nil || version.EntryId != edit.EntryId || !version.Program.Favorite {
		t.Errorf("the verified import could not take an approved edit: %+v, %v", version, err)
	}
}

func TestProgramStoreKeepsFirstRootAfterLaterRootErasure(t *testing.T) {
	world := newTestRecordWorld(t)
	device, _ := world.eraserDevice()
	record := device.open()
	store := testOpenProgramStore(t, record)
	program := testVaultProgram()
	first := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{first}); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(time.Second)
	other := world.device(true).open()
	duplicate := testReadProgramBody(t, record, world.vaultId, first.EntryId)
	losingRoot := testRecordAppend(t, other, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindProgram, Source: sidecar.RecordSourceObserved, NoSession: true, Body: duplicate,
	})
	duplicate.Replaces, duplicate.Trusted = losingRoot.EntryId.Bytes(), false
	losingTail := testRecordAppend(t, other, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindProgram, Source: sidecar.RecordSourceApprover, NoSession: true, Body: duplicate,
		Content: []*sidecar.RecordContentRef{{
			LogId: losingRoot.LogId, EntryId: losingRoot.EntryId, Commitment: losingRoot.Commitment,
		}},
	})
	if err := other.Land(t.Context(), []*sidecar.RecordEntryRef{losingTail}); err != nil {
		t.Fatal(err)
	}
	if _, err := record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{losingRoot.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); err != nil {
		t.Fatal(err)
	}
	cold := world.device(true).open()
	view := testOpenProgramStore(t, cold)
	if version, err := view.Get(t.Context(), program.Id); err != nil || version.EntryId != first.EntryId || !version.Program.Trusted {
		t.Errorf("the later erased root affected the earlier definition: %+v, %v", version, err)
	}
}

func TestProgramStoreRefusesUnprovableLineageAfterRetention(t *testing.T) {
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
	testProgramUnavailable(t, testOpenProgramStore(t, reopened), program)
	for _, id := range []sidecar.Id{first.EntryId, middle.EntryId} {
		if entry, ok := reopened.Reader().Entry(world.vaultId, id); !ok || entry.State != sidecar.RecordEntryExpired || entry.Body != nil {
			t.Errorf("predecessor %s did not expire", id)
		}
	}
	retention := record.Retention()
	retention.SetBase(func(ctx context.Context, logId sidecar.Id, writerId sidecar.Id, paths []string) (int, error) {
		world.streams.RemoveStreamEntries(logId, writerId, paths)
		return len(paths), nil
	})
	if removed, err := retention.Base(t.Context(), world.vaultId); err != nil || removed != 2 {
		t.Fatalf("BASE removed %d predecessor files: %v", removed, err)
	}
	afterBase := world.device(true).open()
	testProgramUnavailable(t, testOpenProgramStore(t, afterBase), program)
	for _, id := range []sidecar.Id{first.EntryId, middle.EntryId} {
		if _, ok := afterBase.Reader().Entry(world.vaultId, id); ok {
			t.Errorf("BASE kept predecessor header %s", id)
		}
	}
	if entry, ok := afterBase.Reader().Entry(world.vaultId, last.EntryId); !ok || entry.State != sidecar.RecordEntryLive || len(entry.Body) == 0 {
		t.Fatal("the surviving definition's record did not remain readable")
	}
	duplicate := testReadProgramBody(t, record, world.vaultId, last.EntryId)
	duplicate.Replaces, duplicate.Favorite = nil, false
	root := testRecordAppend(t, record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindProgram, Source: sidecar.RecordSourceObserved, NoSession: true, Body: duplicate,
	})
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{root}); err != nil {
		t.Fatal(err)
	}
	testProgramUnavailable(t, testOpenProgramStore(t, world.device(true).open()), program)
	if _, err := record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{last.EntryId, root.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); err != nil {
		t.Fatal(err)
	}
	view := testOpenProgramStore(t, record)
	fresh := testPutVaultProgram(t, view, program, nil, sidecar.RecordSourceObserved)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{fresh}); err != nil {
		t.Fatal(err)
	}
	if version, err := view.Get(t.Context(), program.Id); err != nil || version.EntryId != fresh.EntryId {
		t.Errorf("a program with no remaining definition could not start fresh: %+v, %v", version, err)
	}
}

func TestProgramStoreContinuesAVerifiedDefinitionPastUnrelatedBase(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	store := testOpenProgramStore(t, record)
	note := testRecordAppend(t, record, testRecordNote(nil, "The start of the writer chain."))
	below := testRecordAppend(t, record, testRecordNote(nil, "The link immediately before the pinned program."))
	program := testVaultProgram()
	first := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{first}); err != nil {
		t.Fatal(err)
	}
	if version, err := store.Get(t.Context(), program.Id); err != nil || version.EntryId != first.EntryId {
		t.Fatalf("the writer did not verify its program before BASE: %+v, %v", version, err)
	}
	eraser, _ := world.eraserDevice()
	eraserRecord := eraser.open()
	if _, err := eraserRecord.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{note.EntryId, below.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); err != nil {
		t.Fatal(err)
	}
	retention := eraserRecord.Retention()
	retention.SetBase(func(ctx context.Context, logId sidecar.Id, writerId sidecar.Id, paths []string) (int, error) {
		world.streams.RemoveStreamEntries(logId, writerId, paths)
		return len(paths), nil
	})
	if removed, err := retention.Base(t.Context(), world.vaultId); err != nil || removed != 2 {
		t.Fatalf("BASE removed %d unrelated files: %v", removed, err)
	}
	reopened := device.open()
	view := testOpenProgramStore(t, reopened)
	if version, err := view.Get(t.Context(), program.Id); err != nil || version.EntryId != first.EntryId {
		t.Fatalf("BASE affected the verified program: %+v, %v", version, err)
	}
	for _, erased := range []*sidecar.RecordEntryRef{note, below} {
		if _, ok := reopened.Reader().Entry(world.vaultId, erased.EntryId); ok {
			t.Fatal("the source of the writer chain gap must be absent on cold read")
		}
	}
	if ref, err := testProgramPut(t.Context(), view, &sidecar.ProgramPutArgs{
		Program: testVaultProgram(), Source: sidecar.RecordSourceObserved,
	}); ref != nil || !errors.Is(err, sidecar.ErrProgramVaultUnavailable) {
		t.Errorf("used the pin as authority to start a new program: %+v, %v", ref, err)
	}
	queued := testRecordAppend(t, reopened, testRecordNote(nil, "A pending link past the surviving pin."))
	predecessor := first
	for _, favorite := range []bool{true, false} {
		edit := *program
		edit.Favorite = favorite
		ref := testPutVaultProgram(t, view, &edit, &predecessor.EntryId, sidecar.RecordSourceApprover)
		if ref.Seq <= queued.Seq {
			t.Fatalf("the edit did not extend the writer chain past the queued note: %+v", ref)
		}
		if err := reopened.Land(t.Context(), []*sidecar.RecordEntryRef{ref}); err != nil {
			t.Fatal(err)
		}
		if saved, err := view.Get(t.Context(), program.Id); err != nil || saved.EntryId != ref.EntryId || saved.Program.Favorite != favorite {
			t.Fatalf("the edit past the pin did not remain verified: %+v, %v", saved, err)
		}
		predecessor = ref
	}
	predecessor = testProgramStoreRequiresLandedAncestryPastPin(t, world, reopened, view, program, predecessor)

	hand := device.handChain()
	if _, err := hand.env.Chain.Adopt(world.vaultId, sidecar.RecordChainHead{Seq: note.Seq, Leaf: note.Leaf}); err != nil {
		t.Fatal(err)
	}
	fork := hand.seal("A different earlier link discovered after the pin.")
	defer fork.Clear()
	if fork.Seq != below.Seq || fork.Leaf == below.Leaf || fork.Seq+1 != first.Seq {
		t.Fatal("the contradicting note must occupy the slot immediately below the pin")
	}
	device.pushHand([]uint64{predecessor.Seq + 1}, []*sidecar.RecordSealedEntry{fork}, nil)
	if saved, err := view.Get(t.Context(), program.Id); err != nil || saved.EntryId != predecessor.EntryId {
		t.Fatalf("the unrelated note changed the verified program: %+v, %v", saved, err)
	}
	if entry, ok := reopened.Reader().Entry(world.vaultId, fork.EntryId); !ok || entry.State != sidecar.RecordEntryForked {
		t.Fatal("the fixture must expose the incompatible link alongside the pinned entry")
	}
	edit := *program
	edit.Favorite = true
	if ref, err := testProgramPut(t.Context(), view, &sidecar.ProgramPutArgs{
		Program: &edit, Replaces: &predecessor.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true,
	}); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Errorf("the pin authorized a write past a visible incompatible link: %+v, %v", ref, err)
	}
	head, err := sidecar.NewRecordChainStore(device.store, device.sidecarId).Head(world.vaultId)
	if err != nil || head.Seq != predecessor.Seq || head.Leaf != predecessor.Leaf {
		t.Errorf("the refused write changed the journal head: %+v, %v", head, err)
	}
}

// Another entry signed for a seq below the writer's head holds every write on that chain, whether it is read before or
// after the entry it stands beside and before or after the one that extends it. The program stays readable.
func TestProgramStoreRefusesAWriteAfterAForkReadInAnyOrder(t *testing.T) {
	const one, two, three, other = "one", "two", "three", "another two"
	for _, order := range [][]string{
		{one, three, two},
		{one, two, other, three},
		{one, two, three, other},
		{one, three, other, two},
		{one, three, two, other},
		{one, three, other},
	} {
		world := newTestRecordWorld(t)
		device := world.device(true)
		record := device.open()
		store := testOpenProgramStore(t, record)
		first := testRecordAppend(t, record, testRecordNote(nil, "The start of the writer chain."))
		testRecordAppend(t, record, testRecordNote(nil, "The link before the program."))
		program := testVaultProgram()
		ref := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
		pending, err := sidecar.NewRecordChainStore(device.store, device.sidecarId).Pending(world.vaultId)
		if err != nil || len(pending) != 3 || pending[2].EntryId != ref.EntryId {
			t.Fatalf("the pending chain: %d, %v", len(pending), err)
		}
		hand := device.handChain()
		if _, err := hand.env.Chain.Adopt(world.vaultId, sidecar.RecordChainHead{Seq: first.Seq, Leaf: first.Leaf}); err != nil {
			t.Fatal(err)
		}
		entries := map[string]*sidecar.RecordSealedEntry{one: pending[0], two: pending[1], three: pending[2], other: hand.seal("Another second entry.")}
		if entries[other].Seq != entries[two].Seq || entries[other].Leaf == entries[two].Leaf {
			t.Fatal("the other entry must stand beside the second")
		}
		for index, name := range order {
			device.pushHand([]uint64{uint64(index + 1)}, []*sidecar.RecordSealedEntry{entries[name]}, nil)
		}
		if saved, err := store.Get(t.Context(), program.Id); err != nil || saved.EntryId != ref.EntryId {
			t.Fatalf("read as %v, the program: %+v, %v", order, saved, err)
		}
		edit := *program
		edit.Favorite = true
		written, err := testProgramPut(t.Context(), store, &sidecar.ProgramPutArgs{
			Program: &edit, Replaces: &ref.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true,
		})
		if !slices.Contains(order, other) {
			if err != nil || written == nil || written.Seq != ref.Seq+1 {
				t.Errorf("read as %v, a whole chain refused the write: %+v, %v", order, written, err)
			}
			continue
		}
		if written != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
			t.Errorf("read as %v, a version was written past the fork: %+v, %v", order, written, err)
		}
		if written, err := testProgramPut(t.Context(), store, &sidecar.ProgramPutArgs{
			Program: testVaultProgram(), Source: sidecar.RecordSourceObserved,
		}); written != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
			t.Errorf("read as %v, a new program was written past the fork: %+v, %v", order, written, err)
		}
		if head, err := sidecar.NewRecordChainStore(device.store, device.sidecarId).Head(world.vaultId); err != nil || head.Seq != ref.Seq || head.Leaf != ref.Leaf {
			t.Errorf("read as %v, the refused writes changed the journal: %+v, %v", order, head, err)
		}
	}
}

func testProgramStoreRequiresLandedAncestryPastPin(t *testing.T, world *testRecordWorld, record *sidecar.SidecarRecord,
	view *sidecar.ProgramStore, program *sidecar.Program, predecessor *sidecar.RecordEntryRef) *sidecar.RecordEntryRef {
	t.Helper()
	edit := *program
	edit.Favorite = true
	pending := testPutVaultProgram(t, view, &edit, &predecessor.EntryId, sidecar.RecordSourceApprover)
	childBody := testReadProgramBody(t, record, world.vaultId, predecessor.EntryId)
	childBody.Replaces = pending.EntryId.Bytes()
	other := world.device(true).open()
	child := testRecordAppend(t, other, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindProgram, Source: sidecar.RecordSourceApprover, NoSession: true, Body: childBody,
		Content: []*sidecar.RecordContentRef{{LogId: pending.LogId, EntryId: pending.EntryId, Commitment: pending.Commitment}},
	})
	if err := other.Land(t.Context(), []*sidecar.RecordEntryRef{child}); err != nil {
		t.Fatal(err)
	}
	put := &sidecar.ProgramPutArgs{
		Program: &edit, Replaces: &child.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true,
	}
	if ref, err := testProgramPut(t.Context(), view, put); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Fatalf("the pin authorized a committed child with a pending ancestor: %+v, %v", ref, err)
	}
	if entry, ok := record.Reader().Entry(world.vaultId, child.EntryId); !ok || entry.State != sidecar.RecordEntryLive {
		t.Fatal("the committed child was not visible during the predecessor check")
	}
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{pending}); err != nil {
		t.Fatal(err)
	}
	saved := testPutVaultProgram(t, view, &edit, &child.EntryId, sidecar.RecordSourceApprover)
	world.clock.Advance(time.Second)
	if err := record.Land(t.Context(), []*sidecar.RecordEntryRef{saved}); err != nil {
		t.Fatal(err)
	}
	if version, err := view.Get(t.Context(), program.Id); err != nil || version.EntryId != saved.EntryId {
		t.Fatalf("the committed child's lineage did not become usable once its ancestor landed: %+v, %v", version, err)
	}
	return saved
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
	if _, err := testProgramPut(t.Context(), store, &sidecar.ProgramPutArgs{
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

// Keeps the sampled consent answer stable while the caller's current authority changes.
type testProgramReadConsent struct {
	sidecar.RecordAuthView
	onConsented func()
}

// Advances the fixture after the vault check has sampled consent from the old view.
func (self *testProgramReadConsent) Consented(repoId, sidecarId sidecar.Id) bool {
	consented := self.RecordAuthView.Consented(repoId, sidecarId)
	if consented {
		self.onConsented()
	}
	return consented
}

// Admission samples consent first, followed by the post-sync sample and the final sample.
const (
	testProgramPostSyncConsentCheck = 2
	testProgramFinalConsentCheck    = 3
)

// A new authority tip can withdraw vault consent after the post-sync check sampled the prior tip.
func TestProgramStoreReadRefusesRevokedConsent(t *testing.T) {
	testProgramReadRetirement(t, testProgramPostSyncConsentCheck, sidecar.ErrProgramVaultUnavailable,
		func(world *testRecordWorld, _ context.CancelFunc) {
			world.fixture.Repos[world.vaultId].Consented = nil
			world.publish()
		})
}

// A new readable vault must not release a version selected from the member's previous vault.
func TestProgramStoreReadRefusesVaultChange(t *testing.T) {
	testProgramReadRetirement(t, testProgramPostSyncConsentCheck, sidecar.ErrProgramVaultUnavailable,
		func(world *testRecordWorld, _ context.CancelFunc) {
			newVaultId := sidecar.NewId()
			world.fixture.Repos[newVaultId] = world.fixture.Repos[world.vaultId]
			world.fixture.Vaults[world.memberId] = newVaultId
			world.publish()
		})
}

// Cancellation during the final authority lookup must discard the assembled result.
func TestProgramStoreReadRefusesCancellation(t *testing.T) {
	testProgramReadRetirement(t, testProgramFinalConsentCheck, context.Canceled, func(_ *testRecordWorld, cancel context.CancelFunc) {
		cancel()
	})
}

// Exercises populated and empty results from both entry points before and after interrupting the read.
func testProgramReadRetirement(t *testing.T, retireOnConsentCheck int, wantErr error, retire func(*testRecordWorld, context.CancelFunc)) {
	t.Helper()
	list := func(ctx context.Context, store *sidecar.ProgramStore, _ sidecar.Id) ([]*sidecar.ProgramVersion, error) {
		return store.List(ctx)
	}
	get := func(ctx context.Context, store *sidecar.ProgramStore, programId sidecar.Id) ([]*sidecar.ProgramVersion, error) {
		version, err := store.Get(ctx, programId)
		if version == nil {
			return nil, err
		}
		return []*sidecar.ProgramVersion{version}, err
	}
	snapshot := func(ctx context.Context, store *sidecar.ProgramStore, _ sidecar.Id) ([]*sidecar.ProgramVersion, error) {
		view, err := store.DefinitionSnapshot(ctx)
		if view == nil {
			return nil, err
		}
		return view.Versions, err
	}
	reads := []struct {
		name          string
		hasDefinition bool
		emptyErr      error
		call          func(context.Context, *sidecar.ProgramStore, sidecar.Id) ([]*sidecar.ProgramVersion, error)
	}{
		{name: "populated list", hasDefinition: true, call: list},
		{name: "existing definition", hasDefinition: true, call: get},
		{name: "empty list", call: list},
		{name: "missing definition", emptyErr: sidecar.ErrProgramNotFound, call: get},
		{name: "populated snapshot", hasDefinition: true, call: snapshot},
		{name: "empty snapshot", call: snapshot},
	}
	for _, read := range reads {
		world := newTestRecordWorld(t)
		record := world.device(true).open()
		store := testOpenProgramStore(t, record)
		program := testVaultProgram()
		var entryId sidecar.Id
		if read.hasDefinition {
			ref := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
			entryId = ref.EntryId
			if err := record.Flush(t.Context()); err != nil {
				t.Fatalf("%s flush: %v", read.name, err)
			}
		}
		versions, err := read.call(t.Context(), store, program.Id)
		if read.hasDefinition {
			if err != nil || len(versions) != 1 || versions[0] == nil || versions[0].EntryId != entryId {
				t.Fatalf("%s verified version: %+v, %v", read.name, versions, err)
			}
		} else if len(versions) != 0 || !errors.Is(err, read.emptyErr) {
			t.Fatalf("%s authorized empty result: %+v, %v", read.name, versions, err)
		}

		ctx, cancel := context.WithCancel(t.Context())
		consentChecks := 0
		record.Bind(nil, func() sidecar.RecordAuthView {
			return &testProgramReadConsent{
				RecordAuthView: world.auth.Tip(),
				onConsented: func() {
					consentChecks++
					if consentChecks == retireOnConsentCheck {
						retire(world, cancel)
					}
				},
			}
		})
		versions, err = read.call(ctx, store, program.Id)
		cancel()
		if consentChecks < retireOnConsentCheck {
			t.Errorf("%s reached %d consent checks, want at least %d", read.name, consentChecks, retireOnConsentCheck)
		}
		if versions != nil || !errors.Is(err, wantErr) {
			t.Errorf("%s released versions or returned the wrong refusal: %+v, %v", read.name, versions, err)
		}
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

func TestProgramStorePersistsOwnedDeclarationThroughPendingAndSyncedVersions(t *testing.T) {
	world := newTestRecordWorld(t)
	device, other := world.device(true), world.device(true)
	writer, reader := device.open(), other.open()
	store, view := testOpenProgramStore(t, writer), testOpenProgramStore(t, reader)
	program := testVaultProgram()
	first := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	if err := writer.Land(t.Context(), []*sidecar.RecordEntryRef{first}); err != nil {
		t.Fatal(err)
	}
	// Verify the landed root in the writer's reader before both approved writes go offline.
	cached, err := store.Get(t.Context(), program.Id)
	if err != nil || cached == nil || cached.Program == nil || cached.EntryId != first.EntryId ||
		cached.Source != sidecar.RecordSourceObserved || cached.Program.DeclaredWork != nil {
		t.Fatalf("the writer could not verify the landed observation: %+v, %v", cached, err)
	}
	program.DeclaredWork = &sidecar.AgentWorkPlan{
		Goal: "Review files",
		Steps: []sidecar.AgentWorkStep{{
			Id: "scan", Title: "Scan files", State: sidecar.AgentWorkDoing,
			Count: &sidecar.AgentWorkCount{Done: 1<<53 + 1, Total: math.MaxInt64},
		}},
	}
	for _, denied := range []*sidecar.ProgramPutArgs{
		{Program: program, Source: sidecar.RecordSourceObserved, Confirmed: true},
		{Program: program, Replaces: &first.EntryId, Source: sidecar.RecordSourceApprover},
	} {
		if ref, err := testProgramPut(t.Context(), store, denied); ref != nil || !errors.Is(err, sidecar.ErrProgramConfirmationRequired) {
			t.Fatalf("an unauthorized declaration was appended: %+v, %v", ref, err)
		}
	}
	device.tap.setDown(true)
	approved := testPutVaultProgram(t, store, program, &first.EntryId, sidecar.RecordSourceApprover)
	metadata := *program
	metadata.Name, metadata.Favorite = "Renamed", true
	edit := testPutVaultProgram(t, store, &metadata, &approved.EntryId, sidecar.RecordSourceApprover)
	if approved.Seq != first.Seq+1 || edit.Seq != approved.Seq+1 {
		t.Fatal("denied edits or pending recovery changed the journal sequence")
	}
	program.DeclaredWork.Goal = "Changed by the caller"
	program.DeclaredWork.Steps[0].Count.Done = 0

	device.tap.setDown(false)
	if err := writer.Land(t.Context(), []*sidecar.RecordEntryRef{edit}); err != nil {
		t.Fatal(err)
	}
	got, err := view.Get(t.Context(), program.Id)
	if err != nil || got == nil || got.EntryId != edit.EntryId || got.Source != sidecar.RecordSourceApprover ||
		got.Replaces == nil || *got.Replaces != approved.EntryId || !got.Program.Favorite || got.Program.DeclaredWork == nil {
		t.Fatalf("the separate reader did not get the confirmed edit: %+v, %v", got, err)
	}
	if work := got.Program.DeclaredWork; work.Goal != "Review files" || len(work.Steps) != 1 ||
		work.Steps[0].Count == nil || work.Steps[0].Count.Done != 1<<53+1 {
		t.Fatalf("the saved declaration changed: %+v", work)
	}
	legacyBody := testReadProgramBody(t, reader, world.vaultId, first.EntryId)
	approvedBody := testReadProgramBody(t, reader, world.vaultId, approved.EntryId)
	metadataBody := testReadProgramBody(t, reader, world.vaultId, edit.EntryId)
	const canonical = `{"goal":"Review files","steps":[{"count":{"done":"9007199254740993","total":"9223372036854775807"},"id":"scan","state":"doing","title":"Scan files"}]}`
	if len(legacyBody.GetWorkJson()) != 0 || string(approvedBody.GetWorkJson()) != canonical ||
		!bytes.Equal(metadataBody.GetWorkJson(), approvedBody.GetWorkJson()) ||
		!bytes.Equal(metadataBody.GetManifestSha256(), approvedBody.GetManifestSha256()) ||
		bytes.Equal(legacyBody.GetManifestSha256(), approvedBody.GetManifestSha256()) {
		t.Fatal("the signed versions did not preserve their work and digest bindings")
	}
	for _, link := range []struct {
		version     *sidecar.RecordEntryRef
		predecessor *sidecar.RecordEntryRef
	}{
		{version: approved, predecessor: first},
		{version: edit, predecessor: approved},
	} {
		entry, ok := reader.Reader().Entry(world.vaultId, link.version.EntryId)
		if !ok || entry.BodyInvalid {
			t.Fatal("the separate reader could not verify the signed version")
		}
		content := entry.Header.Header.GetContent()
		if len(content) != 1 || !bytes.Equal(content[0].GetObjectId(), link.predecessor.EntryId[:]) ||
			!bytes.Equal(content[0].GetRepoId(), world.vaultId[:]) ||
			!bytes.Equal(content[0].GetCommitment(), link.predecessor.Commitment[:]) {
			t.Fatal("the signed edit does not prove its predecessor")
		}
	}

	signed := world.storedEntries(device.sidecarId)
	if len(signed) != 3 {
		t.Fatalf("three signed program entries required, got %d", len(signed))
	}
	testVerifyProgramWorkSignature(t, world, device, signed[0], approvedBody.GetWorkJson())
	testVerifyProgramWorkSignature(t, world, device, signed[1], nil)

	removed := *got.Program
	removed.DeclaredWork = nil
	got.Program.DeclaredWork.Steps[0].Count.Done = 1
	again, err := view.Get(t.Context(), program.Id)
	if err != nil || again == nil || again.Program.DeclaredWork == nil || len(again.Program.DeclaredWork.Steps) != 1 ||
		again.Program.DeclaredWork.Steps[0].Count == nil || again.Program.DeclaredWork.Steps[0].Count.Done != 1<<53+1 {
		t.Fatalf("a caller mutated another read of the declaration: %+v, %v", again, err)
	}
	removal := testPutVaultProgram(t, store, &removed, &edit.EntryId, sidecar.RecordSourceApprover)
	if err := writer.Land(t.Context(), []*sidecar.RecordEntryRef{removal}); err != nil {
		t.Fatal(err)
	}
	latest, err := view.Get(t.Context(), program.Id)
	if err != nil || latest == nil || latest.EntryId != removal.EntryId || latest.EntryId == first.EntryId || latest.Program.DeclaredWork != nil {
		t.Fatalf("the confirmed removal did not become a new absent version: %+v, %v", latest, err)
	}
	lastBody := testReadProgramBody(t, reader, world.vaultId, removal.EntryId)
	if len(lastBody.GetWorkJson()) != 0 || !bytes.Equal(lastBody.GetManifestSha256(), legacyBody.GetManifestSha256()) {
		t.Fatal("removal did not restore the legacy execution digest")
	}
	if kept := testReadProgramBody(t, reader, world.vaultId, approved.EntryId); string(kept.GetWorkJson()) != canonical {
		t.Fatal("the confirmed removal changed an earlier signed declaration")
	}
}

func TestProgramStoreRefusesSignedUnreadableDeclarations(t *testing.T) {
	world := newTestRecordWorld(t)
	writer := world.device(true).open()
	reader := world.device(true).open()
	store, view := testOpenProgramStore(t, writer), testOpenProgramStore(t, reader)
	program := testVaultProgram()
	first := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	program.DeclaredWork = &sidecar.AgentWorkPlan{Goal: "Review files"}
	approved := testPutVaultProgram(t, store, program, &first.EntryId, sidecar.RecordSourceApprover)
	if err := writer.Land(t.Context(), []*sidecar.RecordEntryRef{approved}); err != nil {
		t.Fatal(err)
	}
	body := testReadProgramBody(t, reader, world.vaultId, approved.EntryId)
	body.Replaces = approved.EntryId.Bytes()
	work := body.GetWorkJson()
	body.WorkJson = nil
	stripped, err := (proto.MarshalOptions{Deterministic: true}).Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	withWork := func(raw, declaration []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(bytes.Clone(raw), 15, protowire.BytesType), declaration)
	}
	legacySuccessor := testReadProgramBody(t, reader, world.vaultId, first.EntryId)
	legacySuccessor.Replaces = approved.EntryId.Bytes()
	legacyWire, err := (proto.MarshalOptions{Deterministic: true}).Marshal(legacySuccessor)
	if err != nil {
		t.Fatal(err)
	}
	wrongType := protowire.AppendVarint(protowire.AppendTag(legacyWire, 15, protowire.VarintType), 1)
	predecessor := &sidecar.RecordContentRef{LogId: world.vaultId, EntryId: approved.EntryId, Commitment: approved.Commitment}
	refs := []*sidecar.RecordEntryRef{}
	rawBodies := [][]byte{
		stripped,
		withWork(stripped, nil),
		withWork(withWork(stripped, []byte("{}")), work),
		withWork(stripped, append(bytes.Clone(work), ' ')),
		wrongType,
	}
	for _, raw := range rawBodies {
		refs = append(refs, testRecordAppend(t, writer, &sidecar.RecordDraft{
			Kind: sidecar.RecordKindProgram, Source: sidecar.RecordSourceApprover, NoSession: true,
			StoredBody: raw, Content: []*sidecar.RecordContentRef{predecessor},
		}))
	}
	observedId := sidecar.NewId()
	body.ProgramId, body.Replaces, body.WorkJson = observedId.Bytes(), nil, work
	refs = append(refs, testRecordAppend(t, writer, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindProgram, Source: sidecar.RecordSourceObserved, NoSession: true, Body: body,
	}))
	if err := writer.Land(t.Context(), refs); err != nil {
		t.Fatal(err)
	}
	latest, err := view.Get(t.Context(), program.Id)
	if err != nil || latest == nil || latest.EntryId != approved.EntryId || latest.Program.DeclaredWork == nil {
		t.Fatalf("a semantically invalid signed version replaced its valid predecessor: %+v, %v", latest, err)
	}
	if got, err := view.Get(t.Context(), observedId); got != nil || !errors.Is(err, sidecar.ErrProgramNotFound) {
		t.Fatalf("a signed observed declaration became a root: %+v, %v", got, err)
	}
	for i, ref := range refs {
		entry, ok := reader.Reader().Entry(world.vaultId, ref.EntryId)
		if !ok || entry.BodyInvalid || len(entry.Body) == 0 {
			t.Fatal("the control must be signed and readable by the generic record reader")
		}
		if i < len(rawBodies) && !bytes.Equal(entry.Body, rawBodies[i]) {
			t.Fatal("generic intake changed the signed control bytes")
		}
	}
}

func testVerifyProgramWorkSignature(t *testing.T, world *testRecordWorld, device *testRecordDevice, stored *testRecordStored, replacement []byte) {
	t.Helper()
	signed := stored.entry.GetHeader()
	public := sidecartest.IdentityPublicKeyOf(device.key)
	if err := bridge.VerifySigned(signed, sidecar.RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER, bridge.SignedKeyAlgSigning, public); err != nil {
		t.Fatal(err)
	}
	header, err := sidecar.ParseStoredRecordHeader(signed.GetBody())
	if err != nil {
		t.Fatal(err)
	}
	slot, err := world.streams.For(world.readerId).ReadSlot(t.Context(), world.vaultId, stored.slotId)
	if err != nil {
		t.Fatal(err)
	}
	var key, salt []byte
	for _, row := range slot.Rows {
		if row.KeyIndex == stored.keyIndex {
			key, salt, err = sidecar.RecordSlotRowSplit(row.Row)
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if len(key) == 0 {
		t.Fatal("the fixture has no slot row for the signed body")
	}
	defer clear(key)
	defer clear(salt)
	commitment, err := sidecar.RecordBodyCommitment(salt, stored.body)
	if err != nil || !bytes.Equal(header.Header.GetBodyCommitment(), commitment[:]) {
		t.Fatalf("the signed commitment does not cover the opened bytes: %v", err)
	}

	changed := &protocol.ProgramBody{}
	if err := proto.Unmarshal(stored.body, changed); err != nil {
		t.Fatal(err)
	}
	changed.WorkJson = replacement
	encode := proto.MarshalOptions{Deterministic: true}
	rewritten, err := encode.Marshal(changed)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Clone(stored.entry.GetSealedBody()[:sidecar.RecordSealNonceByteCount])
	nonce[0] ^= 0xff
	aad := append([]byte("urnetwork-sidecar-v1/record-seal"), header.Header.GetLogId()...)
	aad = append(aad, header.Header.GetEntryId()...)
	resealed := aead.Seal(bytes.Clone(nonce), nonce, rewritten, aad)
	if _, err := sidecar.RecordOpen(header, resealed, key, salt); !errors.Is(err, sidecar.ErrRecordBodyInvalid) ||
		!strings.Contains(err.Error(), "commitment") {
		t.Fatalf("the rewritten body did not reach the commitment check: %v", err)
	}
	recommitment, err := sidecar.RecordBodyCommitment(salt, rewritten)
	if err != nil || recommitment == commitment {
		t.Fatalf("the commitment ignored changed wire bytes: %v", err)
	}
	changedHeader := proto.Clone(header.Header).(*protocol.RecordHeader)
	changedHeader.BodyCommitment = recommitment[:]
	oldSignature := proto.Clone(signed).(*bridge.Signed)
	oldSignature.Body, err = encode.Marshal(changedHeader)
	if err != nil {
		t.Fatal(err)
	}
	if err := bridge.VerifySigned(oldSignature, sidecar.RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER, bridge.SignedKeyAlgSigning, public); err == nil {
		t.Fatal("the original signature verified a changed commitment")
	}
}
