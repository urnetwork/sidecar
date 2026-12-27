//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Two enrolled devices read one vault. An earlier Get cannot displace a
// later Update, and a removal preserves all three signed versions.
func TestProgramImportHistory(t *testing.T) {
	world := newTestRecordWorld(t)
	left, right := world.device(true), world.device(true)
	first, second := left.open(), right.open()
	writer, reader := testOpenProgramStore(t, first), testOpenProgramStore(t, second)
	id, _ := sidecar.InstallImportFixture(t, writer)
	read := func() *sidecar.ProgramVersion {
		t.Helper()
		if err := first.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(time.Second)
		version, err := reader.Get(t.Context(), id)
		if err != nil || version == nil || version.Program == nil || version.Program.Import == nil {
			t.Fatalf("missing import %v", err)
		}
		return version
	}
	before := read()
	if err := sidecar.AdvanceImportFixture(t, writer, before, false); err != nil {
		t.Fatal(err)
	}
	update := read()
	if update.Replaces == nil || *update.Replaces != before.EntryId || update.Program.Import.Fields.UpdateOf != before.Program.Import.Fields.Commit {
		t.Fatal("wrong predecessor")
	}
	if err := sidecar.AdvanceImportFixture(t, writer, before, true); !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Fatalf("accepted stale removal %v", err)
	}
	if err := sidecar.AdvanceImportFixture(t, writer, update, true); err != nil {
		t.Fatal(err)
	}
	removed := read()
	if removed.Replaces == nil || *removed.Replaces != update.EntryId || !removed.Program.Import.Removed || removed.Program.Import.Enclave != "" || removed.Program.Import.Snapshot != "" {
		t.Fatal("live coordinates after removal")
	}
	if err := sidecar.AdvanceImportFixture(t, writer, removed, false); err == nil {
		t.Fatal("resurrected removed import")
	}
	entries, _ := second.Reader().EntriesOfKinds(world.vaultId, 0, sidecar.RecordKindProgram)
	if len(entries) != 3 {
		t.Fatalf("got %d versions", len(entries))
	}
}

// The spend of an import carries the import's name on each enclave it has run in, the replaced and the removed ones too,
// and an enclave that is no import's keeps the name its settings hold.
func TestProgramImportNamesItsEnclaves(t *testing.T) {
	world := newTestRecordWorld(t)
	record := world.device(true).open()
	store := testOpenProgramStore(t, record)
	id, _ := sidecar.InstallImportFixture(t, store)
	settings := map[sidecar.Id]string{}
	enclaveIds := []sidecar.Id{}
	name := ""
	read := func() *sidecar.ProgramVersion {
		t.Helper()
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(time.Second)
		version, err := store.Get(t.Context(), id)
		if err != nil || version == nil || version.Program == nil || version.Program.Import == nil {
			t.Fatalf("missing import %v", err)
		}
		if reference := version.Program.Import; !reference.Removed {
			enclaveId, err := sidecar.ParseId(reference.Enclave)
			if err != nil {
				t.Fatal(err)
			}
			name, settings[enclaveId], enclaveIds = reference.Name, "pack-"+reference.Enclave, append(enclaveIds, enclaveId)
		}
		return version
	}
	for _, remove := range []bool{false, true} {
		if err := sidecar.AdvanceImportFixture(t, store, read(), remove); err != nil {
			t.Fatal(err)
		}
	}
	read()
	studio := sidecar.NewId()
	settings[studio] = "studio"
	labeler := sidecar.ImportLabelsFixture(t.Context(), store, settings)
	if len(enclaveIds) != 2 || enclaveIds[0] == enclaveIds[1] || name == "" {
		t.Fatalf("the import %q ran in %v", name, enclaveIds)
	}
	for _, enclaveId := range enclaveIds {
		if shown := labeler.Enclave(&enclaveId); shown.Text != name || shown.Trust != sidecar.ComputeNamePlain {
			t.Fatalf("the import %q in %s is named %+v", name, enclaveId, shown)
		}
	}
	if shown := labeler.Enclave(&studio); shown.Text != "studio" {
		t.Fatalf("another enclave is named %+v", shown)
	}
}

// The member's list of other Harnesses names an import's enclave by the import, which it reads from the member's own
// signed vault, and any other enclave by its own name.
func TestRemoteHarnessListNamesAnImport(t *testing.T) {
	world := newTestRecordWorld(t)
	record := world.device(true).open()
	store := testOpenProgramStore(t, record)
	id, _ := sidecar.InstallImportFixture(t, store)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(time.Second)
	version, err := store.Get(t.Context(), id)
	if err != nil || version == nil || version.Program == nil || version.Program.Import == nil {
		t.Fatalf("missing import %v", err)
	}
	reference := version.Program.Import
	enclaveId, err := sidecar.ParseId(reference.Enclave)
	if err != nil || reference.Name == "" {
		t.Fatalf("the import %q runs in %q: %v", reference.Name, reference.Enclave, err)
	}
	if name := sidecar.ImportEnclaveRowFixture(t, record, enclaveId); name != reference.Name {
		t.Fatalf("the import %q is listed as %q", reference.Name, name)
	}
	if name := sidecar.ImportEnclaveRowFixture(t, record, sidecar.NewId()); name != "pack-1" {
		t.Fatalf("another enclave is listed as %q", name)
	}
}
