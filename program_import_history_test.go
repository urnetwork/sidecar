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
