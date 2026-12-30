//go:build !ios_extension && !sidecar_http && !js

// The two devices use the same verified personal vault. The second has
// no enrolment in the fixture's ephemeral import service.
package sidecar_test

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
)

// The committed import must cross a real sealed write and independent read.
// A generic confirmed edit on the second device still cannot install one.
func TestProgramImportVault(t *testing.T) {
	world := newTestRecordWorld(t)
	first, second := world.device(true), world.device(true)
	writer, reader := first.open(), second.open()
	id, expected := sidecar.InstallImportFixture(t, testOpenProgramStore(t, writer))
	if err := writer.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	store := testOpenProgramStore(t, reader)
	version, err := store.Get(t.Context(), id)
	if err != nil || version == nil || version.Program == nil {
		t.Fatalf("missing imported version %v", err)
	}
	p := version.Program
	if version.Source != sidecar.RecordSourceApprover || version.Replaces != nil || p.Kind != sidecar.ProgramKindImport || p.Trusted ||
		p.Import == nil || p.Import.Enclave != expected.Enclave || p.Import.Snapshot != expected.Snapshot || !proto.Equal(p.Import.Fields, expected.Fields) {
		t.Fatal("different approved import after sync")
	}
	body := testReadProgramBody(t, reader, world.vaultId, version.EntryId)
	if body.Kind != 5 || len(body.ImportJson) == 0 || len(body.TemplateJson) != 0 {
		t.Fatal("missing or mixed import attachment")
	}
	sidecar.CheckImportRuntimeFixture(t, store, expected, version.EntryId)
	p.Import.Snapshot = ""
	if _, err := store.Put(t.Context(), &sidecar.ProgramPutArgs{Program: p, Replaces: &version.EntryId,
		Source: sidecar.RecordSourceApprover, Confirmed: true}); !errors.Is(err, sidecar.ErrProgramConfirmationRequired) {
		t.Fatalf("bypassed installation gate %v", err)
	}
}

// A Get's last step proves the import from the person's record while their other devices write to it. A record that moved
// between two looks is looked at again, as often as the settings let it, and is never answered as another import (§43.13).
func TestProgramImportBindReadsAMovedRecordAgain(t *testing.T) {
	world := newTestRecordWorld(t)
	writer, reader := world.device(true).open(), world.device(true).open()
	store, other := testOpenProgramStore(t, writer), testOpenProgramStore(t, reader)
	_, reference := sidecar.InstallImportFixture(t, store)
	if err := writer.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		moves, rereads int
		err            error
	}{
		"still":        {err: sidecar.ErrProgramImportUnavailable},
		"moves once":   {moves: 1, rereads: 1, err: sidecar.ErrProgramImportUnavailable},
		"always moves": {moves: 99, rereads: 3, err: sidecar.ErrProgramImportChanged},
	} {
		rereads, err := sidecar.BindImportFixture(t, store, reference, test.moves, func() {
			testPutVaultProgram(t, other, testVaultProgram(), nil, sidecar.RecordSourceApprover)
			if err := reader.Flush(t.Context()); err != nil {
				t.Error(err)
			}
		})
		if rereads != test.rereads || !errors.Is(err, test.err) {
			t.Errorf("%s: %d looks began again, not %d: %v", name, rereads, test.rereads, err)
		}
	}
}

// A sync of the record beside a read of the person's programs, as one follows each write of their other devices, crosses
// the read. It says nothing of the programs, so the read is made again: the page shows the import, and a Get's last step
// goes on. Only a record that is crossed at every try is not read (§43.13).
func TestProgramImportReadsACrossedRecordAgain(t *testing.T) {
	world := newTestRecordWorld(t)
	writer, reader := world.device(true).open(), world.device(true).open()
	store, other := testOpenProgramStore(t, writer), testOpenProgramStore(t, reader)
	_, reference := sidecar.InstallImportFixture(t, store)
	if err := writer.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	read := func(reference *sidecar.ProgramImportReference, crossed func(read int) bool) (int, int, error) {
		return sidecar.CrossImportReadsFixture(t, store, reference, crossed, func() {
			testPutVaultProgram(t, other, testVaultProgram(), nil, sidecar.RecordSourceApprover)
			if err := reader.Flush(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
	never := func(int) bool { return false }
	first := func(read int) bool { return read == 1 }
	each := func(read int) bool { return read%2 == 1 }
	always := func(int) bool { return true }

	_, reads, err := read(nil, never)
	if err != nil || reads == 0 {
		t.Fatalf("the page after %d reads: %v", reads, err)
	}
	// the first alone, since a page whose later reads find another program is another page
	if rows, again, err := read(nil, first); err != nil || rows != 1 || again != reads+1 {
		t.Errorf("the page, the first of its %d reads crossed: %d imports after %d reads: %v", reads, rows, again, err)
	}
	if rows, again, err := read(nil, always); !errors.Is(err, sidecar.ErrProgramVaultUnavailable) || rows != 0 || again != 4 {
		t.Errorf("the page, every read crossed: %d imports after %d reads: %v", rows, again, err)
	}
	// this device has no receipt of the import, which is all a Get's last step stops at
	if _, reads, err = read(reference, never); !errors.Is(err, sidecar.ErrProgramImportUnavailable) || reads == 0 {
		t.Fatalf("a Get's last step after %d reads: %v", reads, err)
	}
	if _, again, err := read(reference, each); !errors.Is(err, sidecar.ErrProgramImportUnavailable) || again != 2*reads {
		t.Errorf("a Get's last step, each of its %d reads crossed once: %d reads: %v", reads, again, err)
	}
}

// A page of imports asks the store for the person's record twice: as its read begins, and once all of it is read (§43.13).
func TestProgramImportPageAsksForTheRecordTwice(t *testing.T) {
	world := newTestRecordWorld(t)
	writer := world.device(true).open()
	store := testOpenProgramStore(t, writer)
	sidecar.InstallImportFixture(t, store)
	if err := writer.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if syncs, err := sidecar.ImportPageSyncsFixture(t, store); err != nil || syncs != 2 {
		t.Errorf("the page asked for the record %d times: %v", syncs, err)
	}
}

// What a change to an import left when this device went away is taken up for every room whose record reads. One that does
// not is told of, and holds back no other.
func TestProgramImportRecoveryPassesAnUnreadRoom(t *testing.T) {
	world := newTestRecordWorld(t)
	sidecar.CheckImportRecoveryFixture(t, testOpenProgramStore(t, world.device(true).open()))
}
