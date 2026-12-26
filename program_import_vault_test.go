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
	first, second := world.device(true), world.device(true)
	writer, reader := first.open(), second.open()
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

// What a change to an import left when this device went away is taken up for every room whose record reads. One that does
// not is told of, and holds back no other.
func TestProgramImportRecoveryPassesAnUnreadRoom(t *testing.T) {
	world := newTestRecordWorld(t)
	sidecar.CheckImportRecoveryFixture(t, testOpenProgramStore(t, world.device(true).open()))
}
